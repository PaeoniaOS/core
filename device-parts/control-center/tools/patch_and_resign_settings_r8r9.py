#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""R8-r9 Lane G P2: Reproducible, idempotent Settings.hap patcher & deterministic v3.2 resigner.

Derived from patch_and_resign_settings_r8r7.py (which remains untouched).
Applies strictly verified changes on top of the R8-r8 .130 SP10 Settings.hap:
  1. ets/modules.abc (Panda 24.0.0.0):
     - In-place redirect dormant AccessibilityTextCallPage bundle string @ 0x559F5E
       (0x3B + "com.huawei.hmos.callaiservice" + 0x00, 31 B, single u32 pointer ref
       [0x28A60]) to 0x37 + "org.uniohos.device.services" + 3 NUL bytes (31 B).
     - Leave shared "SettingsUIExtAbility" @ 0x400C6D (22 B) 100% byte-untouched
       (UniOHOSDeviceServices exposes a dedicated SettingsUIExtAbility alias backed
       by TouchAssistExtAbility.ts).
     - Neutralize TextCallSettingsController.#~@0>#refreshUi @ 0x9F4D21 (0x60 0x0C
       -> 0x65 0xD5, returnundefined + nop) so the Settings row does not show a stale
       "已关闭" / "已开启" suffix next to "触控辅助".
     - Recompute Panda .abc Adler-32 checksum at offset 8.
  2. resources.index (RestoolV2 6.1.0.003, resId 0x03000050 text_call @ 0x8F1DD):
     5 exact equal-length replacements (12 B for zh_CN/zh_HK/zh_TW, 13 B for
     default/en_GB). Remaining 20 donor locales stay byte-exact, and R8-r7 resId
     0x03000112 ("设备增强") is verified intact.
  3. resources/rawfile/searchConfig/externalInfo.json:
     Remove com.huawei.hmos.callaiservice (55 -> 54) and add "accessibility_text_call"
     to org.uniohos.device.services/entry entryKey list.

Skipped candidate slots (verified NOT safe / NOT UIExtensionComponent in R8-r8):
  - more_battery_settings (PAGE_TYPE_STANDARD; sibling batterycare protected & 22B < 27B)
  - sound_effect_detail (PAGE_TYPE_STANDARD; 0 dormant UIExtensionComponent in volume_settings)
  - pad_app_acceleration_service_settings (PAGE_TYPE_STANDARD, hidden outside 2-in-1;
    application_restore_settings / com.huawei.hmos.restores is actively running & forbidden)
  - privacycenter.hap (policy redline: untouched to avoid expanding signing surface)

Strictly offline pure offline.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

EXPECTED_R8R8_IN_SHA256 = "df8ec42a80e71fdd41a0d59ede8e531c1dc35a99a16899cc67f4ff3b77796f76"
EXPECTED_OWNER_ID = "5765880207852919475"
DEFAULT_SIGNING_TIME = "261218000000Z"

LEGACY_BUNDLE_BYTES = b"com." + b"dijun." + b"control"
LEGACY_CAMEL_BYTES = b"Dijun" + b"Control"
NEW_BUNDLE_NAME = "org.uniohos.device.services"
CALLAI_BUNDLE_NAME = "com.huawei.hmos.callaiservice"
SMARTKEY_BUNDLE_NAME = "com.huawei.hmos.hwquickaccessmenu"
SMARTKEY_ENTRY_KEY = "fingerprint_key_shortcuts_settings"
ACTIVE_SLOT_ENTRY_KEY = "car_rescue_assist_entry"
TOUCH_SLOT_ENTRY_KEY = "accessibility_text_call"
RESTORES_BUNDLE_NAME = "com.huawei.hmos.restores"
RESTORES_ENTRY_KEY = "application_restore_settings"

# Existing R8-r7 anchors preserved in ets/modules.abc
BUNDLE_STR_OFF = 0x57F2EB
BUNDLE_STR_EXPECTED = bytes([(len(NEW_BUNDLE_NAME) << 1) | 1]) + NEW_BUNDLE_NAME.encode("utf-8") + b"\x00" * 5
ABILITY_ANCHOR_OFF = 0x57F30C
ABILITY_ANCHOR_BYTES = b"\x2dSettingsMenuExtAbility\x00\x00\x00"
BUNDLE_PTR_REFS_EXPECTED = [0x2FA48]

# Shared ability string MUST remain untouched (shared with PadCockpitSetting & FingerprintKeyShortcutsSettings)
SHARED_UIEXT_ABILITY_OFF = 0x400C6D
SHARED_UIEXT_ABILITY_BYTES = b"\x29SettingsUIExtAbility\x00"

# New R8-r9 in-place string redirect for AccessibilityTextCallPage
CALLAI_STR_OFF = 0x559F5E
CALLAI_STR_OLD = bytes([(len(CALLAI_BUNDLE_NAME) << 1) | 1]) + CALLAI_BUNDLE_NAME.encode("utf-8") + b"\x00"
CALLAI_STR_NEW = bytes([(len(NEW_BUNDLE_NAME) << 1) | 1]) + NEW_BUNDLE_NAME.encode("utf-8") + b"\x00" * 3
CALLAI_PTR_REFS_EXPECTED = [0x28A60]

# TextCallSettingsController.#~@0>#refreshUi first instruction: lda a2 (60 0c) -> returnundefined; nop (65 d5)
REFRESH_UI_OFF = 0x9F4D21
REFRESH_UI_OLD = b"\x60\x0c"
REFRESH_UI_NEW = b"\x65\xd5"
REFRESH_UI_TAIL_ANCHOR = bytes.fromhex("42001894fb140251")

assert len(CALLAI_STR_OLD) == 31 and len(CALLAI_STR_NEW) == 31
assert len(REFRESH_UI_OLD) == 2 and len(REFRESH_UI_NEW) == 2
assert len(BUNDLE_STR_EXPECTED) == 33 and BUNDLE_STR_OFF + len(BUNDLE_STR_EXPECTED) == ABILITY_ANCHOR_OFF

PRESERVE_ABC_ANCHORS: dict[str, tuple[int, bytes]] = {
    "L2_WIFI_6GHZ_STR": (0x62B547, b"\x0b6 GHz\x00" + b"\x00" * 33),
    "L2_WIFI_MLO_2G6G_STR": (0x62B6A2, bytes([(15 << 1) | 1]) + b"2.4 GHz & 6 GHz\x00" + b"\x00" * 32),
    "L2_WIFI_MLO_5G6G_STR": (0x62B6D3, bytes([(13 << 1) | 1]) + b"5 GHz & 6 GHz\x00" + b"\x00" * 38),
    "L3_BASEBAND_DEDUP": (
        0xD7A3C0,
        bytes.fromhex("6004280f03511f3e556f0a1003610260040a1102d5d5d5d5d5d5d5d5d5d5d5d5d5"),
    ),
    "L2_WIFI_6G_CODE_HEAD": (0x120B3EF, bytes.fromhex("6225170000141007fb14115113")),
    "SHARED_SETTINGS_UIEXT_ABILITY": (SHARED_UIEXT_ABILITY_OFF, SHARED_UIEXT_ABILITY_BYTES),
}

PROTECTED_VISUAL_ENTRIES = (
    "resources/base/media/ic_settings_phone_svg.svg",
    "resources/dark/media/ic_settings_phone_svg.svg",
)

# RestoolV2 6.1.0.003 structural constants
RESTOOL_MAGIC = b"RestoolV2 6.1.0.003"
RESTOOL_EXPECTED_LKC_CNT = 34
RESTOOL_EXPECTED_DATA_OFF = 0x24D65
RESTOOL_IDSS_OFF = 0x38C

# Preserved R8-r7 resId 0x03000112 (car_rescue_assist)
RESTOOL_CAR_RESCUE_CHECKS: tuple[tuple[str, int, bytes], ...] = (
    ("zh_CN", 0x566D54, "\u8bbe\u5907\u589e\u5f3a".encode("utf-8")),
    ("zh_HK", 0x585718, "\u8a2d\u5099\u589e\u5f37".encode("utf-8")),
    ("zh_TW", 0x5A4839, "\u8a2d\u5099\u589e\u5f37".encode("utf-8")),
    ("default", 0x10FB95, b"Device Enhancement"),
    ("en_GB", 0x1DBAD6, b"Device Enhancement"),
)

# New R8-r9 resId 0x03000050 (50331728, text_call)
RESTOOL_TEXT_CALL_REC_OFF = 0x8F1DD
RESTOOL_TEXT_CALL_RID = 0x03000050
RESTOOL_TEXT_CALL_REC_SZ = 212
RESTOOL_TEXT_CALL_LOCALE_CNT = 25

# (locale_label, cfg_id, len_off, old_bytes, new_bytes)
TEXT_CALL_REPLACEMENTS: tuple[tuple[str, int, int, bytes, bytes], ...] = (
    ("zh_CN", 30, 0x565675, "\u6587\u672c\u901a\u8bdd".encode("utf-8"), "\u89e6\u63a7\u8f85\u52a9".encode("utf-8")),
    ("zh_HK", 31, 0x583F4C, "\u6587\u5b57\u901a\u8a71".encode("utf-8"), "\u89f8\u63a7\u8f14\u52a9".encode("utf-8")),
    ("zh_TW", 32, 0x5A3032, "\u6587\u5b57\u901a\u8a71".encode("utf-8"), "\u89f8\u63a7\u8f14\u52a9".encode("utf-8")),
    ("default", 2, 0x10E341, b"Type to speak", b"Touch control"),
    ("en_GB", 6, 0x1DA292, b"Type to speak", b"Touch control"),
)

for _loc, _cid, _loff, _ob, _nb in TEXT_CALL_REPLACEMENTS:
    assert len(_ob) == len(_nb) and _ob != _nb, f"Non-equal-length replacement for {_loc}"

OLD_BRAND_ZH_BYTES = "\u7384\u6212".encode("utf-8")
OLD_BRAND_EN_BYTES = b"XRING"
EXT_INFO_ENTRY = "resources/rawfile/searchConfig/externalInfo.json"
PAGE_INFO_ENTRY = "resources/rawfile/searchConfig/pageInfo.json"
PROTECTED_TOKENS = (
    b"application_restore_settings",
    b"com.huawei.hmos.restores",
    b"privacycenter",
    b"com.huawei.batterycare",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(4 << 20), b""):
            h.update(chunk)
            total += len(chunk)
    return total, h.hexdigest()


def resolve_default_paths() -> dict[str, Path]:
    home = Path.home()
    env_ws = os.environ.get("UNIOHOS_WORKSPACE", "").strip()
    hmos_base: Path | None = None
    if env_ws:
        cand = Path(env_ws) / "local-build"
        if cand.is_dir():
            hmos_base = cand
    if hmos_base is None:
        for anc in Path(__file__).resolve().parents:
            cand = anc / "local-build"
            if cand.is_dir():
                hmos_base = cand
                break
    if hmos_base is None:
        cand = home / "uniohos-workspace/local-build"
        if cand.is_dir():
            hmos_base = cand
    base = hmos_base if hmos_base is not None else Path(".")
    sdk_signer = home / ".cache/cadence-ohos-sdk/bin/dijun_hap_signer_v32_host"
    alt_signer = base / "w38r4-companion-haps-20261124/build_tmp/dijun_hap_signer_v32_host"
    sdk_ark = home / ".cache/cadence-ohos-sdk/command-line-tools/sdk/default/openharmony/toolchains/ark_disasm"
    emu_ark = home / ".cache/paeonia-tmp/emu107/sdk-tools/toolchains/ark_disasm"
    return {
        "signer": sdk_signer if sdk_signer.is_file() else alt_signer,
        "cert_dir": base / "hotbind-s7a-hap-installer-20261121/certs",
        "profile_json": base / "w47-settings6g-lhdcv5-fix-20261127/patches/settings_6g_profile_template.json",
        "ark_disasm": sdk_ark if sdk_ark.is_file() else emu_ark,
    }


def _find_token_offsets(data: bytes, token: bytes) -> list[int]:
    return [m.start() for m in re.finditer(re.escape(token), data)]


def patch_modules_abc(abc: bytes, *, allow_idempotent: bool = False) -> tuple[bytes, dict[str, Any]]:
    if len(abc) < 0x120B400:
        raise ValueError(f"ets/modules.abc unexpectedly small: {len(abc)}")
    if abc[:8] != b"PANDA\x00\x00\x00" or list(abc[12:16]) != [24, 0, 0, 0]:
        raise ValueError("Invalid Panda 24.0.0.0 header in ets/modules.abc")
    stored_adler = struct.unpack_from("<I", abc, 8)[0]
    calc_adler = zlib.adler32(abc[12:]) & 0xFFFFFFFF
    if stored_adler != calc_adler:
        raise ValueError(f"Input Panda Adler-32 mismatch: {stored_adler:#x} != {calc_adler:#x}")

    if abc[BUNDLE_STR_OFF : BUNDLE_STR_OFF + len(BUNDLE_STR_EXPECTED)] != BUNDLE_STR_EXPECTED:
        raise ValueError("Existing bundle slot @ 0x57F2EB does not match org.uniohos.device.services")
    if abc[ABILITY_ANCHOR_OFF : ABILITY_ANCHOR_OFF + len(ABILITY_ANCHOR_BYTES)] != ABILITY_ANCHOR_BYTES:
        raise ValueError("Existing ability anchor @ 0x57F30C does not match SettingsMenuExtAbility")
    if _find_token_offsets(abc, struct.pack("<I", BUNDLE_STR_OFF)) != BUNDLE_PTR_REFS_EXPECTED:
        raise ValueError("Unexpected pointer refs to 0x57F2EB")
    callai_refs = _find_token_offsets(abc, struct.pack("<I", CALLAI_STR_OFF))
    if callai_refs != CALLAI_PTR_REFS_EXPECTED:
        raise ValueError(f"Unexpected pointer refs to 0x559F5E: {[hex(x) for x in callai_refs]}")

    for name, (off, exp_b) in PRESERVE_ABC_ANCHORS.items():
        if abc[off : off + len(exp_b)] != exp_b:
            raise ValueError(f"Preservation anchor mismatch: {name} @ {off:#x}")
    if LEGACY_BUNDLE_BYTES in abc or LEGACY_CAMEL_BYTES in abc:
        raise ValueError("Legacy bundle identifier found in ets/modules.abc")
    if OLD_BRAND_ZH_BYTES in abc or OLD_BRAND_EN_BYTES in abc:
        raise ValueError("Old brand string found in ets/modules.abc")
    if abc[REFRESH_UI_OFF + 2 : REFRESH_UI_OFF + 2 + len(REFRESH_UI_TAIL_ANCHOR)] != REFRESH_UI_TAIL_ANCHOR:
        raise ValueError("TextCallSettingsController.refreshUi tail bytecode anchor mismatch")

    protected_before = {tok.decode("ascii"): _find_token_offsets(abc, tok) for tok in PROTECTED_TOKENS}

    buf = bytearray(abc)
    cur_str = bytes(buf[CALLAI_STR_OFF : CALLAI_STR_OFF + len(CALLAI_STR_OLD)])
    if cur_str == CALLAI_STR_OLD:
        buf[CALLAI_STR_OFF : CALLAI_STR_OFF + len(CALLAI_STR_NEW)] = CALLAI_STR_NEW
        str_status = "replaced"
    elif allow_idempotent and cur_str == CALLAI_STR_NEW:
        str_status = "already_patched"
    else:
        raise ValueError(f"Unexpected bytes @ {CALLAI_STR_OFF:#x}: {cur_str.hex()}")

    cur_op = bytes(buf[REFRESH_UI_OFF : REFRESH_UI_OFF + len(REFRESH_UI_OLD)])
    if cur_op == REFRESH_UI_OLD:
        buf[REFRESH_UI_OFF : REFRESH_UI_OFF + len(REFRESH_UI_NEW)] = REFRESH_UI_NEW
        op_status = "patched"
    elif allow_idempotent and cur_op == REFRESH_UI_NEW:
        op_status = "already_patched"
    else:
        raise ValueError(f"Unexpected bytes @ {REFRESH_UI_OFF:#x}: {cur_op.hex()}")

    if not allow_idempotent and (str_status != "replaced" or op_status != "patched"):
        raise ValueError("Expected fresh unpatched modules.abc without --allow-idempotent")

    new_adler = zlib.adler32(memoryview(buf)[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 8, new_adler)
    out = bytes(buf)

    if len(out) != len(abc):
        raise ValueError("modules.abc length changed")
    if (zlib.adler32(out[12:]) & 0xFFFFFFFF) != struct.unpack_from("<I", out, 8)[0]:
        raise ValueError("Recomputed Adler-32 self-check failed")
    for name, (off, exp_b) in PRESERVE_ABC_ANCHORS.items():
        if out[off : off + len(exp_b)] != exp_b:
            raise ValueError(f"Post-patch preservation anchor drift: {name}")
    protected_after = {tok.decode("ascii"): _find_token_offsets(out, tok) for tok in PROTECTED_TOKENS}
    if protected_after != protected_before:
        raise ValueError("Protected token offsets changed in ets/modules.abc")

    return out, {
        "bytes": len(out),
        "before_sha256": sha256_bytes(abc),
        "after_sha256": sha256_bytes(out),
        "before_adler32": hex(stored_adler),
        "after_adler32": hex(new_adler),
        "callai_slot_offset": hex(CALLAI_STR_OFF),
        "callai_ptr_refs": [hex(x) for x in callai_refs],
        "callai_slot_status": str_status,
        "refresh_ui_offset": hex(REFRESH_UI_OFF),
        "refresh_ui_status": op_status,
        "shared_uiext_ability_untouched": True,
        "anchors_verified": sorted(PRESERVE_ABC_ANCHORS.keys()),
        "protected_token_counts": {k: len(v) for k, v in protected_after.items()},
    }


def patch_resources_index(
    ri_bytes: bytes,
    *,
    allow_idempotent: bool = False,
    check_car_rescue: bool = True,
    replacements: tuple[tuple[str, int, int, bytes, bytes], ...] = TEXT_CALL_REPLACEMENTS,
    rec_off: int = RESTOOL_TEXT_CALL_REC_OFF,
    expected_rid: int = RESTOOL_TEXT_CALL_RID,
    expected_rec_sz: int = RESTOOL_TEXT_CALL_REC_SZ,
    expected_locale_cnt: int = RESTOOL_TEXT_CALL_LOCALE_CNT,
    expected_lkc_cnt: int = RESTOOL_EXPECTED_LKC_CNT,
    expected_data_off: int = RESTOOL_EXPECTED_DATA_OFF,
    idss_off: int = RESTOOL_IDSS_OFF,
) -> tuple[bytes, dict[str, Any]]:
    if len(ri_bytes) < 140:
        raise ValueError(f"resources.index too short: {len(ri_bytes)}")
    if not ri_bytes.startswith(RESTOOL_MAGIC):
        raise ValueError("resources.index header is not RestoolV2 6.1.0.003")
    file_size, lkc_cnt, data_off = struct.unpack_from("<III", ri_bytes, 128)
    if file_size != len(ri_bytes):
        raise ValueError(f"resources.index header file_size {file_size} != actual {len(ri_bytes)}")
    if lkc_cnt != expected_lkc_cnt or data_off != expected_data_off:
        raise ValueError(f"resources.index header drift: lkc_cnt={lkc_cnt}, data_off={data_off:#x}")
    if ri_bytes[data_off : data_off + 4] != b"DATA" or ri_bytes[idss_off : idss_off + 4] != b"IDSS":
        raise ValueError("Missing DATA/IDSS tag in resources.index")

    if check_car_rescue:
        for loc, loff, exp_b in RESTOOL_CAR_RESCUE_CHECKS:
            ulen = struct.unpack_from("<H", ri_bytes, loff)[0]
            if ulen != len(exp_b) or ri_bytes[loff + 2 : loff + 2 + len(exp_b)] != exp_b:
                raise ValueError(f"R8-r7 car_rescue_assist string drift for {loc} @ {loff:#x}")

    if rec_off + expected_rec_sz > len(ri_bytes):
        raise ValueError(f"DATA record @ {rec_off:#x} exceeds file size")
    rid, rec_sz, cnt = struct.unpack_from("<III", ri_bytes, rec_off)
    if (rid, rec_sz, cnt) != (expected_rid, expected_rec_sz, expected_locale_cnt):
        raise ValueError(f"DATA record mismatch @ {rec_off:#x}: ({rid:#x}, {rec_sz}, {cnt})")
    if 12 + cnt * 8 != rec_sz:
        raise ValueError(f"DATA record size {rec_sz} != 12 + 8*{cnt}")
    cfg_to_off = dict(
        struct.unpack_from("<II", ri_bytes, rec_off + 12 + i * 8) for i in range(cnt)
    )

    buf = bytearray(ri_bytes)
    details: list[dict[str, Any]] = []
    replaced_cnt = 0
    already_cnt = 0
    for loc, cid, len_off, old_b, new_b in replacements:
        if len(old_b) != len(new_b):
            raise ValueError(f"Replacement length mismatch for {loc}")
        if cfg_to_off.get(cid) != len_off:
            raise ValueError(f"DATA table mismatch for {loc} cfg_id={cid}: got {cfg_to_off.get(cid)}, exp {len_off:#x}")
        str_off = len_off + 2
        if str_off + len(old_b) > len(buf):
            raise ValueError(f"String slice for {loc} exceeds resources.index length")
        u16_len = struct.unpack_from("<H", buf, len_off)[0]
        if u16_len != len(old_b):
            raise ValueError(f"u16_le length mismatch for {loc} @ {len_off:#x}: {u16_len} != {len(old_b)}")
        cur = bytes(buf[str_off : str_off + len(old_b)])
        if cur == old_b:
            buf[str_off : str_off + len(new_b)] = new_b
            status = "replaced"
            replaced_cnt += 1
        elif allow_idempotent and cur == new_b:
            status = "already_patched"
            already_cnt += 1
        else:
            raise ValueError(f"Unexpected bytes for {loc} @ {str_off:#x}: {cur.hex()}")
        details.append({
            "locale": loc,
            "cfg_id": cid,
            "len_off": hex(len_off),
            "str_off": hex(str_off),
            "byte_len": len(new_b),
            "old": old_b.decode("utf-8"),
            "new": new_b.decode("utf-8"),
            "status": status,
        })

    if not allow_idempotent and replaced_cnt != len(replacements):
        raise ValueError(f"Expected {len(replacements)} replacements, performed {replaced_cnt}")

    out = bytes(buf)
    if len(out) != len(ri_bytes):
        raise ValueError("resources.index byte length changed")
    if OLD_BRAND_ZH_BYTES in out or OLD_BRAND_EN_BYTES in out:
        raise ValueError("Old brand string found in resources.index")

    return out, {
        "bytes": len(out),
        "before_sha256": sha256_bytes(ri_bytes),
        "after_sha256": sha256_bytes(out),
        "res_id": hex(expected_rid),
        "locale_total": expected_locale_cnt,
        "replaced_count": replaced_cnt,
        "already_patched_count": already_cnt,
        "untouched_locale_count": expected_locale_cnt - len(replacements),
        "car_rescue_preserved": bool(check_car_rescue),
        "entries": details,
    }


def patch_external_info_json(raw: bytes, *, allow_idempotent: bool = False) -> tuple[bytes, dict[str, Any]]:
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict) or not isinstance(obj.get("externalInfos"), list):
        raise ValueError("externalInfo.json missing externalInfos list")
    orig_list = obj["externalInfos"]
    kept: list[dict[str, Any]] = []
    removed_modules: list[str] = []
    uods_item: dict[str, Any] | None = None
    for item in orig_list:
        if not isinstance(item, dict):
            kept.append(item)
            continue
        bn = item.get("bundleName")
        if bn == SMARTKEY_BUNDLE_NAME:
            raise ValueError(f"Unexpected residual {SMARTKEY_BUNDLE_NAME} entry in externalInfo.json")
        if bn == CALLAI_BUNDLE_NAME:
            removed_modules.append(str(item.get("moduleName", "")))
            continue
        if bn == NEW_BUNDLE_NAME and item.get("moduleName") == "entry":
            uods_item = item
        kept.append(item)

    if not allow_idempotent and len(removed_modules) != 1:
        raise ValueError(f"Expected 1 {CALLAI_BUNDLE_NAME} entry, found {len(removed_modules)}")
    if allow_idempotent and len(removed_modules) not in (0, 1):
        raise ValueError(f"Unexpected {CALLAI_BUNDLE_NAME} entry count: {len(removed_modules)}")
    if uods_item is None:
        raise ValueError(f"Missing {NEW_BUNDLE_NAME}/entry in externalInfo.json")

    ek = list(uods_item.get("entryKey") or [])
    if ACTIVE_SLOT_ENTRY_KEY not in ek:
        raise ValueError(f"Active slot {ACTIVE_SLOT_ENTRY_KEY} missing from {NEW_BUNDLE_NAME}/entry")
    if TOUCH_SLOT_ENTRY_KEY not in ek:
        ek.append(TOUCH_SLOT_ENTRY_KEY)
        slot_status = "added"
    elif allow_idempotent:
        slot_status = "already_present"
    else:
        raise ValueError(f"{TOUCH_SLOT_ENTRY_KEY} already present without --allow-idempotent")
    uods_item["entryKey"] = ek

    obj["externalInfos"] = kept
    out = (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    return out, {
        "before_count": len(orig_list),
        "after_count": len(kept),
        "removed_bundle": CALLAI_BUNDLE_NAME,
        "removed_count": len(removed_modules),
        "removed_modules": removed_modules,
        "uods_entry_keys": ek,
        "touch_slot_status": slot_status,
        "after_sha256": sha256_bytes(out),
    }


def validate_page_info_json(raw: bytes) -> dict[str, Any]:
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict) or not isinstance(obj.get("pageInfos"), list):
        raise ValueError("pageInfo.json missing pageInfos list")
    pages = obj["pageInfos"]
    by_key = {it.get("entryKey"): it for it in pages if isinstance(it, dict)}
    if by_key.get(ACTIVE_SLOT_ENTRY_KEY, {}).get("isVisible") is not True:
        raise ValueError(f"{ACTIVE_SLOT_ENTRY_KEY} must be visible")
    if by_key.get(TOUCH_SLOT_ENTRY_KEY, {}).get("isVisible") is not True:
        raise ValueError(f"{TOUCH_SLOT_ENTRY_KEY} must be visible")
    if by_key.get(SMARTKEY_ENTRY_KEY, {}).get("isVisible") is not False:
        raise ValueError(f"{SMARTKEY_ENTRY_KEY} must remain hidden")
    if by_key.get(RESTORES_ENTRY_KEY, {}).get("isVisible") is not True:
        raise ValueError(f"{RESTORES_ENTRY_KEY} must remain untouched/visible")
    return {
        "page_count": len(pages),
        "car_rescue_visible": True,
        "accessibility_text_call_visible": True,
        "smartkey_hidden": True,
        "application_restore_untouched": True,
    }


def rebuild_hap_zip_4k_aligned(
    src_hap_bytes: bytes,
    dst_zip: Path,
    replacements: dict[str, tuple[bytes, int]],
) -> None:
    entries_out: list[tuple[str, bytes, int, tuple[int, int, int, int, int, int], int, int]] = []
    with zipfile.ZipFile(io.BytesIO(src_hap_bytes), "r") as zf:
        for zi in zf.infolist():
            fn = zi.filename
            if fn in replacements:
                data, comp = replacements[fn]
            else:
                data = zf.read(fn)
                comp = zi.compress_type
            need_4k = comp == zipfile.ZIP_STORED and (
                fn in ("ets/modules.abc", "resources.index") or fn.endswith(".so")
            )
            entries_out.append((fn, data, comp, zi.date_time, zi.external_attr, 4096 if need_4k else 1))

    if [i for i, e in enumerate(entries_out) if e[0] == "ets/modules.abc"] != [0]:
        raise ValueError("ets/modules.abc must stay at ZIP index 0")

    buf = bytearray()
    cd_entries: list[bytes] = []
    for fn, data, comp, dt, ext_attr, align in entries_out:
        fn_b = fn.encode("utf-8")
        crc = zlib.crc32(data) & 0xFFFFFFFF
        if comp == zipfile.ZIP_DEFLATED:
            co = zlib.compressobj(6, zipfile.DEFLATED, -15)
            cdata = co.compress(data) + co.flush()
        else:
            comp = zipfile.ZIP_STORED
            cdata = data
        dos_time = (dt[3] << 11) | (dt[4] << 5) | (dt[5] // 2)
        dos_date = ((dt[0] - 1980) << 9) | (dt[1] << 5) | dt[2]
        lfh_off = len(buf)
        base_data_off = lfh_off + 30 + len(fn_b)
        pad = (align - (base_data_off % align)) % align if align > 1 else 0
        extra = b"\x00" * pad
        if (base_data_off + len(extra)) % align != 0:
            raise RuntimeError(f"Alignment failed for {fn}")
        if fn == "ets/modules.abc" and (base_data_off + len(extra)) != 4096:
            raise RuntimeError(f"ets/modules.abc offset={base_data_off + len(extra)} != 4096")

        buf.extend(struct.pack(
            "<IHHHHHIIIHH", 0x04034B50, 20, 0, comp, dos_time, dos_date,
            crc, len(cdata), len(data), len(fn_b), len(extra),
        ))
        buf.extend(fn_b)
        buf.extend(extra)
        buf.extend(cdata)
        cd_entries.append(struct.pack(
            "<IHHHHHHIIIHHHHHII", 0x02014B50, (3 << 8) | 20, 20, 0, comp, dos_time, dos_date,
            crc, len(cdata), len(data), len(fn_b), 0, 0, 0, 0, ext_attr, lfh_off,
        ) + fn_b)

    cd_off = len(buf)
    for cd in cd_entries:
        buf.extend(cd)
    cd_sz = len(buf) - cd_off
    buf.extend(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(cd_entries), len(cd_entries), cd_sz, cd_off, 0))
    dst_zip.write_bytes(bytes(buf))


def run_cmd(
    cmd: list[str | Path],
    *,
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run([str(x) for x in cmd], env=env, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"CMD failed rc={proc.returncode}: {cmd[0]}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return proc


def check_bin_home_zero(data: bytes) -> dict[str, Any]:
    needles: list[bytes] = [b"Antigravity" + b"Projects"]
    try:
        user = getpass.getuser()
        if user and len(user) >= 3:
            needles.append(user.encode("utf-8"))
    except Exception:
        pass
    home_str = str(Path.home())
    if home_str:
        needles.append(home_str.encode("utf-8"))
        needles.append((home_str.rstrip("/") + "/").encode("utf-8"))
    uniq = list(dict.fromkeys(needles))
    hits = [n for n in uniq if n in data]
    abs_home_hits = len(re.findall(rb"(?:^|[^A-Za-z0-9_.-])/(?:home|Users)/", data))
    if hits or abs_home_hits:
        raise RuntimeError(f"BIN_HOME leak detected (needles={len(hits)}, abs_home={abs_home_hits})")
    return {"checked_patterns": len(uniq) + 1, "hits": 0, "abs_home_hits": 0}


def main() -> int:
    defaults = resolve_default_paths()
    ap = argparse.ArgumentParser(description="R8-r9 Lane G P2 Settings.hap patch & deterministic v3.2 resigner.")
    ap.add_argument("--in-hap", type=Path, required=True)
    ap.add_argument("--out-hap", type=Path, required=True)
    ap.add_argument("--work-dir", type=Path, required=True)
    ap.add_argument("--report-json", type=Path, required=True)
    ap.add_argument("--signer", type=Path, default=defaults["signer"])
    ap.add_argument("--cert-dir", type=Path, default=defaults["cert_dir"])
    ap.add_argument("--profile-json", type=Path, default=defaults["profile_json"])
    ap.add_argument("--signing-time", default=DEFAULT_SIGNING_TIME)
    ap.add_argument("--expected-in-sha", default=EXPECTED_R8R8_IN_SHA256)
    ap.add_argument("--allow-idempotent", action="store_true")
    ap.add_argument("--ark-disasm", type=Path, default=defaults["ark_disasm"])
    ap.add_argument("--skip-disasm", action="store_true")
    args = ap.parse_args()

    in_sz, in_sha = sha256_file(args.in_hap)
    if args.expected_in_sha and not args.allow_idempotent and in_sha != args.expected_in_sha:
        raise RuntimeError(f"Input Settings.hap SHA mismatch: {in_sha} != {args.expected_in_sha}")

    wdir = args.work_dir.resolve()
    wdir.mkdir(parents=True, exist_ok=True)
    raw_in = args.in_hap.read_bytes()

    visual_before: dict[str, str] = {}
    with zipfile.ZipFile(io.BytesIO(raw_in), "r") as zf:
        if zf.testzip() is not None:
            raise RuntimeError("Input Settings.hap failed ZIP CRC check")
        entry_count = len(zf.infolist())
        abc_raw = zf.read("ets/modules.abc")
        abc_comp = zf.getinfo("ets/modules.abc").compress_type
        ri_raw = zf.read("resources.index")
        ri_comp = zf.getinfo("resources.index").compress_type
        ext_raw = zf.read(EXT_INFO_ENTRY)
        ext_comp = zf.getinfo(EXT_INFO_ENTRY).compress_type
        page_raw = zf.read(PAGE_INFO_ENTRY)
        for ve in PROTECTED_VISUAL_ENTRIES:
            visual_before[ve] = sha256_bytes(zf.read(ve))

    abc_new, abc_rep = patch_modules_abc(abc_raw, allow_idempotent=args.allow_idempotent)
    ri_new, ri_rep = patch_resources_index(ri_raw, allow_idempotent=args.allow_idempotent)
    ext_new, ext_rep = patch_external_info_json(ext_raw, allow_idempotent=args.allow_idempotent)
    page_rep = validate_page_info_json(page_raw)

    unsigned_hap = wdir / "Settings_r8r9_unsigned.hap"
    rebuild_hap_zip_4k_aligned(
        raw_in,
        unsigned_hap,
        replacements={
            "ets/modules.abc": (abc_new, abc_comp),
            "resources.index": (ri_new, ri_comp),
            EXT_INFO_ENTRY: (ext_new, ext_comp),
        },
    )

    d1 = wdir / "r1"
    d2 = wdir / "r2_unequal_length_resign_dir"
    d1.mkdir(parents=True, exist_ok=True)
    d2.mkdir(parents=True, exist_ok=True)
    out_r1 = d1 / "Settings.hap"
    out_r2 = d2 / "Settings.hap"
    for tz, out_p in (("UTC", out_r1), ("UTC-8", out_r2)):
        env = os.environ.copy()
        env.update({"LC_ALL": "C", "LANG": "C", "TZ": tz, "TMPDIR": str(wdir)})
        run_cmd([
            args.signer, "--in", unsigned_hap, "--out", out_p,
            "--cert-dir", args.cert_dir, "--profile-json", args.profile_json,
            "--signing-time", args.signing_time,
        ], env=env)

    sz1, h1 = sha256_file(out_r1)
    sz2, h2 = sha256_file(out_r2)
    if (sz1, h1) != (sz2, h2):
        raise RuntimeError(f"Settings.hap R1 != R2: {(sz1, h1)} != {(sz2, h2)}")

    ver_p = run_cmd([args.signer, "--in", out_r1, "--cert-dir", args.cert_dir, "--verify-only"])
    ver_line = (ver_p.stdout + ver_p.stderr).strip()
    if "VERIFY_OK" not in ver_line or "cs_libs=4" not in ver_line or f"owner_id={EXPECTED_OWNER_ID}" not in ver_line:
        raise RuntimeError(f"Unexpected verify-only output: {ver_line}")

    final_bytes = out_r1.read_bytes()
    bin_home_rep = check_bin_home_zero(final_bytes)

    eocd_pos = final_bytes.rfind(b"PK\x05\x06")
    _cd_size, cd_off = struct.unpack_from("<II", final_bytes, eocd_pos + 12)
    cnt, sb_size, magic, ver = struct.unpack("<IQ16sI", final_bytes[cd_off - 32 : cd_off])
    if magic != b"<hap sign block>" or ver != 3 or cnt != 3:
        raise RuntimeError(f"Unexpected hap sign block header: cnt={cnt} ver={ver}")
    sb_start = cd_off - sb_size
    subs: dict[int, bytes] = {}
    for i in range(cnt):
        btype, blen, boff = struct.unpack_from("<III", final_bytes, sb_start + i * 12)
        subs[btype] = final_bytes[sb_start + boff : sb_start + boff + blen]
    prof_der = wdir / "profile.der"
    prof_json = wdir / "profile.json"
    prof_der.write_bytes(subs[0x20000002])
    run_cmd([
        "openssl", "cms", "-verify", "-binary", "-inform", "DER",
        "-in", prof_der, "-CAfile", args.cert_dir / "dijun_root_ca.cert.pem",
        "-purpose", "any", "-out", prof_json,
    ])
    prof = json.loads(prof_json.read_text(encoding="utf-8"))
    bi = prof["bundle-info"]
    if (
        bi.get("bundle-name") != "com.huawei.hmos.settings"
        or bi.get("app-identifier") != EXPECTED_OWNER_ID
        or bi.get("apl") != "system_basic"
        or len(prof.get("acls", {}).get("allowed-acls", [])) != 28
    ):
        raise RuntimeError("CMS profile fields do not match com.huawei.hmos.settings contract")

    so_offsets: dict[str, int] = {}
    res_index_off = -1
    libnative_off = -1
    visual_after: dict[str, str] = {}
    legacy_hits: list[str] = []
    brand_hits: list[str] = []
    new_bundle_entries: list[str] = []
    callai_entries: list[str] = []

    with zipfile.ZipFile(out_r1, "r") as zf:
        if zf.testzip() is not None:
            raise RuntimeError("Signed Settings.hap failed ZIP CRC check")
        if len(zf.infolist()) != entry_count:
            raise RuntimeError(f"ZIP entry count drifted: {len(zf.infolist())} != {entry_count}")
        for zi in zf.infolist():
            fn = zi.filename
            data = zf.read(fn)
            if LEGACY_BUNDLE_BYTES in data or LEGACY_CAMEL_BYTES in data:
                legacy_hits.append(fn)
            if OLD_BRAND_ZH_BYTES in data or OLD_BRAND_EN_BYTES in data:
                brand_hits.append(fn)
            if NEW_BUNDLE_NAME.encode("utf-8") in data:
                new_bundle_entries.append(fn)
            if CALLAI_BUNDLE_NAME.encode("utf-8") in data:
                callai_entries.append(fn)
            fl, el = struct.unpack_from("<HH", final_bytes, zi.header_offset + 26)
            doff = zi.header_offset + 30 + fl + el
            if fn == "ets/modules.abc":
                if zi.compress_type != 0 or zi.header_offset != 0 or doff != 4096:
                    raise RuntimeError(f"ets/modules.abc misaligned: off={doff}")
                if sha256_bytes(data) != abc_rep["after_sha256"]:
                    raise RuntimeError("ets/modules.abc mismatch in signed HAP")
            elif fn == "resources.index":
                if zi.compress_type != 0 or doff % 4096 != 0:
                    raise RuntimeError(f"resources.index not 4K aligned: {doff}")
                res_index_off = doff
            elif fn.endswith(".so") and zi.compress_type == 0:
                if doff % 4096 != 0:
                    raise RuntimeError(f"{fn} not 4K aligned: {doff}")
                so_offsets[fn] = doff
                if fn == "libs/arm64-v8a/libnative.so":
                    libnative_off = doff
            if fn in PROTECTED_VISUAL_ENTRIES:
                visual_after[fn] = sha256_bytes(data)

    if legacy_hits or brand_hits:
        raise RuntimeError(f"Residual legacy/brand hits: legacy={legacy_hits} brand={brand_hits}")
    if visual_after != visual_before:
        raise RuntimeError("Protected SVG visual asset drifted")
    if set(new_bundle_entries) != {"ets/modules.abc", EXT_INFO_ENTRY}:
        raise RuntimeError(f"Unexpected new bundle entries: {new_bundle_entries}")
    # ets/modules.abc still legitimately holds the longer *_CALL_AI_TEXT_CALL_TOGGLE key
    if callai_entries != ["ets/modules.abc"]:
        raise RuntimeError(f"Unexpected {CALLAI_BUNDLE_NAME} entries: {callai_entries}")
    if len(so_offsets) != 4 or res_index_off < 0 or libnative_off < 0:
        raise RuntimeError("Missing expected aligned payloads")

    # 4/4 tamper rejection
    tamper_sites = {
        "abc_touch_slot_str": 4096 + CALLAI_STR_OFF + 2,
        "libnative_so": libnative_off + 16,
        "resources_index_touch_zh_cn": res_index_off + 0x565677,
        "sigblock": sb_start + 64,
    }
    tamper_results: dict[str, Any] = {}
    for tname, toff in tamper_sites.items():
        mut = bytearray(final_bytes)
        mut[toff] ^= 0x5A
        tp = wdir / f"tamper_{tname}.hap"
        tp.write_bytes(bytes(mut))
        tr = run_cmd([args.signer, "--in", tp, "--cert-dir", args.cert_dir, "--verify-only"], check=False)
        tp.unlink()
        tout = (tr.stdout + tr.stderr).strip()
        if tr.returncode == 0 and "VERIFY_OK" in tout:
            raise RuntimeError(f"Tamper {tname} was NOT rejected")
        tamper_results[tname] = {"offset": toff, "rejected": True, "rc": tr.returncode}

    disasm_rep: dict[str, Any] = {"skipped": bool(args.skip_disasm)}
    if not args.skip_disasm:
        abc_p = wdir / "verify_r8r9_modules.abc"
        pa_p = wdir / "verify_r8r9_modules.pa"
        abc_p.write_bytes(abc_new)
        run_cmd([args.ark_disasm, "--verbose", abc_p, pa_p])
        new_bundle_lda: list[str] = []
        new_bundle_tbl: list[str] = []
        callai_exact_lda = 0
        ability_lda = 0
        legacy_disasm = 0
        refresh_ui_first_op = ""
        in_refresh_ui = False
        legacy_s = LEGACY_BUNDLE_BYTES.decode("ascii")
        exact_callai = f'lda.str "{CALLAI_BUNDLE_NAME}"'
        with pa_p.open("r", encoding="utf-8", errors="replace") as fp:
            for ln in fp:
                if legacy_s in ln:
                    legacy_disasm += 1
                s = ln.strip()
                if s.startswith(exact_callai) and (len(s) == len(exact_callai) or s[len(exact_callai)].isspace()):
                    callai_exact_lda += 1
                if NEW_BUNDLE_NAME in s:
                    if s.startswith("lda.str"):
                        new_bundle_lda.append(s)
                    else:
                        new_bundle_tbl.append(s)
                if "SettingsMenuExtAbility" in s and s.startswith("lda.str"):
                    ability_lda += 1
                if "TextCallSettingsController.#~@0>#refreshUi(" in s:
                    in_refresh_ui = True
                elif in_refresh_ui and s and not s.startswith("#"):
                    refresh_ui_first_op = s.split()[0]
                    in_refresh_ui = False
        abc_p.unlink(missing_ok=True)
        pa_p.unlink(missing_ok=True)
        tbl_joined = "\n".join(new_bundle_tbl)
        if (
            legacy_disasm != 0
            or callai_exact_lda != 0
            or len(new_bundle_lda) != 3
            or len(new_bundle_tbl) != 2
            or "0x559f5e" not in tbl_joined
            or "0x57f2eb" not in tbl_joined
            or ability_lda != 1
            or refresh_ui_first_op != "returnundefined"
        ):
            raise RuntimeError(
                f"ark_disasm check failed: legacy={legacy_disasm} callai_lda={callai_exact_lda} "
                f"new_lda={len(new_bundle_lda)} new_tbl={len(new_bundle_tbl)} "
                f"ability_lda={ability_lda} refresh_op={refresh_ui_first_op!r}"
            )
        disasm_rep.update({
            "legacy_hits": 0,
            "callai_exact_lda_count": 0,
            "new_bundle_lda_count": len(new_bundle_lda),
            "new_bundle_table_offsets": ["0x559f5e", "0x57f2eb"],
            "ability_lda_count": ability_lda,
            "refresh_ui_first_opcode": refresh_ui_first_op,
        })

    args.out_hap.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(out_r1, args.out_hap)

    rep: dict[str, Any] = {
        "status": "PASS",
        "in_hap": {"filename": args.in_hap.name, "bytes": in_sz, "sha256": in_sha},
        "out_hap": {"filename": args.out_hap.name, "bytes": sz1, "sha256": h1, "r1_eq_r2": True},
        "signing_time": args.signing_time,
        "verify_only": ver_line,
        "cms_profile": {
            "bundle_name": bi["bundle-name"],
            "app_identifier": bi["app-identifier"],
            "apl": bi["apl"],
            "acls_count": len(prof["acls"]["allowed-acls"]),
        },
        "bin_home": bin_home_rep,
        "modules_abc": abc_rep,
        "alignment": {
            "modules_abc_offset": 4096,
            "resources_index_offset": res_index_off,
            "resources_index_mod4096": res_index_off % 4096,
            "so_offsets": so_offsets,
        },
        "resources_index": ri_rep,
        "external_info": ext_rep,
        "page_info": page_rep,
        "entry_count": entry_count,
        "legacy_hits_all_entries": 0,
        "old_brand_hits_all_entries": 0,
        "new_bundle_entries": sorted(new_bundle_entries),
        "protected_visual_sha256_preserved": visual_after,
        "tamper_4_of_4_rejected": tamper_results,
        "ark_disasm": disasm_rep,
    }
    args.report_json.parent.mkdir(parents=True, exist_ok=True)
    args.report_json.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"[SETTINGS R8-r9 PASS] bytes={sz1} sha256={h1} R1==R2=True "
        f"abc_str={abc_rep['callai_slot_status']} refresh_ui={abc_rep['refresh_ui_status']} "
        f"ri_replaced={ri_rep['replaced_count']} ext={ext_rep['before_count']}->{ext_rep['after_count']} "
        f"tamper=4/4 BIN_HOME=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
