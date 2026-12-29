#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""R8-r9 Lane G P2: Reproducible, idempotent Settings.hap patcher & deterministic v3.2 resigner.

Derived from patch_and_resign_settings_r8r7.py (which remains untouched).
Applies strictly verified changes on top of the R8-r8 .130 SP10 Settings.hap:
  1. ets/modules.abc (Panda 24.0.0.0):
     - In-place redirect dormant AccessibilityTextCallPage bundle string @ 0x559F5E
       (0x3B + "com.huawei.hmos.callaiservice" + 0x00, 31 B, single u32 pointer ref
       [0x28A60]) to 0x3B + "org.paeoniaos.device.services" + 1 NUL byte (31 B).
     - Leave shared "SettingsUIExtAbility" @ 0x400C6D (22 B) 100% byte-untouched
       (PaeoniaOSDeviceServices exposes a dedicated SettingsUIExtAbility alias backed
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
     to org.paeoniaos.device.services/entry entryKey list.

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
EXPECTED_B000028_IN_SHA256 = "f7619bdf16a229d226062d59d6d77c2e87b761c2729db340c3b40a5eb6ae1111"
EXPECTED_B000029_T4_IN_SHA256 = "210a13a088545dad7e4079b3575099fac34ffe296586223bdfe5af5e75976d53"
EXPECTED_OWNER_ID = "5765880207852919475"
DEFAULT_SIGNING_TIME = "261218000000Z"

LEGACY_BUNDLE_BYTES = b"com." + b"dijun." + b"control"
LEGACY_CAMEL_BYTES = b"Dijun" + b"Control"
NEW_BUNDLE_NAME = "org.paeoniaos.device.services"
CALLAI_BUNDLE_NAME = "com.huawei.hmos.callaiservice"
SMARTKEY_BUNDLE_NAME = "com.huawei.hmos.hwquickaccessmenu"
SMARTKEY_ENTRY_KEY = "fingerprint_key_shortcuts_settings"
ACTIVE_SLOT_ENTRY_KEY = "car_rescue_assist_entry"
TOUCH_SLOT_ENTRY_KEY = "accessibility_text_call"
DISPLAY_COLOR_ENTRY_KEY = "forced_landscape"
DISPLAY_COLOR_PARENT_KEY = "display_settings"
DISPLAY_COLOR_ABILITY_NAME = "DisplayColorExtAbility"
RESTORES_BUNDLE_NAME = "com.huawei.hmos.restores"
RESTORES_ENTRY_KEY = "application_restore_settings"

# Existing R8-r7 anchors preserved in ets/modules.abc
BUNDLE_STR_OFF = 0x57F2EB
BUNDLE_STR_EXPECTED = bytes([(len(NEW_BUNDLE_NAME) << 1) | 1]) + NEW_BUNDLE_NAME.encode("utf-8") + b"\x00" * 3
ABILITY_ANCHOR_OFF = 0x57F30C
ABILITY_ANCHOR_BYTES = b"\x2dSettingsMenuExtAbility\x00\x00\x00"
BUNDLE_PTR_REFS_EXPECTED = [0x2FA48]

# Shared ability string MUST remain untouched (shared with PadCockpitSetting & FingerprintKeyShortcutsSettings)
SHARED_UIEXT_ABILITY_OFF = 0x400C6D
SHARED_UIEXT_ABILITY_BYTES = b"\x29SettingsUIExtAbility\x00"

# New R8-r9 in-place string redirect for AccessibilityTextCallPage
CALLAI_STR_OFF = 0x559F5E
CALLAI_STR_OLD = bytes([(len(CALLAI_BUNDLE_NAME) << 1) | 1]) + CALLAI_BUNDLE_NAME.encode("utf-8") + b"\x00"
CALLAI_STR_NEW = bytes([(len(NEW_BUNDLE_NAME) << 1) | 1]) + NEW_BUNDLE_NAME.encode("utf-8") + b"\x00"
CALLAI_PTR_REFS_EXPECTED = [0x28A60]

# TextCallSettingsController.#~@0>#refreshUi first instruction: lda a2 (60 0c) -> returnundefined; nop (65 d5)
REFRESH_UI_OFF = 0x9F4D21
REFRESH_UI_OLD = b"\x60\x0c"
REFRESH_UI_NEW = b"\x65\xd5"
REFRESH_UI_TAIL_ANCHOR = bytes.fromhex("42001894fb140251")

# b000029 Track 4: Static Display & Brightness -> Xiaomi Multi-Panel Color (DisplayColorExtAbility)
# Reuses dormant phone-hidden display_settings/forced_landscape UIExtension slot with zero length change.
DISPLAY_COLOR_NEEDHIDE_OFF = 0xAD880D
DISPLAY_COLOR_NEEDHIDE_OLD = b"\x7e\x04"  # ldexternalmodulevar 0x4
DISPLAY_COLOR_NEEDHIDE_NEW = b"\x03\x64"  # ldfalse; return
DISPLAY_COLOR_NEEDHIDE_TAIL = bytes.fromhex("6100fe0963606000")

DISPLAY_COLOR_LIT_HEAD_OFF = 0x6BE55B
DISPLAY_COLOR_LIT_HEAD_ANCHOR = bytes.fromhex("1400000005bc9a350002")
DISPLAY_COLOR_LIT_RESID_OFF = 0x6BE565
DISPLAY_COLOR_LIT_RESID_OLD = struct.pack("<I", 50332345)  # 0x030002b9
DISPLAY_COLOR_LIT_RESID_NEW = struct.pack("<I", 50334602)  # 0x03000b8a (zero prior refs)
DISPLAY_COLOR_LIT_TAIL_ANCHOR = bytes.fromhex("05c09a35000213270000")
DISPLAY_COLOR_LIT_PTR_REFS_EXPECTED = [0x3D268]

DISPLAY_COLOR_BUNDLE_LDA_OFF = 0xAD3CC1
DISPLAY_COLOR_BUNDLE_LDA_OLD = b"\x3e\x91\x67"  # lda.str "com.ohos.sceneboard"
DISPLAY_COLOR_BUNDLE_LDA_NEW = b"\x3e\xb0\xad"  # lda.str "org.paeoniaos.device.services" (Region 0 0xadb0 -> 0x57f2eb)
DISPLAY_COLOR_BUNDLE_LDA_TAIL = bytes.fromhex("43001750033ef5a1")

DISPLAY_COLOR_ABILITY_STR_OFF = 0x57063C
DISPLAY_COLOR_ABILITY_STR_OLD = b"\x3bLandScapeWindowSettingAbility\x00"
DISPLAY_COLOR_ABILITY_STR_NEW = (
    bytes([(len(DISPLAY_COLOR_ABILITY_NAME) << 1) | 1])
    + DISPLAY_COLOR_ABILITY_NAME.encode("utf-8")
    + b"\x00" * 8
)
DISPLAY_COLOR_ABILITY_PTR_REFS_EXPECTED = [0x2CB5C]

DISPLAY_COLOR_FLC_INIT_OFF = 0xADAFCB
DISPLAY_COLOR_FLC_INIT_OLD = b"\x60\x06"  # lda a2
DISPLAY_COLOR_FLC_INIT_NEW = b"\x65\xd5"  # returnundefined; nop
DISPLAY_COLOR_FLC_INIT_TAIL = bytes.fromhex("4200dc69dd02dc69")

DISPLAY_COLOR_FLC_DESTROY_OFF = 0xADAF87
DISPLAY_COLOR_FLC_DESTROY_OLD = b"\x7e\x02"  # ldexternalmodulevar 0x2
DISPLAY_COLOR_FLC_DESTROY_NEW = b"\x65\xd5"  # returnundefined; nop
DISPLAY_COLOR_FLC_DESTROY_TAIL = bytes.fromhex("6100fe0909576000")

# Preserved OOBE WLAN skip bytecode patches (9 sites verified against .130 SP10 baseline)
PRESERVE_OOBE_WIFI_ANCHORS: dict[str, tuple[int, bytes]] = {
    "OOBE_WS_1": (0xC4BA05, bytes.fromhex("d5d5")),
    "OOBE_WS_2": (0xC4BA5F, bytes.fromhex("02d5")),
    "OOBE_WS_3": (0xC4BC7A, bytes.fromhex("026102d5d5d5d5d5")),
    "OOBE_WS_4": (0xC4BD43, bytes.fromhex("026100d5d5d5d5d5")),
    "OOBE_WE_1": (0xD49755, bytes.fromhex("d5d5")),
    "OOBE_WE_2": (0xD4979A, bytes.fromhex("02d5d5d5d5d5")),
    "OOBE_WE_3": (0xD497C3, bytes.fromhex("d5d5")),
    "OOBE_WE_4": (0xD497FE, bytes.fromhex("d5d5")),
    "OOBE_WE_5": (0xD4985C, bytes.fromhex("d5d5")),
}

assert len(CALLAI_STR_OLD) == 31 and len(CALLAI_STR_NEW) == 31
assert len(REFRESH_UI_OLD) == 2 and len(REFRESH_UI_NEW) == 2
assert len(BUNDLE_STR_EXPECTED) == 33 and BUNDLE_STR_OFF + len(BUNDLE_STR_EXPECTED) == ABILITY_ANCHOR_OFF
assert len(DISPLAY_COLOR_ABILITY_STR_OLD) == 31 and len(DISPLAY_COLOR_ABILITY_STR_NEW) == 31
assert len(DISPLAY_COLOR_NEEDHIDE_OLD) == 2 and len(DISPLAY_COLOR_NEEDHIDE_NEW) == 2
assert len(DISPLAY_COLOR_BUNDLE_LDA_OLD) == 3 and len(DISPLAY_COLOR_BUNDLE_LDA_NEW) == 3
assert len(DISPLAY_COLOR_LIT_RESID_OLD) == 4 and len(DISPLAY_COLOR_LIT_RESID_NEW) == 4
assert len(DISPLAY_COLOR_FLC_INIT_OLD) == 2 and len(DISPLAY_COLOR_FLC_INIT_NEW) == 2
assert len(DISPLAY_COLOR_FLC_DESTROY_OLD) == 2 and len(DISPLAY_COLOR_FLC_DESTROY_NEW) == 2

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

# b000029 Track 4: resId 0x03000b8a (50334602, zero prior refs in Settings.hap)
# Exact 24-byte equal-length replacements for Xiaomi Multi-Panel Color across 5 locales.
RESTOOL_DISPLAY_COLOR_REC_OFF = 0x76E3D
RESTOOL_DISPLAY_COLOR_RID = 0x03000B8A
RESTOOL_DISPLAY_COLOR_REC_SZ = 212
RESTOOL_DISPLAY_COLOR_LOCALE_CNT = 25

DISPLAY_COLOR_REPLACEMENTS: tuple[tuple[str, int, int, bytes, bytes], ...] = (
    ("zh_CN", 30, 0x579199, "\u9009\u62e9\u6570\u636e\u6e05\u9664\u65b9\u5f0f".encode("utf-8"),
     "\u5c0f\u7c73\u5c4f\u5e55\u591a\u5c4f\u540c\u8272".encode("utf-8")),
    ("zh_HK", 31, 0x597ECD, "\u9078\u64c7\u6578\u64da\u6e05\u9664\u65b9\u5f0f".encode("utf-8"),
     "\u5c0f\u7c73\u87a2\u5e55\u591a\u5c4f\u540c\u8272".encode("utf-8")),
    ("zh_TW", 32, 0x5B7617, "\u9078\u53d6\u8cc7\u6599\u6e05\u9664\u65b9\u5f0f".encode("utf-8"),
     "\u5c0f\u7c73\u87a2\u5e55\u591a\u5c4f\u540c\u8272".encode("utf-8")),
    ("default", 2, 0x12AF52, b"Choose how to erase data", b"Xiaomi Multi-Panel Color"),
    ("en_GB", 6, 0x1EF633, b"Choose how to erase data", b"Xiaomi Multi-Panel Color"),
)

for _loc, _cid, _loff, _ob, _nb in DISPLAY_COLOR_REPLACEMENTS:
    assert len(_ob) == len(_nb) == 24 and _ob != _nb, f"Non-24B display color replacement for {_loc}"

# ==================== Wave S2 Stage B: Hide top hub + 5 native category slots ====================
# NOTE on slot 4 (PrivacyPurifyExtAbility):
#   Uses primary EmergencyRescueReminderPage @ 0x580047 (2B ULEB128 0x89 0x01 -> 1B ULEB128 0x2f
#   + NUL pad, single ref [0x2fcd8], 71 B total slot), verified rc=0 & stderr='' in Panda 24.0.0.0
#   ark_disasm --verbose once both 4-byte `nop; lda.str` sequences at 0xbe483e and 0xbe4ca4 are
#   fully overwritten (`02 64 d5 d5` / `03 64 d5 d5`) so zero orphan opcode bytes remain.
STAGE_B_ENTRY_KEYS: tuple[str, ...] = (
    "system_ai_models",
    "eid_detail_entry",
    "virtual_touchpad_entry",
    "emergency_rescue_reminder_entry",
    "multi_screen_collaboration_entry",
)
TURBO_CHARGE_ENTRY_KEY = "turbo_charge_settings"
QUICKPAY_ENTRY_KEY = "quick_pay"
QUICKPAY_BUNDLE_NAME = "com.huawei.hmos.quickpay"
HMMODEL_BUNDLE_NAME = "com.huawei.hmos.hmmodelfoundation"
BATTERY_CARE_BUNDLE_NAME = "com.huawei.batterycare"
SCENEBOARD_BUNDLE_NAME = "com.ohos.sceneboard"
EMERGENCY_COMM_BUNDLE_NAME = "com.huawei.hmos.emergencycommunication"
STAGE_B_ABILITY_NAMES: tuple[str, ...] = (
    "BatteryExtAbility",
    "AndroidCompatExtAbility",
    "AudioHapticsExtAbility",
    "PrivacyPurifyExtAbility",
    "SystemToolsExtAbility",
)
STAGE_B_OLD_ABILITY_NAMES: tuple[str, ...] = (
    "com.huawei.hmos.hmmodelfoundation",
    "com.huawei.hmos.esim.EidDetailUIExtAbility",
    "VirtualTouchpadUIExtAbility",
    "EmergencyRescueSettingAbility",
    "MultiScreenCollaborationExtAbility",
)

def _encode_panda_str_slot(name: str, total_len: int) -> bytes:
    nb = name.encode("utf-8")
    payload = bytes([(len(nb) << 1) | 1]) + nb + b"\x00"
    if len(payload) > total_len:
        raise ValueError(f"Ability name {name!r} ({len(payload)} B) exceeds slot {total_len} B")
    return payload + b"\x00" * (total_len - len(payload))

# Hide top-level car_rescue_assist_entry (SystemPageMenuManager.isCarRescueAssistsNotSupport)
# Overwrites full 4B `d5 3e b0 ad` (`nop; lda.str 0xadb0`) -> `02 64 d5 d5` (`ldtrue; return; nop; nop`).
# Keeps 0x57F2EB (org.paeoniaos.device.services, Region 0 ID16 0xADB0) 100% untouched.
HIDE_CAR_RESCUE_OFF = 0xBE483E
HIDE_CAR_RESCUE_OLD = b"\xd5\x3e\xb0\xad"
HIDE_CAR_RESCUE_NEW = b"\x02\x64\xd5\xd5"
HIDE_CAR_RESCUE_TAIL = bytes.fromhex("61007e086102fe09")

# Keep MultiWindowForceSwitchPage (0x5832cc) untouched when primary 0x580047 succeeds
UNTOUCHED_MWFS_STR_OFF = 0x5832CC
UNTOUCHED_MWFS_STR_BYTES = b"\x49MultiWindowForceSwitchSettingAbility\x00"

# Keep live TurboChargePage (com.huawei.batterycare / TurboChargeUIExtAbility) 100% untouched (P0-2)
UNTOUCHED_TURBO_BUNDLE_LDA_OFF = 0xA6E549
UNTOUCHED_TURBO_BUNDLE_LDA_BYTES = b"\x3e\x9f\x9b"
UNTOUCHED_TURBO_ABILITY_STR_OFF = 0x567DE6
UNTOUCHED_TURBO_ABILITY_STR_BYTES = b"\x2fTurboChargeUIExtAbility\x00"

# Keep live QuickPaySettings (installed HwQuickPay / com.huawei.hmos.quickpay) 100% untouched (R1 P1-1)
UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF = 0xBADA39
UNTOUCHED_QUICKPAY_BUNDLE_LDA_BYTES = b"\x3e\xf2\xaf"
UNTOUCHED_QUICKPAY_ABILITY_STR_OFF = 0x58227A
UNTOUCHED_QUICKPAY_ABILITY_STR_BYTES = b"\x29QuickPayUIExtAbility\x00"

# Keep SystemPage.#*@7*#needHide (0xBC3F88) untouched so system_ai_model stays hidden in SystemPage
# while UriCheckUtils.#~@0>@1*#^d (0xD669C6) is independently patched to ldfalse; return; nop (R1 P1-2)
UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF = 0xBC3F88
UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_BYTES = b"\x7e\x24\x61\x00"

# Deduplicated L_ESSlotNumberAnnotation items (4617 & 1606 refs): MUST stay 100% untouched.
# SystemAIModelsPage.#*#c3852 repoints only its private method_item tag=0x6 pointer @ 0x1A967E (4 -> 5).
UNTOUCHED_ANN_SLOT4_OFF = 0x9AD418
UNTOUCHED_ANN_SLOT4_BYTES = bytes.fromhex("04000100279853000400000037")
UNTOUCHED_ANN_SLOT5_OFF = 0x9A8D7F
UNTOUCHED_ANN_SLOT5_BYTES = bytes.fromhex("04000100279853000500000037")
C3852_SLOTNUM_TAG6_VAL_OFF = 0x1A967E
C3852_SLOTNUM_TAG6_OLD = struct.pack("<I", UNTOUCHED_ANN_SLOT4_OFF)
C3852_SLOTNUM_TAG6_NEW = struct.pack("<I", UNTOUCHED_ANN_SLOT5_OFF)
C3852_SLOTNUM_TAG6_TAIL = bytes.fromhex("000505ffff4b9535")

# Empirical ArkTS ProfileTypeInfo IC slot width map (verified across all 251 opcodes in Settings.hap).
ARKTS_IC_SLOT_WIDTHS: dict[str, int] = {
    # 1-slot IC opcodes
    "add2": 1,
    "and2": 1,
    "ashr2": 1,
    "callruntime.isfalse": 1,
    "callruntime.istrue": 1,
    "createarraywithbuffer": 1,
    "createemptyarray": 1,
    "createobjectwithbuffer": 1,
    "dec": 1,
    "defineclasswithbuffer": 1,
    "definefunc": 1,
    "definemethod": 1,
    "div2": 1,
    "eq": 1,
    "exp": 1,
    "greater": 1,
    "greatereq": 1,
    "inc": 1,
    "isin": 1,
    "less": 1,
    "lesseq": 1,
    "mod2": 1,
    "mul2": 1,
    "neg": 1,
    "not": 1,
    "noteq": 1,
    "or2": 1,
    "shl2": 1,
    "shr2": 1,
    "stricteq": 1,
    "strictnoteq": 1,
    "sub2": 1,
    "supercallspread": 1,
    "supercallthisrange": 1,
    "tonumber": 1,
    "tonumeric": 1,
    "tryldglobalbyname": 1,
    "xor2": 1,
    # 2-slot IC opcodes
    "apply": 2,
    "callarg0": 2,
    "callarg1": 2,
    "callargs2": 2,
    "callargs3": 2,
    "callrange": 2,
    "callruntime.definefieldbyindex": 2,
    "callruntime.definefieldbyvalue": 2,
    "callruntime.definepropertybyindex": 2,
    "callruntime.ldprivateproperty": 2,
    "callruntime.stprivateproperty": 2,
    "callthis0": 2,
    "callthis0withname": 2,
    "callthis1": 2,
    "callthis1withname": 2,
    "callthis2": 2,
    "callthis2withname": 2,
    "callthis3": 2,
    "callthis3withname": 2,
    "callthisrange": 2,
    "callthisrangewithname": 2,
    "definepropertybyname": 2,
    "getiterator": 2,
    "instanceof": 2,
    "ldglobalvar": 2,
    "ldobjbyindex": 2,
    "ldobjbyname": 2,
    "ldobjbyvalue": 2,
    "ldsuperbyname": 2,
    "newobjapply": 2,
    "newobjrange": 2,
    "stglobalvar": 2,
    "stobjbyindex": 2,
    "stobjbyname": 2,
    "stobjbyvalue": 2,
    "stownbyindex": 2,
    "stownbyname": 2,
    "stownbyvalue": 2,
    "stownbyvaluewithnameset": 2,
    "stsuperbyname": 2,
    "trystglobalbyname": 2,
    "typeof": 2,
}

# Hex-immediate opcodes whose first operand is NOT an IC ProfileTypeInfo slot index.
ARKTS_NON_IC_HEX_IMM_OPS: frozenset[str] = frozenset({
    "asyncfunctionenter",
    "asyncfunctionreject",
    "asyncfunctionresolve",
    "callruntime.callinit",
    "callruntime.createprivateproperty",
    "callruntime.defineprivateproperty",
    "callruntime.definesendableclass",
    "callruntime.ldlazymodulevar",
    "callruntime.ldlazysendablemodulevar",
    "callruntime.ldsendableclass",
    "callruntime.ldsendableexternalmodulevar",
    "callruntime.ldsendablelocalmodulevar",
    "callruntime.ldsendablevar",
    "callruntime.newobjapply",
    "callruntime.newsendableenv",
    "callruntime.notifyconcurrentresult",
    "callruntime.stsendablevar",
    "callruntime.supercallforwardallargs",
    "callruntime.topropertykey",
    "callruntime.wideldlazymodulevar",
    "copyrestargs",
    "createobjectwithexcludedkeys",
    "deprecated.ldlexenv",
    "dynamicimport",
    "fldai",
    "getmodulenamespace",
    "getresumemode",
    "getunmappedargs",
    "ldai",
    "ldbigint",
    "ldexternalmodulevar",
    "ldlexvar",
    "ldlocalmodulevar",
    "newlexenv",
    "newlexenvwithname",
    "resumegenerator",
    "stclasstoglobalrecord",
    "stconsttoglobalrecord",
    "stlettoglobalrecord",
    "stlexvar",
    "stmodulevar",
    "throw.ifsupernotcorrectcall",
    "wide.callrange",
    "wide.callthisrange",
    "wide.copyrestargs",
    "wide.createobjectwithexcludedkeys",
    "wide.ldexternalmodulevar",
    "wide.ldlexvar",
    "wide.ldlocalmodulevar",
    "wide.newlexenv",
    "wide.newlexenvwithname",
    "wide.newobjrange",
    "wide.stlexvar",
    "wide.stmodulevar",
    "wide.supercallarrowrange",
    "wide.supercallthisrange",
})

_RE_PA_SLOT_NUMBER = re.compile(r"u32\s+SlotNumber\s*\{\s*(0x[0-9a-fA-F]+|\d+)\s*\}")
_RE_PA_HEX_IMM_INS = re.compile(r"^\t([a-z0-9_.]+)\s+(0x[0-9a-fA-F]+)(?:,|\s|$)")
_RE_PA_OFFSET_TAG = re.compile(r"#\s*offset:\s*(0x[0-9a-fA-F]+)\b")

PATCHED_IC_AUDIT_BASE_METHODS: tuple[str, ...] = (
    "TextCallSettingsController.#~@0>#refreshUi(",
)
PATCHED_IC_AUDIT_DC_METHODS: tuple[str, ...] = (
    "LandscapeStartSettingPage.#*#l3479(",
    "DisplaySettingController.#~@1>@3*#needHide^5(",
    "ForcedLandscapeController.#~@0>#init(",
    "ForcedLandscapeController.#~@0>#destroy(",
)
PATCHED_IC_AUDIT_STAGE_B_METHODS: tuple[str, ...] = (
    "SystemPageMenuManager.#~@0>#isCarRescueAssistsNotSupport(",
    "MoreBatterySettingsController.#~@0>#setMenu(",
    "MoreBatterySettingsController.#~@0>@1*#onItemClick(",
    "SystemAIModelsPage.func_main_0(",
    "SystemAIModelsPage.#*#b3852(",
    "SystemAIModelsPage.#*#c3852(",
    "UriCheckUtils.#~@0>@1*#^d(",
    "ApplicationPage.#*@8*#needHide(",
    "ApplicationPage.#*#d3282(",
    "EIDDetailPage.func_main_0(",
    "SystemPage.#*@3*#needHide(",
    "VirtualTouchpadController.#~@0>#init(",
    "VirtualTouchpadController.#~@0>#destroy(",
    "VirtualTouchpadPage.#*#z3819(",
    "SystemPageMenuManager.#~@0>#isEmergencyRescueReminderNotSupported(",
    "EmergencyRescueReminderPage.func_main_0(",
    "SystemPage.#*@8*#needHide(",
    "SystemPage.#*#h3898(",
    "MultiScreenCollaborationPage.func_main_0(",
)


def audit_pa_ic_slot_bounds(
    pa_lines: Any,
    required_methods: tuple[str, ...],
    patched_code_offsets: set[int] | None = None,
    strict_no_overlap_methods: tuple[str, ...] = ("SystemAIModelsPage.#*#c3852(",),
) -> dict[str, dict[str, Any]]:
    """Fail-closed IC slot bounds gate over ark_disasm --verbose output.

    For every method matching required_methods OR containing any instruction at
    patched_code_offsets:
      1. Requires a preceding L_ESSlotNumberAnnotation `u32 SlotNumber { N }`.
      2. Classifies every leading-hex-imm instruction (rejects unknown opcodes).
      3. Enforces `0 <= slot` and `slot + width <= SlotNumber` for every IC slot.
      4. Enforces zero overlapping IC slot ranges on rewritten strict_no_overlap_methods.
    """
    code_offs = set(patched_code_offsets or ())
    matched_offs: set[int] = set()
    audited: dict[str, dict[str, Any]] = {}

    pending_slot_num: int | None = None
    in_fn = False
    in_code = False
    cur_hdr = ""
    cur_slot_num: int | None = None
    cur_req_hits: list[str] = []
    cur_off_hits: list[int] = []
    cur_hex_ops: list[tuple[str, int, str]] = []

    def _finalize() -> None:
        if not cur_req_hits and not cur_off_hits:
            return
        if cur_slot_num is None:
            raise RuntimeError(f"IC slot gate FAIL: missing L_ESSlotNumberAnnotation before {cur_hdr}")
        max_slot_end = 0
        ic_count = 0
        used_slots: dict[int, str] = {}
        overlaps: list[str] = []
        for op, slot, off_s in cur_hex_ops:
            if op in ARKTS_NON_IC_HEX_IMM_OPS:
                continue
            if op not in ARKTS_IC_SLOT_WIDTHS:
                raise RuntimeError(
                    f"IC slot gate FAIL: unclassified hex-imm opcode {op!r} @ {off_s} in {cur_hdr}"
                )
            width = ARKTS_IC_SLOT_WIDTHS[op]
            # ArkCompiler sentinel INVALID_SLOT_INDEX (0xff / 0xffff) when table saturates
            if (slot == 0xFF and cur_slot_num >= 0x100) or (slot == 0xFFFF and cur_slot_num >= 0x10000):
                continue
            end_slot = slot + width
            if slot < 0 or end_slot > cur_slot_num:
                raise RuntimeError(
                    f"IC slot bounds overflow in {cur_hdr}: {op} slot={slot:#x} width={width} "
                    f"end={end_slot} > SlotNumber={cur_slot_num} ({cur_slot_num:#x}) @ {off_s}"
                )
            if end_slot > max_slot_end:
                max_slot_end = end_slot
            ic_count += 1
            for s_idx in range(slot, end_slot):
                tag = f"{op}@{off_s}"
                if s_idx in used_slots:
                    overlaps.append(f"slot {s_idx:#x}: {used_slots[s_idx]} vs {tag}")
                else:
                    used_slots[s_idx] = tag
        if any(mk in cur_hdr for mk in strict_no_overlap_methods) and overlaps:
            raise RuntimeError(f"IC slot overlap in {cur_hdr}: {overlaps}")
        keys = cur_req_hits if cur_req_hits else [cur_hdr.split("(")[0].split()[-1] + "("]
        rec = {
            "slot_number": cur_slot_num,
            "max_slot_end": max_slot_end,
            "ic_instr_count": ic_count,
            "overlap_count": len(overlaps),
            "patched_offsets": [hex(x) for x in sorted(cur_off_hits)],
            "ok": True,
        }
        for k in keys:
            audited[k] = rec
        matched_offs.update(cur_off_hits)

    for ln in pa_lines:
        if not in_fn:
            if "SlotNumber" in ln:
                ms = _RE_PA_SLOT_NUMBER.search(ln)
                if ms:
                    pending_slot_num = int(ms.group(1), 0)
            elif ln.startswith(".function "):
                in_fn = True
                in_code = False
                cur_hdr = ln.strip()
                cur_slot_num = pending_slot_num
                pending_slot_num = None
                cur_req_hits = [m for m in required_methods if m in cur_hdr]
                cur_off_hits = []
                cur_hex_ops = []
        else:
            if ln.startswith("}"):
                _finalize()
                in_fn = False
                in_code = False
            elif ln.startswith("#   CODE:"):
                in_code = True
            elif ln.startswith("#   LINE_NUMBER_TABLE:") or ln.startswith("#   CATCH_ALL"):
                in_code = False
            elif in_code and ln.startswith("\t"):
                off_s = "?"
                mo = _RE_PA_OFFSET_TAG.search(ln)
                if mo:
                    off_s = mo.group(1)
                    off_i = int(off_s, 16)
                    if off_i in code_offs:
                        cur_off_hits.append(off_i)
                mi = _RE_PA_HEX_IMM_INS.match(ln)
                if mi:
                    cur_hex_ops.append((mi.group(1), int(mi.group(2), 16), off_s))

    missing_methods = [m for m in required_methods if m not in audited]
    if missing_methods:
        raise RuntimeError(f"IC slot gate FAIL: required patched methods not found in .pa: {missing_methods}")
    unmatched_offs = sorted(code_offs - matched_offs)
    if unmatched_offs:
        raise RuntimeError(
            f"IC slot gate FAIL: patched code offsets not matched to any .function in .pa: {[hex(x) for x in unmatched_offs]}"
        )
    return audited

STAGE_B_BYTE_PATCHES: tuple[tuple[str, int, bytes, bytes, bytes], ...] = (
    # (site_name, offset, old_bytes, new_bytes, tail_anchor_after_patch)
    ("hide_car_rescue", HIDE_CAR_RESCUE_OFF, HIDE_CAR_RESCUE_OLD, HIDE_CAR_RESCUE_NEW, HIDE_CAR_RESCUE_TAIL),
    # Slot 1: battery / more_battery_settings -> SystemAIModelsPage (uninstalled com.huawei.hmos.hmmodelfoundation) -> BatteryExtAbility
    # Preserves live com.huawei.batterycare (TurboChargePage) AND installed com.huawei.hmos.quickpay (QuickPaySettings) 100% stock.
    ("bat_needhide", 0xA774E6, b"\x65", b"\xd5", bytes.fromhex("6007420c62736100")),
    ("bat_click", 0xA7767B, bytes.fromhex("4202929b"), bytes.fromhex("420272b1"), bytes.fromhex("61026001de04c554")),
    # SystemAIModelsPage.func_main_0: lda.str 0xb176 -> 0xadb0 (bundleName), lda.str 0x7289 -> 0xb176 (abilityName slot @ 0x584413)
    ("bat_bundle_lda", 0xBBFA92, bytes.fromhex("3e76b13d103e8972"), bytes.fromhex("3eb0ad3d103e76b1"), bytes.fromhex("3d207e026102fe09")),
    # SystemAIModelsPage.#*#b3852: PageType.PAGE_TYPE_STANDARD (0x8f76) -> PAGE_TYPE_CUSTOM (0x8f51)
    # Matches all other CommonUIExtensionSettings slots so SettingPage fallback also routes to pageCustom.
    ("bat_pagetype_custom", 0xBBF94D, bytes.fromhex("4205768f"), bytes.fromhex("4205518f"), bytes.fromhex("dc071550000709fa")),
    # SystemAIModelsPage.#*#c3852: null-safe guard (if (!a3) a3 = {}; a3.bundleName = lexvar(0,1); a3.abilityName = lexvar(0,2); return a3)
    # Canonical monotonic IC slots: callruntime.istrue 0x0 ([0]), stobjbyname 0x1 ([1,2]), stobjbyname 0x3 ([3,4]) -> end=5 <= SlotNumber(5)
    (
        "bat_param_nullsafe",
        0xBBF971,
        bytes.fromhex("3c106100fe0973b1600043001750043c206100fe0974b160004302fe5f04600464"),
        bytes.fromhex("6004fb130051050461043c1043011750043c204303fe5f04600464d5d5d5d5d5d5"),
        bytes.fromhex("0d06bc0100090160"),
    ),
    # Repoint ONLY c3852's private method_item tag=0x6 pointer (0x9AD418 SlotNumber=4 -> existing 0x9A8D7F SlotNumber=5);
    # both deduplicated annotation items remain 100% untouched.
    (
        "bat_c3852_slotnum_5",
        C3852_SLOTNUM_TAG6_VAL_OFF,
        C3852_SLOTNUM_TAG6_OLD,
        C3852_SLOTNUM_TAG6_NEW,
        C3852_SLOTNUM_TAG6_TAIL,
    ),
    # UriCheckUtils.#~@0>@1*#^d (SYSTEM_AI_MODELS_ENTRY): ldfalse; return; nop -> external URI / ExportPageController unblocked
    ("bat_uricheck_allow", 0xD669C6, b"\xfb\x15\x0f", b"\x03\x64\xd5", bytes.fromhex("6100fe09df476000")),
    ("bat_title_resid", 0x6A12DE, struct.pack("<I", 0x030003CE), struct.pack("<I", 0x03000371), bytes.fromhex("05c09a3500021327")),
    # Slot 2: application_and_service_settings / AppAccService -> EIDDetailPage -> AndroidCompatExtAbility
    ("and_needhide", 0xA67605, b"\x3c\xf0", b"\x03\x64", bytes.fromhex("2900fb1302510502")),
    ("and_route", 0xA66B6C, bytes.fromhex("4234f59a"), bytes.fromhex("42348690"), bytes.fromhex("dc36d060066006dc")),
    ("and_bundle_lda", 0x9D81C9, b"\x3e\x45\x91", b"\x3e\xb0\xad", bytes.fromhex("3d103e46913d207e")),
    ("and_title_resid", 0x69C286, struct.pack("<I", 0x0300008B), struct.pack("<I", 0x03000EF9), bytes.fromhex("05c09a3500021327")),
    # Slot 3: system_and_updates / virtual_touchpad -> VirtualTouchpadPage -> AudioHapticsExtAbility
    ("aud_needhide", 0xBC3E25, b"\x7e\x24", b"\x03\x64", bytes.fromhex("6100fe09e35f6000")),
    ("aud_vtc_init", 0xBE5770, b"\x60\x08", b"\x65\xd5", bytes.fromhex("fb13005105024d03")),
    ("aud_vtc_destroy", 0xBE56F8, b"\x7e\x03", b"\x65\xd5", bytes.fromhex("6100fe0909576000")),
    ("aud_bundle_lda", 0xB9C844, b"\x3e\x91\x67", b"\x3e\xb0\xad", bytes.fromhex("43081750003e00af")),
    ("aud_title_resid", 0x702D8E, struct.pack("<I", 0x0300068F), struct.pack("<I", 0x03000477), bytes.fromhex("05c09a3500021327")),
    # Slot 4: system_and_updates / emergency_rescue_reminder_entry -> EmergencyRescueReminderPage (0x580047) -> PrivacyPurifyExtAbility
    # Full 4B `d5 3e 75 64` (`nop; lda.str 0x6475`) -> `03 64 d5 d5` (`ldfalse; return; nop; nop`)
    ("prv_needhide", 0xBE4CA4, b"\xd5\x3e\x75\x64", b"\x03\x64\xd5\xd5", bytes.fromhex("61007e056101fe09")),
    ("prv_bundle_lda", 0xB92F0A, b"\x3e\x75\x64", b"\x3e\xb0\xad", bytes.fromhex("3d103e54ae3d207e")),
    ("prv_title_resid", 0x704007, struct.pack("<I", 0x03000225), struct.pack("<I", 0x030010DA), bytes.fromhex("05c09a3500021327")),
    # Slot 5: system_and_updates / system_select_words_entry -> MultiScreenCollaborationPage -> SystemToolsExtAbility
    ("sys_needhide", 0xBC3FC4, b"\x7e\x07", b"\x03\x64", bytes.fromhex("6100fe0902506000")),
    ("sys_route", 0xBC2944, bytes.fromhex("4229b0b1"), bytes.fromhex("4229daa9"), bytes.fromhex("dc2bd060036003dc")),
    ("sys_bundle_lda", 0xB49A5C, b"\x3e\x91\x67", b"\x3e\xb0\xad", bytes.fromhex("3d103edca93d207e")),
    ("sys_title_resid", 0x703C95, struct.pack("<I", 0x03000FF1), struct.pack("<I", 0x03000B58), bytes.fromhex("05c09a3500021327")),
)

STAGE_B_ABILITY_STRINGS: tuple[tuple[str, int, list[int], bytes, bytes], ...] = (
    (
        "bat_ability_str",
        0x584413,
        [0x30960],
        b"\x43com.huawei.hmos.hmmodelfoundation\x00",
        _encode_panda_str_slot("BatteryExtAbility", 35),
    ),
    (
        "and_ability_str",
        0x5595EE,
        [0x288A0],
        b"\x55com.huawei.hmos.esim.EidDetailUIExtAbility\x00",
        _encode_panda_str_slot("AndroidCompatExtAbility", 44),
    ),
    (
        "aud_ability_str",
        0x580DE5,
        [0x2FF88],
        b"\x37VirtualTouchpadUIExtAbility\x00",
        _encode_panda_str_slot("AudioHapticsExtAbility", 29),
    ),
    (
        "prv_ability_str",
        0x580047,
        [0x2FCD8],
        bytes.fromhex("8901") + b"com.huawei.hmos.emergencycommunication.EmergencyRescueSettingAbility\x00",
        _encode_panda_str_slot("PrivacyPurifyExtAbility", 71),
    ),
    (
        "sys_ability_str",
        0x57A788,
        [0x2EAF8],
        b"\x45MultiScreenCollaborationExtAbility\x00",
        _encode_panda_str_slot("SystemToolsExtAbility", 36),
    ),
)

for _sname, _soff, _srefs, _sold, _snew in STAGE_B_ABILITY_STRINGS:
    assert len(_sold) == len(_snew) and _sold != _snew, f"Stage B string length mismatch for {_sname}"

STAGE_B_TITLE_LIT_HEADS: tuple[tuple[str, int], ...] = (
    ("bat_title_head", 0x6A12D6),
    ("and_title_head", 0x69C27E),
    ("aud_title_head", 0x702D86),
    ("prv_title_head", 0x703FFF),
    ("sys_title_head", 0x703C8D),
)
STAGE_B_LIT_HEAD_BYTES = bytes.fromhex("000005bc9a350002")
STAGE_B_AND_SUB_RESID_OFF = 0x69C2C4
STAGE_B_AND_SUB_RESID_BYTES = struct.pack("<I", 0x0300008C)

# Stage B RestoolV2 6 groups x 5 locales = 30 exact equal-length replacements
STAGE_B_RESTOOL_GROUPS: tuple[tuple[str, int, int, int, int, tuple[tuple[str, int, int, bytes, bytes], ...]], ...] = (
    (
        "battery_title", 0x622A9, 0x03000371, 212, 25,
        (
            ("default", 2, 0x1168B0, b"Smart data switching", b"Fast Charge & Bypass"),
            ("en_GB", 6, 0x1E274F, b"Smart data switching", b"Fast Charge & Bypass"),
            ("zh_CN", 30, 0x56D563, "智能使用上网卡".encode("utf-8"), "快充与旁路供电".encode("utf-8")),
            ("zh_HK", 31, 0x58C1E7, "智能使用上網卡".encode("utf-8"), "快充與旁路供電".encode("utf-8")),
            ("zh_TW", 32, 0x5AB4A0, "智慧使用上網卡".encode("utf-8"), "快充與旁路供電".encode("utf-8")),
        ),
    ),
    (
        "android_title", 0x42971, 0x03000EF9, 212, 25,
        (
            ("default", 2, 0x13357F, b"More Themes settings", b"Android Compat Layer"),
            ("en_GB", 6, 0x1F61DE, b"More Themes settings", b"Android Compat Layer"),
            ("zh_CN", 30, 0x57EF8F, "更多主题设置".encode("utf-8"), "安卓兼容环境".encode("utf-8")),
            ("zh_HK", 31, 0x59DED7, "更多主題設定".encode("utf-8"), "安卓相容環境".encode("utf-8")),
            ("zh_TW", 32, 0x5BD79E, "更多主題設定".encode("utf-8"), "安卓相容環境".encode("utf-8")),
        ),
    ),
    (
        "android_subtitle", 0x84D09, 0x0300008C, 212, 25,
        (
            ("default", 2, 0x10EB44, b"Manage which apps can use document acceleration.", b"Manage Android app compatibility & overlay mode."),
            ("en_GB", 6, 0x1DAA95, b"Manage which apps can use document acceleration.", b"Manage Android app compatibility & overlay mode."),
            ("zh_CN", 30, 0x565E4E, "管理可进行文档加速的应用".encode("utf-8"), "管理本机安卓兼容运行环境".encode("utf-8")),
            ("zh_HK", 31, 0x58475C, "管理可進行文件加速的應用程式".encode("utf-8"), "管理本機安卓應用程式相容環境".encode("utf-8")),
            ("zh_TW", 32, 0x5A384E, "管理可進行文件加速的應用程式".encode("utf-8"), "管理本機安卓應用程式相容環境".encode("utf-8")),
        ),
    ),
    (
        "audio_title", 0xAD181, 0x03000477, 212, 25,
        (
            ("default", 2, 0x1193F2, b"Enter the password again", b"Audio & Haptics Controls"),
            ("en_GB", 6, 0x1E4F89, b"Enter the password again", b"Audio & Haptics Controls"),
            ("zh_CN", 30, 0x56FC39, "请再次输入密码".encode("utf-8"), "音频与触感增强".encode("utf-8")),
            ("zh_HK", 31, 0x58E7A2, "請再次輸入密碼".encode("utf-8"), "音訊與觸感增強".encode("utf-8")),
            ("zh_TW", 32, 0x5ADB1E, "請再次輸入密碼".encode("utf-8"), "音訊與觸感增強".encode("utf-8")),
        ),
    ),
    (
        "privacy_title", 0x2FB2D, 0x030010DA, 212, 25,
        (
            ("default", 2, 0x137C02, b"Hardware version", b"Privacy Purifier"),
            ("en_GB", 6, 0x1F9D56, b"Hardware version", b"Privacy Purifier"),
            ("zh_CN", 30, 0x5825CE, "硬件版本".encode("utf-8"), "隐私净化".encode("utf-8")),
            ("zh_HK", 31, 0x5A161A, "硬件版本".encode("utf-8"), "私隱淨化".encode("utf-8")),
            ("zh_TW", 32, 0x5C0FF4, "硬體版本".encode("utf-8"), "隱私淨化".encode("utf-8")),
        ),
    ),
    (
        "system_tools_title", 0x89D65, 0x03000B58, 212, 25,
        (
            ("default", 2, 0x12A498, b"Advanced system options", b"System Tools & Recovery"),
            ("en_GB", 6, 0x1EEBD4, b"Advanced system options", b"System Tools & Recovery"),
            ("zh_CN", 30, 0x5788CE, "系统高级选项".encode("utf-8"), "系统高级工具".encode("utf-8")),
            ("zh_HK", 31, 0x5975B1, "系統進階選項".encode("utf-8"), "系統進階工具".encode("utf-8")),
            ("zh_TW", 32, 0x5B6CCB, "系統進階選項".encode("utf-8"), "系統進階工具".encode("utf-8")),
        ),
    ),
)

for _gname, _groff, _grid, _grsz, _gcnt, _grepls in STAGE_B_RESTOOL_GROUPS:
    for _loc, _cid, _loff, _ob, _nb in _grepls:
        assert len(_ob) == len(_nb) and _ob != _nb, f"Stage B RestoolV2 length mismatch: {_gname}/{_loc}"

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
        raise ValueError("Existing bundle slot @ 0x57F2EB does not match org.paeoniaos.device.services")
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


def patch_display_color_slot_abc(
    abc: bytes,
    *,
    allow_idempotent: bool = False,
    check_oobe_wifi: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Apply b000029 Track 4 static Display & Brightness Xiaomi Multi-Panel Color entry.

    Zero-length-change in-place patches on Panda 24.0.0.0 ets/modules.abc:
      1. DisplaySettingController.#~@1>@3*#needHide^5 @ 0xAD880D -> ldfalse; return
      2. forced_landscape title literal array @ 0x6BE565 -> resId 50334602 (0x03000b8a)
      3. LandscapeStartSettingPage.#*#l3479 @ 0xAD3CC1 -> lda.str "org.paeoniaos.device.services"
      4. LandScapeWindowSettingAbility @ 0x57063C -> DisplayColorExtAbility (31 B NUL-padded)
      5. ForcedLandscapeController.#~@0>#init @ 0xADAFCB & #destroy @ 0xADAF87 -> returnundefined; nop
      6. Recompute Panda Adler-32 checksum at offset 8 & verify OOBE WLAN skip anchors intact.
    """
    if len(abc) < 0x120B400:
        raise ValueError(f"ets/modules.abc unexpectedly small: {len(abc)}")
    if abc[:8] != b"PANDA\x00\x00\x00" or list(abc[12:16]) != [24, 0, 0, 0]:
        raise ValueError("Invalid Panda 24.0.0.0 header in ets/modules.abc")
    stored_adler = struct.unpack_from("<I", abc, 8)[0]
    calc_adler = zlib.adler32(abc[12:]) & 0xFFFFFFFF
    if stored_adler != calc_adler:
        raise ValueError(f"Input Panda Adler-32 mismatch: {stored_adler:#x} != {calc_adler:#x}")

    if check_oobe_wifi:
        for name, (off, exp_b) in PRESERVE_OOBE_WIFI_ANCHORS.items():
            if abc[off : off + len(exp_b)] != exp_b:
                raise ValueError(f"OOBE WLAN skip anchor drift before patch: {name} @ {off:#x}")

    if abc[DISPLAY_COLOR_NEEDHIDE_OFF + 2 : DISPLAY_COLOR_NEEDHIDE_OFF + 2 + len(DISPLAY_COLOR_NEEDHIDE_TAIL)] != DISPLAY_COLOR_NEEDHIDE_TAIL:
        raise ValueError("DisplaySettingController.needHide^5 tail anchor mismatch")
    if abc[DISPLAY_COLOR_LIT_HEAD_OFF : DISPLAY_COLOR_LIT_HEAD_OFF + len(DISPLAY_COLOR_LIT_HEAD_ANCHOR)] != DISPLAY_COLOR_LIT_HEAD_ANCHOR:
        raise ValueError("DisplaySettingController forced_landscape literal head anchor mismatch")
    if abc[DISPLAY_COLOR_LIT_RESID_OFF + 4 : DISPLAY_COLOR_LIT_RESID_OFF + 4 + len(DISPLAY_COLOR_LIT_TAIL_ANCHOR)] != DISPLAY_COLOR_LIT_TAIL_ANCHOR:
        raise ValueError("DisplaySettingController forced_landscape literal tail anchor mismatch")
    lit_refs = _find_token_offsets(abc, struct.pack("<I", DISPLAY_COLOR_LIT_HEAD_OFF))
    if lit_refs != DISPLAY_COLOR_LIT_PTR_REFS_EXPECTED:
        raise ValueError(f"Unexpected literal pointer refs to 0x6BE55B: {[hex(x) for x in lit_refs]}")
    if abc[DISPLAY_COLOR_BUNDLE_LDA_OFF + 3 : DISPLAY_COLOR_BUNDLE_LDA_OFF + 3 + len(DISPLAY_COLOR_BUNDLE_LDA_TAIL)] != DISPLAY_COLOR_BUNDLE_LDA_TAIL:
        raise ValueError("LandscapeStartSettingPage.l3479 tail anchor mismatch")
    abil_refs = _find_token_offsets(abc, struct.pack("<I", DISPLAY_COLOR_ABILITY_STR_OFF))
    if abil_refs != DISPLAY_COLOR_ABILITY_PTR_REFS_EXPECTED:
        raise ValueError(f"Unexpected ability pointer refs to 0x57063C: {[hex(x) for x in abil_refs]}")
    if abc[DISPLAY_COLOR_FLC_INIT_OFF + 2 : DISPLAY_COLOR_FLC_INIT_OFF + 2 + len(DISPLAY_COLOR_FLC_INIT_TAIL)] != DISPLAY_COLOR_FLC_INIT_TAIL:
        raise ValueError("ForcedLandscapeController.init tail anchor mismatch")
    if abc[DISPLAY_COLOR_FLC_DESTROY_OFF + 2 : DISPLAY_COLOR_FLC_DESTROY_OFF + 2 + len(DISPLAY_COLOR_FLC_DESTROY_TAIL)] != DISPLAY_COLOR_FLC_DESTROY_TAIL:
        raise ValueError("ForcedLandscapeController.destroy tail anchor mismatch")

    buf = bytearray(abc)
    sites = (
        ("need_hide_5", DISPLAY_COLOR_NEEDHIDE_OFF, DISPLAY_COLOR_NEEDHIDE_OLD, DISPLAY_COLOR_NEEDHIDE_NEW),
        ("title_resid", DISPLAY_COLOR_LIT_RESID_OFF, DISPLAY_COLOR_LIT_RESID_OLD, DISPLAY_COLOR_LIT_RESID_NEW),
        ("bundle_lda", DISPLAY_COLOR_BUNDLE_LDA_OFF, DISPLAY_COLOR_BUNDLE_LDA_OLD, DISPLAY_COLOR_BUNDLE_LDA_NEW),
        ("ability_str", DISPLAY_COLOR_ABILITY_STR_OFF, DISPLAY_COLOR_ABILITY_STR_OLD, DISPLAY_COLOR_ABILITY_STR_NEW),
        ("flc_init", DISPLAY_COLOR_FLC_INIT_OFF, DISPLAY_COLOR_FLC_INIT_OLD, DISPLAY_COLOR_FLC_INIT_NEW),
        ("flc_destroy", DISPLAY_COLOR_FLC_DESTROY_OFF, DISPLAY_COLOR_FLC_DESTROY_OLD, DISPLAY_COLOR_FLC_DESTROY_NEW),
    )
    statuses: dict[str, str] = {}
    for sname, off, old_b, new_b in sites:
        cur = bytes(buf[off : off + len(old_b)])
        if cur == old_b:
            buf[off : off + len(new_b)] = new_b
            statuses[sname] = "patched"
        elif allow_idempotent and cur == new_b:
            statuses[sname] = "already_patched"
        else:
            raise ValueError(f"Unexpected bytes for {sname} @ {off:#x}: {cur.hex()}")

    if not allow_idempotent and any(st != "patched" for st in statuses.values()):
        raise ValueError(f"Display color slot partially/already patched without --allow-idempotent: {statuses}")

    new_adler = zlib.adler32(memoryview(buf)[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 8, new_adler)
    out = bytes(buf)

    if len(out) != len(abc):
        raise ValueError("modules.abc length changed in display color patch")
    if (zlib.adler32(out[12:]) & 0xFFFFFFFF) != struct.unpack_from("<I", out, 8)[0]:
        raise ValueError("Recomputed Adler-32 self-check failed after display color patch")
    if check_oobe_wifi:
        for name, (off, exp_b) in PRESERVE_OOBE_WIFI_ANCHORS.items():
            if out[off : off + len(exp_b)] != exp_b:
                raise ValueError(f"OOBE WLAN skip anchor drift after patch: {name}")

    return out, {
        "before_sha256": sha256_bytes(abc),
        "after_sha256": sha256_bytes(out),
        "after_adler32": hex(new_adler),
        "sites": statuses,
        "target_bundle": NEW_BUNDLE_NAME,
        "target_ability": DISPLAY_COLOR_ABILITY_NAME,
        "title_res_id": hex(RESTOOL_DISPLAY_COLOR_RID),
        "oobe_wifi_anchors_verified": sorted(PRESERVE_OOBE_WIFI_ANCHORS.keys()) if check_oobe_wifi else [],
    }


def patch_display_color_resources_index(
    ri_bytes: bytes,
    *,
    allow_idempotent: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    return patch_resources_index(
        ri_bytes,
        allow_idempotent=allow_idempotent,
        check_car_rescue=True,
        replacements=DISPLAY_COLOR_REPLACEMENTS,
        rec_off=RESTOOL_DISPLAY_COLOR_REC_OFF,
        expected_rid=RESTOOL_DISPLAY_COLOR_RID,
        expected_rec_sz=RESTOOL_DISPLAY_COLOR_REC_SZ,
        expected_locale_cnt=RESTOOL_DISPLAY_COLOR_LOCALE_CNT,
    )


def patch_stage_b_abc(
    abc: bytes,
    *,
    allow_idempotent: bool = False,
    check_oobe_wifi: bool = True,
    check_preserve_anchors: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Apply Wave S2 Stage B: hide top car_rescue_assist_entry hub + relocate 5 dormant slots.

    All patches are strictly equal-length in-place writes on Panda 24.0.0.0 ets/modules.abc:
      - Keeps 0x57F2EB (org.paeoniaos.device.services, Region 0 ID16 0xADB0) untouched.
      - Keeps 0x400C6D (SettingsUIExtAbility) untouched.
      - Routes slot 4 via primary EmergencyRescueReminderPage @ 0x580047 (2B ULEB128 0x89 0x01
        -> 1B ULEB128 0x2f + NUL pad, single ref [0x2fcd8], verified rc=0 & stderr='' in
        ark_disasm --verbose) with full 4-byte opcode-aligned overwrites at 0xbe483e
        (`02 64 d5 d5`) and 0xbe4ca4 (`03 64 d5 d5`); keeps MultiWindowForceSwitchPage (0x5832cc)
        100% untouched.
      - Recomputes Panda Adler-32 checksum at offset 8.
    """
    if len(abc) < 0x120B400:
        raise ValueError(f"ets/modules.abc unexpectedly small: {len(abc)}")
    if abc[:8] != b"PANDA\x00\x00\x00" or list(abc[12:16]) != [24, 0, 0, 0]:
        raise ValueError("Invalid Panda 24.0.0.0 header in ets/modules.abc")
    stored_adler = struct.unpack_from("<I", abc, 8)[0]
    calc_adler = zlib.adler32(abc[12:]) & 0xFFFFFFFF
    if stored_adler != calc_adler:
        raise ValueError(f"Input Panda Adler-32 mismatch: {stored_adler:#x} != {calc_adler:#x}")

    if abc[BUNDLE_STR_OFF : BUNDLE_STR_OFF + len(BUNDLE_STR_EXPECTED)] != BUNDLE_STR_EXPECTED:
        raise ValueError("Public bundle slot @ 0x57F2EB drifted")
    if abc[UNTOUCHED_MWFS_STR_OFF : UNTOUCHED_MWFS_STR_OFF + len(UNTOUCHED_MWFS_STR_BYTES)] != UNTOUCHED_MWFS_STR_BYTES:
        raise ValueError("MultiWindowForceSwitchSettingAbility @ 0x5832CC must stay untouched")
    if abc[UNTOUCHED_TURBO_BUNDLE_LDA_OFF : UNTOUCHED_TURBO_BUNDLE_LDA_OFF + len(UNTOUCHED_TURBO_BUNDLE_LDA_BYTES)] != UNTOUCHED_TURBO_BUNDLE_LDA_BYTES:
        raise ValueError("TurboChargePage bundle lda.str @ 0xA6E549 must stay stock com.huawei.batterycare")
    if abc[UNTOUCHED_TURBO_ABILITY_STR_OFF : UNTOUCHED_TURBO_ABILITY_STR_OFF + len(UNTOUCHED_TURBO_ABILITY_STR_BYTES)] != UNTOUCHED_TURBO_ABILITY_STR_BYTES:
        raise ValueError("TurboChargeUIExtAbility @ 0x567DE6 must stay untouched")
    if abc[UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF : UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF + len(UNTOUCHED_QUICKPAY_BUNDLE_LDA_BYTES)] != UNTOUCHED_QUICKPAY_BUNDLE_LDA_BYTES:
        raise ValueError("QuickPaySettings bundle lda.str @ 0xBADA39 must stay stock com.huawei.hmos.quickpay")
    if abc[UNTOUCHED_QUICKPAY_ABILITY_STR_OFF : UNTOUCHED_QUICKPAY_ABILITY_STR_OFF + len(UNTOUCHED_QUICKPAY_ABILITY_STR_BYTES)] != UNTOUCHED_QUICKPAY_ABILITY_STR_BYTES:
        raise ValueError("QuickPayUIExtAbility @ 0x58227A must stay untouched")
    if abc[UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF : UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF + len(UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_BYTES)] != UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_BYTES:
        raise ValueError("SystemPage.#*@7*#needHide @ 0xBC3F88 must stay untouched")
    if abc[UNTOUCHED_ANN_SLOT4_OFF : UNTOUCHED_ANN_SLOT4_OFF + len(UNTOUCHED_ANN_SLOT4_BYTES)] != UNTOUCHED_ANN_SLOT4_BYTES:
        raise ValueError("Shared L_ESSlotNumberAnnotation(4) @ 0x9AD418 must stay untouched")
    if abc[UNTOUCHED_ANN_SLOT5_OFF : UNTOUCHED_ANN_SLOT5_OFF + len(UNTOUCHED_ANN_SLOT5_BYTES)] != UNTOUCHED_ANN_SLOT5_BYTES:
        raise ValueError("Shared L_ESSlotNumberAnnotation(5) @ 0x9A8D7F must stay untouched")
    if abc[STAGE_B_AND_SUB_RESID_OFF : STAGE_B_AND_SUB_RESID_OFF + 4] != STAGE_B_AND_SUB_RESID_BYTES:
        raise ValueError("AppAccService subtitle resId @ 0x69c2c4 drifted")

    if check_oobe_wifi:
        for name, (off, exp_b) in PRESERVE_OOBE_WIFI_ANCHORS.items():
            if abc[off : off + len(exp_b)] != exp_b:
                raise ValueError(f"OOBE WLAN skip anchor drift before Stage B: {name} @ {off:#x}")
    if check_preserve_anchors:
        for name, (off, exp_b) in PRESERVE_ABC_ANCHORS.items():
            if abc[off : off + len(exp_b)] != exp_b:
                raise ValueError(f"Preservation anchor drift before Stage B: {name} @ {off:#x}")

    for hname, hoff in STAGE_B_TITLE_LIT_HEADS:
        if abc[hoff : hoff + len(STAGE_B_LIT_HEAD_BYTES)] != STAGE_B_LIT_HEAD_BYTES:
            raise ValueError(f"Stage B literal head mismatch: {hname} @ {hoff:#x}")

    for sname, off, old_b, new_b, tail_b in STAGE_B_BYTE_PATCHES:
        if len(old_b) != len(new_b):
            raise ValueError(f"Stage B patch length mismatch: {sname}")
        if abc[off + len(old_b) : off + len(old_b) + len(tail_b)] != tail_b:
            raise ValueError(f"Stage B tail anchor mismatch: {sname} @ {off:#x}")

    for sname, off, exp_refs, _old_b, _new_b in STAGE_B_ABILITY_STRINGS:
        refs = _find_token_offsets(abc, struct.pack("<I", off))
        if refs != exp_refs:
            raise ValueError(f"Unexpected pointer refs for {sname} @ {off:#x}: {[hex(x) for x in refs]} != {[hex(x) for x in exp_refs]}")

    buf = bytearray(abc)
    statuses: dict[str, str] = {}
    for sname, off, old_b, new_b, _tail_b in STAGE_B_BYTE_PATCHES:
        cur = bytes(buf[off : off + len(old_b)])
        if cur == old_b:
            buf[off : off + len(new_b)] = new_b
            statuses[sname] = "patched"
        elif allow_idempotent and cur == new_b:
            statuses[sname] = "already_patched"
        else:
            raise ValueError(f"Unexpected bytes for Stage B {sname} @ {off:#x}: {cur.hex()}")

    for sname, off, _exp_refs, old_b, new_b in STAGE_B_ABILITY_STRINGS:
        cur = bytes(buf[off : off + len(old_b)])
        if cur == old_b:
            buf[off : off + len(new_b)] = new_b
            statuses[sname] = "patched"
        elif allow_idempotent and cur == new_b:
            statuses[sname] = "already_patched"
        else:
            raise ValueError(f"Unexpected bytes for Stage B {sname} @ {off:#x}: {cur.hex()}")

    if not allow_idempotent and any(v != "patched" for v in statuses.values()):
        raise ValueError(f"Stage B partially/already patched without --allow-idempotent: {statuses}")

    new_adler = zlib.adler32(memoryview(buf)[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 8, new_adler)
    out = bytes(buf)

    if len(out) != len(abc):
        raise ValueError("modules.abc length changed in Stage B patch")
    if (zlib.adler32(out[12:]) & 0xFFFFFFFF) != struct.unpack_from("<I", out, 8)[0]:
        raise ValueError("Recomputed Adler-32 self-check failed after Stage B patch")
    if out[BUNDLE_STR_OFF : BUNDLE_STR_OFF + len(BUNDLE_STR_EXPECTED)] != BUNDLE_STR_EXPECTED:
        raise ValueError("Public bundle slot @ 0x57F2EB corrupted after Stage B")
    if out[UNTOUCHED_MWFS_STR_OFF : UNTOUCHED_MWFS_STR_OFF + len(UNTOUCHED_MWFS_STR_BYTES)] != UNTOUCHED_MWFS_STR_BYTES:
        raise ValueError("0x5832CC corrupted after Stage B")
    if out[UNTOUCHED_TURBO_BUNDLE_LDA_OFF : UNTOUCHED_TURBO_BUNDLE_LDA_OFF + len(UNTOUCHED_TURBO_BUNDLE_LDA_BYTES)] != UNTOUCHED_TURBO_BUNDLE_LDA_BYTES:
        raise ValueError("TurboChargePage @ 0xA6E549 corrupted after Stage B")
    if out[UNTOUCHED_TURBO_ABILITY_STR_OFF : UNTOUCHED_TURBO_ABILITY_STR_OFF + len(UNTOUCHED_TURBO_ABILITY_STR_BYTES)] != UNTOUCHED_TURBO_ABILITY_STR_BYTES:
        raise ValueError("TurboChargeUIExtAbility @ 0x567DE6 corrupted after Stage B")
    if out[UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF : UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF + len(UNTOUCHED_QUICKPAY_BUNDLE_LDA_BYTES)] != UNTOUCHED_QUICKPAY_BUNDLE_LDA_BYTES:
        raise ValueError("QuickPaySettings @ 0xBADA39 corrupted after Stage B")
    if out[UNTOUCHED_QUICKPAY_ABILITY_STR_OFF : UNTOUCHED_QUICKPAY_ABILITY_STR_OFF + len(UNTOUCHED_QUICKPAY_ABILITY_STR_BYTES)] != UNTOUCHED_QUICKPAY_ABILITY_STR_BYTES:
        raise ValueError("QuickPayUIExtAbility @ 0x58227A corrupted after Stage B")
    if out[UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF : UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF + len(UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_BYTES)] != UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_BYTES:
        raise ValueError("SystemPage.#*@7*#needHide @ 0xBC3F88 corrupted after Stage B")
    if out[UNTOUCHED_ANN_SLOT4_OFF : UNTOUCHED_ANN_SLOT4_OFF + len(UNTOUCHED_ANN_SLOT4_BYTES)] != UNTOUCHED_ANN_SLOT4_BYTES:
        raise ValueError("Shared L_ESSlotNumberAnnotation(4) @ 0x9AD418 corrupted after Stage B")
    if out[UNTOUCHED_ANN_SLOT5_OFF : UNTOUCHED_ANN_SLOT5_OFF + len(UNTOUCHED_ANN_SLOT5_BYTES)] != UNTOUCHED_ANN_SLOT5_BYTES:
        raise ValueError("Shared L_ESSlotNumberAnnotation(5) @ 0x9A8D7F corrupted after Stage B")
    if check_oobe_wifi:
        for name, (off, exp_b) in PRESERVE_OOBE_WIFI_ANCHORS.items():
            if out[off : off + len(exp_b)] != exp_b:
                raise ValueError(f"OOBE WLAN skip anchor drift after Stage B: {name}")
    if check_preserve_anchors:
        for name, (off, exp_b) in PRESERVE_ABC_ANCHORS.items():
            if out[off : off + len(exp_b)] != exp_b:
                raise ValueError(f"Preservation anchor drift after Stage B: {name}")

    return out, {
        "enabled": True,
        "before_sha256": sha256_bytes(abc),
        "after_sha256": sha256_bytes(out),
        "after_adler32": hex(new_adler),
        "public_bundle_slot_0x57f2eb_intact": True,
        "turbo_charge_page_stock_preserved": True,
        "quick_pay_page_stock_preserved": True,
        "sysai_uricheck_decoupled_from_syspage": True,
        "slot4_strategy": "emergency_rescue_reminder_1b_uleb128_0x580047",
        "slot4_0x5832cc_untouched": True,
        "sites": statuses,
        "ability_names": list(STAGE_B_ABILITY_NAMES),
    }


def patch_stage_b_resources_index(
    ri_bytes: bytes,
    *,
    allow_idempotent: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Apply all 6 groups x 5 locales = 30 equal-length Stage B RestoolV2 text replacements."""
    cur = ri_bytes
    total_replaced = 0
    total_already = 0
    groups_rep: dict[str, Any] = {}
    for gname, rec_off, rid, rec_sz, loc_cnt, repls in STAGE_B_RESTOOL_GROUPS:
        cur, grep = patch_resources_index(
            cur,
            allow_idempotent=allow_idempotent,
            check_car_rescue=True,
            replacements=repls,
            rec_off=rec_off,
            expected_rid=rid,
            expected_rec_sz=rec_sz,
            expected_locale_cnt=loc_cnt,
        )
        total_replaced += int(grep["replaced_count"])
        total_already += int(grep["already_patched_count"])
        groups_rep[gname] = {
            "res_id": grep["res_id"],
            "replaced_count": grep["replaced_count"],
            "already_patched_count": grep["already_patched_count"],
            "entries": grep["entries"],
        }
    if len(cur) != len(ri_bytes):
        raise ValueError("resources.index byte size changed during Stage B replacements")
    return cur, {
        "enabled": True,
        "bytes": len(cur),
        "before_sha256": sha256_bytes(ri_bytes),
        "after_sha256": sha256_bytes(cur),
        "group_count": len(STAGE_B_RESTOOL_GROUPS),
        "total_entries": total_replaced + total_already,
        "replaced_count": total_replaced,
        "already_patched_count": total_already,
        "groups": groups_rep,
    }


def patch_external_info_json(
    raw: bytes,
    *,
    allow_idempotent: bool = False,
    enable_display_color_slot: bool = False,
    enable_stage_b_slots: bool = False,
) -> tuple[bytes, dict[str, Any]]:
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
    if not enable_stage_b_slots and ACTIVE_SLOT_ENTRY_KEY not in ek:
        raise ValueError(f"Active slot {ACTIVE_SLOT_ENTRY_KEY} missing from {NEW_BUNDLE_NAME}/entry")
    if TOUCH_SLOT_ENTRY_KEY not in ek:
        ek.append(TOUCH_SLOT_ENTRY_KEY)
        slot_status = "added"
    elif allow_idempotent:
        slot_status = "already_present"
    else:
        raise ValueError(f"{TOUCH_SLOT_ENTRY_KEY} already present without --allow-idempotent")
    display_slot_status = "disabled"
    deduped_display_color_owners: list[str] = []
    if enable_display_color_slot:
        for item in kept:
            if not isinstance(item, dict) or item is uods_item:
                continue
            item_ek = item.get("entryKey")
            if isinstance(item_ek, list) and DISPLAY_COLOR_ENTRY_KEY in item_ek:
                item["entryKey"] = [k for k in item_ek if k != DISPLAY_COLOR_ENTRY_KEY]
                deduped_display_color_owners.append(
                    f"{item.get('bundleName', '')}/{item.get('moduleName', '')}"
                )
        if DISPLAY_COLOR_ENTRY_KEY not in ek:
            ek.append(DISPLAY_COLOR_ENTRY_KEY)
            display_slot_status = "added"
        elif allow_idempotent:
            display_slot_status = "already_present"
        else:
            raise ValueError(f"{DISPLAY_COLOR_ENTRY_KEY} already present without --allow-idempotent")

    stage_b_status: dict[str, str] = {}
    deduped_stage_b_owners: list[str] = []
    removed_car_rescue = False
    if enable_stage_b_slots:
        if ACTIVE_SLOT_ENTRY_KEY in ek:
            ek = [k for k in ek if k != ACTIVE_SLOT_ENTRY_KEY]
            removed_car_rescue = True
        for b_key in STAGE_B_ENTRY_KEYS:
            for item in kept:
                if not isinstance(item, dict) or item is uods_item:
                    continue
                item_ek = item.get("entryKey")
                if isinstance(item_ek, list) and b_key in item_ek:
                    item["entryKey"] = [k for k in item_ek if k != b_key]
                    deduped_stage_b_owners.append(
                        f"{item.get('bundleName', '')}/{item.get('moduleName', '')}:{b_key}"
                    )
            if b_key not in ek:
                ek.append(b_key)
                stage_b_status[b_key] = "added"
            elif allow_idempotent:
                stage_b_status[b_key] = "already_present"
            else:
                raise ValueError(f"{b_key} already present without --allow-idempotent")
    uods_item["entryKey"] = ek

    if enable_display_color_slot:
        owners_after = [
            f"{it.get('bundleName', '')}/{it.get('moduleName', '')}"
            for it in kept
            if isinstance(it, dict) and DISPLAY_COLOR_ENTRY_KEY in (it.get("entryKey") or [])
        ]
        if owners_after != [f"{NEW_BUNDLE_NAME}/entry"]:
            raise ValueError(
                f"{DISPLAY_COLOR_ENTRY_KEY} owner conflict in externalInfo.json: {owners_after}"
            )
    if enable_stage_b_slots:
        car_owners = [
            f"{it.get('bundleName', '')}/{it.get('moduleName', '')}"
            for it in kept
            if isinstance(it, dict) and ACTIVE_SLOT_ENTRY_KEY in (it.get("entryKey") or [])
        ]
        if car_owners:
            raise ValueError(f"{ACTIVE_SLOT_ENTRY_KEY} still registered in externalInfo.json: {car_owners}")
        if TURBO_CHARGE_ENTRY_KEY in ek:
            raise ValueError(f"{TURBO_CHARGE_ENTRY_KEY} must NOT be hijacked by {NEW_BUNDLE_NAME}/entry")
        if QUICKPAY_ENTRY_KEY in ek:
            raise ValueError(f"{QUICKPAY_ENTRY_KEY} must NOT be hijacked by {NEW_BUNDLE_NAME}/entry")
        bc_items = [
            it for it in kept
            if isinstance(it, dict) and it.get("bundleName") == BATTERY_CARE_BUNDLE_NAME
        ]
        if bc_items:
            turbo_owners = [
                f"{it.get('bundleName', '')}/{it.get('moduleName', '')}"
                for it in kept
                if isinstance(it, dict) and TURBO_CHARGE_ENTRY_KEY in (it.get("entryKey") or [])
            ]
            if turbo_owners != [f"{BATTERY_CARE_BUNDLE_NAME}/batterycare"]:
                raise ValueError(
                    f"{TURBO_CHARGE_ENTRY_KEY} must remain owned solely by "
                    f"{BATTERY_CARE_BUNDLE_NAME}/batterycare, got {turbo_owners}"
                )
        qp_items = [
            it for it in kept
            if isinstance(it, dict) and it.get("bundleName") == QUICKPAY_BUNDLE_NAME
        ]
        if qp_items:
            qp_owners = [
                f"{it.get('bundleName', '')}/{it.get('moduleName', '')}"
                for it in kept
                if isinstance(it, dict) and QUICKPAY_ENTRY_KEY in (it.get("entryKey") or [])
            ]
            if qp_owners != [f"{QUICKPAY_BUNDLE_NAME}/entry"]:
                raise ValueError(
                    f"{QUICKPAY_ENTRY_KEY} must remain owned solely by "
                    f"{QUICKPAY_BUNDLE_NAME}/entry, got {qp_owners}"
                )
        for b_key in STAGE_B_ENTRY_KEYS:
            b_owners = [
                f"{it.get('bundleName', '')}/{it.get('moduleName', '')}"
                for it in kept
                if isinstance(it, dict) and b_key in (it.get("entryKey") or [])
            ]
            if b_owners != [f"{NEW_BUNDLE_NAME}/entry"]:
                raise ValueError(f"{b_key} owner conflict in externalInfo.json: {b_owners}")

    turbo_owners_rep = [
        f"{it.get('bundleName', '')}/{it.get('moduleName', '')}"
        for it in kept
        if isinstance(it, dict) and TURBO_CHARGE_ENTRY_KEY in (it.get("entryKey") or [])
    ]
    quickpay_owners_rep = [
        f"{it.get('bundleName', '')}/{it.get('moduleName', '')}"
        for it in kept
        if isinstance(it, dict) and QUICKPAY_ENTRY_KEY in (it.get("entryKey") or [])
    ]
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
        "display_color_slot_status": display_slot_status,
        "deduped_display_color_owners": deduped_display_color_owners,
        "display_color_sole_owner": (f"{NEW_BUNDLE_NAME}/entry" if enable_display_color_slot else ""),
        "stage_b_enabled": bool(enable_stage_b_slots),
        "removed_car_rescue_assist_entry": removed_car_rescue,
        "stage_b_slot_status": stage_b_status,
        "deduped_stage_b_owners": deduped_stage_b_owners,
        "turbo_charge_owners": turbo_owners_rep,
        "quick_pay_owners": quickpay_owners_rep,
        "after_sha256": sha256_bytes(out),
    }


def patch_page_info_json(
    raw: bytes,
    *,
    allow_idempotent: bool = False,
    hide_car_rescue: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict) or not isinstance(obj.get("pageInfos"), list):
        raise ValueError("pageInfo.json missing pageInfos list")
    pages = obj["pageInfos"]
    by_key = {it.get("entryKey"): it for it in pages if isinstance(it, dict)}
    car = by_key.get(ACTIVE_SLOT_ENTRY_KEY)
    if car is None:
        raise ValueError(f"Missing {ACTIVE_SLOT_ENTRY_KEY} in pageInfo.json")
    status = "unchanged"
    if hide_car_rescue:
        if car.get("isVisible") is True:
            car["isVisible"] = False
            status = "hidden"
        elif allow_idempotent and car.get("isVisible") is False:
            status = "already_hidden"
        else:
            raise ValueError(f"{ACTIVE_SLOT_ENTRY_KEY} already hidden without --allow-idempotent")
    out = (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    return out, {
        "page_count": len(pages),
        "car_rescue_status": status,
        "car_rescue_visible": bool(car.get("isVisible")),
        "after_sha256": sha256_bytes(out),
    }


def validate_page_info_json(
    raw: bytes,
    *,
    check_display_color_slot: bool = False,
    expect_car_rescue_hidden: bool = False,
    check_stage_b_slots: bool = False,
) -> dict[str, Any]:
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict) or not isinstance(obj.get("pageInfos"), list):
        raise ValueError("pageInfo.json missing pageInfos list")
    pages = obj["pageInfos"]
    by_key = {it.get("entryKey"): it for it in pages if isinstance(it, dict)}
    exp_car_vis = not expect_car_rescue_hidden
    if by_key.get(ACTIVE_SLOT_ENTRY_KEY, {}).get("isVisible") is not exp_car_vis:
        raise ValueError(f"{ACTIVE_SLOT_ENTRY_KEY} isVisible must be {exp_car_vis}")
    if by_key.get(TOUCH_SLOT_ENTRY_KEY, {}).get("isVisible") is not True:
        raise ValueError(f"{TOUCH_SLOT_ENTRY_KEY} must be visible")
    if by_key.get(SMARTKEY_ENTRY_KEY, {}).get("isVisible") is not False:
        raise ValueError(f"{SMARTKEY_ENTRY_KEY} must remain hidden")
    if by_key.get(RESTORES_ENTRY_KEY, {}).get("isVisible") is not True:
        raise ValueError(f"{RESTORES_ENTRY_KEY} must remain untouched/visible")
    display_color_visible = False
    if check_display_color_slot:
        dc = by_key.get(DISPLAY_COLOR_ENTRY_KEY, {})
        if dc.get("isVisible") is not True or dc.get("parentKey") != DISPLAY_COLOR_PARENT_KEY:
            raise ValueError(
                f"{DISPLAY_COLOR_ENTRY_KEY} must be visible under {DISPLAY_COLOR_PARENT_KEY}, got {dc!r}"
            )
        display_color_visible = True
    stage_b_checked: list[str] = []
    if check_stage_b_slots:
        expected_parents = {
            "more_battery_settings": "battery",
            "pad_app_acceleration_service_settings": "application_and_service_settings",
            "virtual_touchpad_entry": "system_and_updates",
            "emergency_rescue_reminder_entry": "system_and_updates",
            "system_select_words": "system_and_updates",
        }
        for ek_name, exp_parent in expected_parents.items():
            it = by_key.get(ek_name, {})
            if it.get("isVisible") is not True or it.get("parentKey") != exp_parent:
                raise ValueError(f"{ek_name} must be visible under {exp_parent}, got {it!r}")
            stage_b_checked.append(ek_name)
        sai = by_key.get("system_ai_models", {})
        if sai.get("isVisible") is not True:
            raise ValueError(f"system_ai_models target slot must be visible in pageInfo.json, got {sai!r}")
        tc = by_key.get(TURBO_CHARGE_ENTRY_KEY, {})
        if tc.get("isVisible") is not True or tc.get("parentKey") != "battery":
            raise ValueError(f"{TURBO_CHARGE_ENTRY_KEY} must stay visible under battery, got {tc!r}")
        qp = by_key.get(QUICKPAY_ENTRY_KEY, {})
        if qp.get("isVisible") is not True:
            raise ValueError(f"{QUICKPAY_ENTRY_KEY} must stay visible in pageInfo.json, got {qp!r}")
    return {
        "page_count": len(pages),
        "car_rescue_visible": bool(by_key.get(ACTIVE_SLOT_ENTRY_KEY, {}).get("isVisible")),
        "accessibility_text_call_visible": True,
        "smartkey_hidden": True,
        "application_restore_untouched": True,
        "display_color_slot_visible": display_color_visible,
        "stage_b_slots_visible": stage_b_checked,
        "system_ai_models_slot_visible": bool(by_key.get("system_ai_models", {}).get("isVisible")) if check_stage_b_slots else False,
        "turbo_charge_stock_visible": bool(by_key.get(TURBO_CHARGE_ENTRY_KEY, {}).get("isVisible")) if check_stage_b_slots else False,
        "quick_pay_stock_visible": bool(by_key.get(QUICKPAY_ENTRY_KEY, {}).get("isVisible")) if check_stage_b_slots else False,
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
    ap.add_argument("--no-display-color-slot", action="store_true",
                    help="Disable b000029 T4 static Display & Brightness Xiaomi Multi-Panel Color entry")
    ap.add_argument("--no-stage-b", action="store_true",
                    help="Disable Wave S2 Stage B (hide car_rescue_assist_entry + 5 native category slots)")
    ap.add_argument("--ark-disasm", type=Path, default=defaults["ark_disasm"])
    ap.add_argument("--disasm-snippets-out", type=Path, default=None,
                    help="Optional path to persist verbatim ark_disasm snippets of patched/routing functions")
    ap.add_argument("--skip-disasm", action="store_true")
    args = ap.parse_args()
    enable_dc = not bool(args.no_display_color_slot)
    enable_sb = not bool(args.no_stage_b)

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
        page_comp = zf.getinfo(PAGE_INFO_ENTRY).compress_type
        for ve in PROTECTED_VISUAL_ENTRIES:
            visual_before[ve] = sha256_bytes(zf.read(ve))

    abc_new, abc_rep = patch_modules_abc(abc_raw, allow_idempotent=args.allow_idempotent)
    ri_new, ri_rep = patch_resources_index(ri_raw, allow_idempotent=args.allow_idempotent)
    dc_abc_rep: dict[str, Any] = {"enabled": False}
    dc_ri_rep: dict[str, Any] = {"enabled": False}
    if enable_dc:
        abc_new, dc_abc_rep = patch_display_color_slot_abc(
            abc_new, allow_idempotent=args.allow_idempotent, check_oobe_wifi=True
        )
        abc_rep["after_sha256"] = dc_abc_rep["after_sha256"]
        abc_rep["after_adler32"] = dc_abc_rep["after_adler32"]
        ri_new, dc_ri_rep = patch_display_color_resources_index(
            ri_new, allow_idempotent=args.allow_idempotent
        )
        dc_abc_rep["enabled"] = True
        dc_ri_rep["enabled"] = True
    sb_abc_rep: dict[str, Any] = {"enabled": False}
    sb_ri_rep: dict[str, Any] = {"enabled": False}
    page_patch_rep: dict[str, Any] = {"car_rescue_status": "unchanged"}
    page_new = page_raw
    if enable_sb:
        abc_new, sb_abc_rep = patch_stage_b_abc(
            abc_new, allow_idempotent=args.allow_idempotent, check_oobe_wifi=True, check_preserve_anchors=True
        )
        abc_rep["after_sha256"] = sb_abc_rep["after_sha256"]
        abc_rep["after_adler32"] = sb_abc_rep["after_adler32"]
        ri_new, sb_ri_rep = patch_stage_b_resources_index(
            ri_new, allow_idempotent=args.allow_idempotent
        )
        page_new, page_patch_rep = patch_page_info_json(
            page_raw, allow_idempotent=args.allow_idempotent, hide_car_rescue=True
        )
    ext_new, ext_rep = patch_external_info_json(
        ext_raw,
        allow_idempotent=args.allow_idempotent,
        enable_display_color_slot=enable_dc,
        enable_stage_b_slots=enable_sb,
    )
    page_rep = validate_page_info_json(
        page_new,
        check_display_color_slot=enable_dc,
        expect_car_rescue_hidden=enable_sb,
        check_stage_b_slots=enable_sb,
    )
    page_rep["patch"] = page_patch_rep

    unsigned_hap = wdir / "Settings_r8r9_unsigned.hap"
    replacements: dict[str, tuple[bytes, int]] = {
        "ets/modules.abc": (abc_new, abc_comp),
        "resources.index": (ri_new, ri_comp),
        EXT_INFO_ENTRY: (ext_new, ext_comp),
    }
    if enable_sb:
        replacements[PAGE_INFO_ENTRY] = (page_new, page_comp)
    rebuild_hap_zip_4k_aligned(
        raw_in,
        unsigned_hap,
        replacements=replacements,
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
        "abc_slot_str": 4096 + (0x580047 + 2 if enable_sb else (DISPLAY_COLOR_ABILITY_STR_OFF + 2 if enable_dc else CALLAI_STR_OFF + 2)),
        "libnative_so": libnative_off + 16,
        "resources_index_zh_cn": res_index_off + (0x5825D0 if enable_sb else (0x57919B if enable_dc else 0x565677)),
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
        dc_ability_lda = 0
        old_landscape_ability_lda = 0
        legacy_disasm = 0
        refresh_ui_first_op = ""
        needhide5_ops: list[str] = []
        flc_init_first_op = ""
        flc_destroy_first_op = ""
        l3479_bundle_ok = False
        l3479_ability_ok = False
        lit_6be55b_has_50334602 = False
        in_refresh_ui = False
        in_needhide5 = False
        in_flc_init = False
        in_flc_destroy = False
        in_l3479 = False
        capture_targets = (
            "LandscapeSplitStartSettingPage.#*#y3478(",
            "LandscapeStartSettingPage.#*#l3479(",
            "LandscapeStartSettingPage.#*@0*#(",
            "DisplaySettingController.#~@1>@3*#needHide^5(",
            "ForcedLandscapeController.#~@0>#init(",
            "ForcedLandscapeController.#~@0>#destroy(",
            "CommonUIExtensionSettings.#~@2>#getParameters(",
            "SystemPageMenuManager.#~@0>#isCarRescueAssistsNotSupport(",
            "SystemPageMenuManager.#~@0>#isEmergencyRescueReminderNotSupported(",
            "VirtualTouchpadController.#~@0>#init(",
            "VirtualTouchpadController.#~@0>#destroy(",
            "MoreBatterySettingsController.#~@0>#setMenu(",
            "MoreBatterySettingsController.#~@0>@1*#onItemClick(",
            "ApplicationPage.#*@8*#needHide(",
            "ApplicationPage.#*#d3282(",
            "SystemPage.#*@3*#needHide(",
            "SystemPage.#*@8*#needHide(",
            "SystemPage.#*#h3898(",
            "TurboChargePage.func_main_0(",
            "QuickPaySettings.func_main_0(",
            "SystemAIModelsPage.func_main_0(",
            "SystemAIModelsPage.#*#b3852(",
            "SystemAIModelsPage.#*#c3852(",
            "UriCheckUtils.#~@0>@1*#^d(",
            "SystemPage.#*@7*#needHide(",
            "EIDDetailPage.func_main_0(",
            "EmergencyRescueReminderPage.func_main_0(",
            "MultiScreenCollaborationPage.func_main_0(",
            "EmergencyRescueReminderPage.#*#k3777(",
            "TurboChargePage.#*#p3320(",
            "EIDDetailPage.#*#e3041(",
            "VirtualTouchpadPage.#*#z3819(",
            "MultiScreenCollaborationPage.#*#s3660(",
        )
        sb_ability_counts = {name: 0 for name in STAGE_B_ABILITY_NAMES}
        sb_old_ability_counts = {name: 0 for name in STAGE_B_OLD_ABILITY_NAMES}
        hide_car_ops: list[str] = []
        emerg_ops: list[str] = []
        vtc_init_op = ""
        vtc_destroy_op = ""
        in_hide_car = False
        in_emerg = False
        in_vtc_init = False
        in_vtc_destroy = False
        bat_setmenu_nop_ok = False
        bat_click_route_ok = False
        and_needhide_ops: list[str] = []
        and_route_ok = False
        aud_needhide_ops: list[str] = []
        sys_needhide_ops: list[str] = []
        sys_route_ok = False
        in_bat_setmenu = False
        in_bat_click = False
        in_and_needhide = False
        in_and_route = False
        in_aud_needhide = False
        in_sys_needhide = False
        in_sys_route = False
        in_turbo_page = False
        turbo_stock_bundle_ok = False
        turbo_stock_ability_ok = False
        turbo_hijacked = False
        in_quickpay_page = False
        quickpay_stock_bundle_ok = False
        quickpay_stock_ability_ok = False
        quickpay_hijacked = False
        in_sysai_uricheck = False
        sysai_uricheck_ops: list[str] = []
        in_sysai_syspage_needhide = False
        sysai_syspage_needhide_has_aimgr = False
        sysai_syspage_needhide_first_op = ""
        in_sysai_b3852 = False
        sysai_b3852_custom_ok = False
        sysai_b3852_standard_seen = False
        in_sysai_c3852 = False
        sysai_c3852_nullsafe_ok = False
        in_intent_adaptor = False
        intent_has_sysai = False
        sb_backend_targets: dict[str, str] = {
            "SystemAIModelsPage.func_main_0(": "BatteryExtAbility",
            "EIDDetailPage.func_main_0(": "AndroidCompatExtAbility",
            "VirtualTouchpadPage.#*#z3819(": "AudioHapticsExtAbility",
            "EmergencyRescueReminderPage.func_main_0(": "PrivacyPurifyExtAbility",
            "MultiScreenCollaborationPage.func_main_0(": "SystemToolsExtAbility",
        }
        sb_backend_flags: dict[str, dict[str, bool]] = {
            k: {"bundle_ok": False, "ability_ok": False} for k in sb_backend_targets
        }
        active_sb_backend: str | None = None
        captured_funcs: dict[str, list[str]] = {}
        active_capture: str | None = None
        pending_ann_buf: list[str] = []
        captured_lit_lines: list[str] = []
        legacy_s = LEGACY_BUNDLE_BYTES.decode("ascii")
        exact_callai = f'lda.str "{CALLAI_BUNDLE_NAME}"'
        with pa_p.open("r", encoding="utf-8", errors="replace") as fp:
            for ln in fp:
                if legacy_s in ln:
                    legacy_disasm += 1
                s = ln.strip()
                if active_capture is not None:
                    captured_funcs[active_capture].append(ln.rstrip("\n"))
                    if s == "}":
                        active_capture = None
                        pending_ann_buf = []
                elif s == "L_ESSlotNumberAnnotation:":
                    pending_ann_buf = [ln.rstrip("\n")]
                elif pending_ann_buf and (s.startswith("u32 SlotNumber") or s.startswith(".language ")):
                    pending_ann_buf.append(ln.rstrip("\n"))
                elif s.startswith(".function "):
                    for tgt in capture_targets:
                        if tgt in s:
                            active_capture = tgt
                            captured_funcs[tgt] = [*pending_ann_buf, ln.rstrip("\n")]
                            break
                    pending_ann_buf = []
                else:
                    if s:
                        pending_ann_buf = []
                if ("0x6be55b" in s and "50334602" in s) or (
                    'string:"id", string:"forced_landscape"' in s
                ) or (f'lda.str "{DISPLAY_COLOR_ABILITY_NAME}"' in s):
                    captured_lit_lines.append(ln.rstrip("\n"))
                for ab_nm in STAGE_B_ABILITY_NAMES:
                    if f'lda.str "{ab_nm}"' in s:
                        sb_ability_counts[ab_nm] += 1
                        captured_lit_lines.append(ln.rstrip("\n"))
                for old_nm in STAGE_B_OLD_ABILITY_NAMES:
                    if f'lda.str "{old_nm}"' in s:
                        sb_old_ability_counts[old_nm] += 1
                if s.startswith(exact_callai) and (len(s) == len(exact_callai) or s[len(exact_callai)].isspace()):
                    callai_exact_lda += 1
                if NEW_BUNDLE_NAME in s:
                    if s.startswith("lda.str"):
                        new_bundle_lda.append(s)
                    else:
                        new_bundle_tbl.append(s)
                if "SettingsMenuExtAbility" in s and s.startswith("lda.str"):
                    ability_lda += 1
                if f'lda.str "{DISPLAY_COLOR_ABILITY_NAME}"' in s:
                    dc_ability_lda += 1
                if 'lda.str "LandScapeWindowSettingAbility"' in s:
                    old_landscape_ability_lda += 1
                if "0x6be55b" in s and "50334602" in s:
                    lit_6be55b_has_50334602 = True
                if "TextCallSettingsController.#~@0>#refreshUi(" in s:
                    in_refresh_ui = True
                elif in_refresh_ui and s and not s.startswith("#"):
                    refresh_ui_first_op = s.split()[0]
                    in_refresh_ui = False
                if "DisplaySettingController.#~@1>@3*#needHide^5(" in s:
                    in_needhide5 = True
                elif in_needhide5 and s and not s.startswith("#"):
                    needhide5_ops.append(s.split()[0])
                    if len(needhide5_ops) >= 2:
                        in_needhide5 = False
                if "ForcedLandscapeController.#~@0>#init(" in s:
                    in_flc_init = True
                elif in_flc_init and s and not s.startswith("#"):
                    flc_init_first_op = s.split()[0]
                    in_flc_init = False
                if "ForcedLandscapeController.#~@0>#destroy(" in s:
                    in_flc_destroy = True
                elif in_flc_destroy and s and not s.startswith("#"):
                    flc_destroy_first_op = s.split()[0]
                    in_flc_destroy = False
                if "SystemPageMenuManager.#~@0>#isCarRescueAssistsNotSupport(" in s:
                    in_hide_car = True
                elif in_hide_car and s and not s.startswith("#"):
                    hide_car_ops.append(s.split()[0])
                    if len(hide_car_ops) >= 2:
                        in_hide_car = False
                if "SystemPageMenuManager.#~@0>#isEmergencyRescueReminderNotSupported(" in s:
                    in_emerg = True
                elif in_emerg and s and not s.startswith("#"):
                    emerg_ops.append(s.split()[0])
                    if len(emerg_ops) >= 2:
                        in_emerg = False
                if "VirtualTouchpadController.#~@0>#init(" in s:
                    in_vtc_init = True
                elif in_vtc_init and s and not s.startswith("#"):
                    vtc_init_op = s.split()[0]
                    in_vtc_init = False
                if "VirtualTouchpadController.#~@0>#destroy(" in s:
                    in_vtc_destroy = True
                elif in_vtc_destroy and s and not s.startswith("#"):
                    vtc_destroy_op = s.split()[0]
                    in_vtc_destroy = False
                if "MoreBatterySettingsController.#~@0>#setMenu(" in s:
                    in_bat_setmenu = True
                elif in_bat_setmenu:
                    if s.startswith("}"):
                        in_bat_setmenu = False
                    elif "# offset: 0xa774e6," in s and s.split()[0] == "nop":
                        bat_setmenu_nop_ok = True
                if "MoreBatterySettingsController.#~@0>@1*#onItemClick(" in s:
                    in_bat_click = True
                elif in_bat_click:
                    if s.startswith("}"):
                        in_bat_click = False
                    elif "# offset: 0xa7767b," in s and '"SYSTEM_AI_MODELS_ENTRY"' in s:
                        bat_click_route_ok = True
                if "TurboChargePage.func_main_0(" in s:
                    in_turbo_page = True
                elif in_turbo_page:
                    if s.startswith("}"):
                        in_turbo_page = False
                    else:
                        if f'lda.str "{BATTERY_CARE_BUNDLE_NAME}"' in s:
                            turbo_stock_bundle_ok = True
                        if 'lda.str "TurboChargeUIExtAbility"' in s:
                            turbo_stock_ability_ok = True
                        if f'lda.str "{NEW_BUNDLE_NAME}"' in s or 'lda.str "BatteryExtAbility"' in s:
                            turbo_hijacked = True
                if "QuickPaySettings.func_main_0(" in s:
                    in_quickpay_page = True
                elif in_quickpay_page:
                    if s.startswith("}"):
                        in_quickpay_page = False
                    else:
                        if f'lda.str "{QUICKPAY_BUNDLE_NAME}"' in s:
                            quickpay_stock_bundle_ok = True
                        if 'lda.str "QuickPayUIExtAbility"' in s:
                            quickpay_stock_ability_ok = True
                        if f'lda.str "{NEW_BUNDLE_NAME}"' in s or 'lda.str "BatteryExtAbility"' in s:
                            quickpay_hijacked = True
                if "UriCheckUtils.#~@0>@1*#^d(" in s:
                    in_sysai_uricheck = True
                elif in_sysai_uricheck and s and not s.startswith("#"):
                    sysai_uricheck_ops.append(s.split()[0])
                    if len(sysai_uricheck_ops) >= 2:
                        in_sysai_uricheck = False
                if "SystemPage.#*@7*#needHide(" in s:
                    in_sysai_syspage_needhide = True
                elif in_sysai_syspage_needhide:
                    if s.startswith("}"):
                        in_sysai_syspage_needhide = False
                    elif s and not s.startswith("#"):
                        if not sysai_syspage_needhide_first_op:
                            sysai_syspage_needhide_first_op = s.split()[0]
                        if '"hasAiModelMgr"' in s:
                            sysai_syspage_needhide_has_aimgr = True
                if "SystemAIModelsPage.#*#b3852(" in s:
                    in_sysai_b3852 = True
                elif in_sysai_b3852:
                    if s.startswith("}"):
                        in_sysai_b3852 = False
                    else:
                        if '"PAGE_TYPE_CUSTOM"' in s:
                            sysai_b3852_custom_ok = True
                        if '"PAGE_TYPE_STANDARD"' in s:
                            sysai_b3852_standard_seen = True
                if "SystemAIModelsPage.#*#c3852(" in s:
                    in_sysai_c3852 = True
                elif in_sysai_c3852:
                    if s.startswith("}"):
                        in_sysai_c3852 = False
                    elif "createemptyobject" in s:
                        sysai_c3852_nullsafe_ok = True
                if "IntentPageAdaptor.func_main_0(" in s:
                    in_intent_adaptor = True
                elif in_intent_adaptor:
                    if s.startswith("}"):
                        in_intent_adaptor = False
                    elif '"system_ai_models"' in s:
                        intent_has_sysai = True
                if "ApplicationPage.#*@8*#needHide(" in s:
                    in_and_needhide = True
                elif in_and_needhide and s and not s.startswith("#"):
                    and_needhide_ops.append(s.split()[0])
                    if len(and_needhide_ops) >= 2:
                        in_and_needhide = False
                if "ApplicationPage.#*#d3282(" in s:
                    in_and_route = True
                elif in_and_route:
                    if s.startswith("}"):
                        in_and_route = False
                    elif "# offset: 0xa66b6c," in s and '"EID_DETAIL_ENTRY"' in s:
                        and_route_ok = True
                if "SystemPage.#*@3*#needHide(" in s:
                    in_aud_needhide = True
                elif in_aud_needhide and s and not s.startswith("#"):
                    aud_needhide_ops.append(s.split()[0])
                    if len(aud_needhide_ops) >= 2:
                        in_aud_needhide = False
                if "SystemPage.#*@8*#needHide(" in s:
                    in_sys_needhide = True
                elif in_sys_needhide and s and not s.startswith("#"):
                    sys_needhide_ops.append(s.split()[0])
                    if len(sys_needhide_ops) >= 2:
                        in_sys_needhide = False
                if "SystemPage.#*#h3898(" in s:
                    in_sys_route = True
                elif in_sys_route:
                    if s.startswith("}"):
                        in_sys_route = False
                    elif "# offset: 0xbc2944," in s and '"MULTI_SCREEN_COLLABORATION_ENTRY"' in s:
                        sys_route_ok = True
                if active_sb_backend is not None:
                    if s.startswith("}"):
                        active_sb_backend = None
                    else:
                        if f'lda.str "{NEW_BUNDLE_NAME}"' in s:
                            sb_backend_flags[active_sb_backend]["bundle_ok"] = True
                        if f'lda.str "{sb_backend_targets[active_sb_backend]}"' in s:
                            sb_backend_flags[active_sb_backend]["ability_ok"] = True
                elif s.startswith(".function "):
                    for bk in sb_backend_targets:
                        if bk in s:
                            active_sb_backend = bk
                            break
                if "LandscapeStartSettingPage.#*#l3479(" in s:
                    in_l3479 = True
                elif in_l3479:
                    if s.startswith("}"):
                        in_l3479 = False
                    else:
                        if f'lda.str "{NEW_BUNDLE_NAME}"' in s:
                            l3479_bundle_ok = True
                        if f'lda.str "{DISPLAY_COLOR_ABILITY_NAME}"' in s:
                            l3479_ability_ok = True
        # Universal fail-closed IC slot bounds audit over EVERY bytecode-patched method
        ic_req_methods: list[str] = list(PATCHED_IC_AUDIT_BASE_METHODS)
        ic_code_offs: set[int] = {REFRESH_UI_OFF}
        if enable_dc:
            ic_req_methods.extend(PATCHED_IC_AUDIT_DC_METHODS)
            ic_code_offs.update({
                DISPLAY_COLOR_NEEDHIDE_OFF,
                DISPLAY_COLOR_BUNDLE_LDA_OFF,
                DISPLAY_COLOR_FLC_INIT_OFF,
                DISPLAY_COLOR_FLC_DESTROY_OFF,
            })
        if enable_sb:
            ic_req_methods.extend(PATCHED_IC_AUDIT_STAGE_B_METHODS)
            for _sn, _off, _ob, _nb, _tb in STAGE_B_BYTE_PATCHES:
                if _off >= 0x900000:
                    ic_code_offs.add(_off)
        with pa_p.open("r", encoding="utf-8", errors="replace") as fp_ic:
            ic_slot_audit = audit_pa_ic_slot_bounds(
                fp_ic,
                tuple(ic_req_methods),
                patched_code_offsets=ic_code_offs,
                strict_no_overlap_methods=("SystemAIModelsPage.#*#c3852(",),
            )
        if enable_sb:
            c3852_ic = ic_slot_audit.get("SystemAIModelsPage.#*#c3852(", {})
            if (
                c3852_ic.get("slot_number") != 5
                or c3852_ic.get("max_slot_end") != 5
                or c3852_ic.get("ic_instr_count") != 3
                or c3852_ic.get("overlap_count") != 0
            ):
                raise RuntimeError(f"c3852 IC slot layout mismatch: {c3852_ic}")

        if args.disasm_snippets_out is not None:
            args.disasm_snippets_out.parent.mkdir(parents=True, exist_ok=True)
            out_lines: list[str] = [
                "=== ark_disasm --verbose VERBATIM SNIPPETS (Wave S2 Stage B) ===",
                f"display_color_ability_lda_count={dc_ability_lda}",
                f"stage_b_ability_lda_counts={sb_ability_counts}",
                f"hide_car_ops={hide_car_ops} emerg_ops={emerg_ops} vtc_init={vtc_init_op} vtc_destroy={vtc_destroy_op}",
                f"bat_setmenu_nop_ok={bat_setmenu_nop_ok} bat_click_route_ok={bat_click_route_ok} and_needhide_ops={and_needhide_ops} and_route_ok={and_route_ok} aud_needhide_ops={aud_needhide_ops} sys_needhide_ops={sys_needhide_ops} sys_route_ok={sys_route_ok}",
                f"sb_backend_flags={sb_backend_flags}",
                f"ic_slot_bounds_audited={len(ic_slot_audit)} c3852_ic={ic_slot_audit.get('SystemAIModelsPage.#*#c3852(')}",
                "",
                "--- Matching Literal/LDA Lines ---",
                *captured_lit_lines,
                "",
            ]
            for tgt in capture_targets:
                out_lines.append(f"=== FUNCTION: {tgt} ===")
                out_lines.extend(captured_funcs.get(tgt, ["<NOT FOUND>"]))
                out_lines.append("")
            args.disasm_snippets_out.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
        abc_p.unlink(missing_ok=True)
        pa_p.unlink(missing_ok=True)
        tbl_joined = "\n".join(new_bundle_tbl)
        exp_new_lda = 3 + (1 if enable_dc else 0) + (4 if enable_sb else 0)
        if (
            legacy_disasm != 0
            or callai_exact_lda != 0
            or len(new_bundle_lda) != exp_new_lda
            or len(new_bundle_tbl) != 2
            or "0x559f5e" not in tbl_joined
            or "0x57f2eb" not in tbl_joined
            or ability_lda != 1
            or refresh_ui_first_op != "returnundefined"
        ):
            raise RuntimeError(
                f"ark_disasm check failed: legacy={legacy_disasm} callai_lda={callai_exact_lda} "
                f"new_lda={len(new_bundle_lda)}/{exp_new_lda} new_tbl={len(new_bundle_tbl)} "
                f"ability_lda={ability_lda} refresh_op={refresh_ui_first_op!r}"
            )
        if enable_dc and (
            old_landscape_ability_lda != 0
            or dc_ability_lda < 1
            or needhide5_ops != ["ldfalse", "return"]
            or flc_init_first_op != "returnundefined"
            or flc_destroy_first_op != "returnundefined"
            or not l3479_bundle_ok
            or not l3479_ability_ok
            or not lit_6be55b_has_50334602
        ):
            raise RuntimeError(
                f"ark_disasm display color gate failed: old_ls={old_landscape_ability_lda} "
                f"dc_lda={dc_ability_lda} needhide5={needhide5_ops} "
                f"flc_init={flc_init_first_op!r} flc_destroy={flc_destroy_first_op!r} "
                f"l3479_bundle={l3479_bundle_ok} l3479_abil={l3479_ability_ok} "
                f"lit_50334602={lit_6be55b_has_50334602}"
            )
        turbo_stock_ok = bool(turbo_stock_bundle_ok and turbo_stock_ability_ok and not turbo_hijacked)
        quickpay_stock_ok = bool(quickpay_stock_bundle_ok and quickpay_stock_ability_ok and not quickpay_hijacked)
        sysai_deeplink_ok = bool(
            sysai_uricheck_ops == ["ldfalse", "return"]
            and sysai_syspage_needhide_first_op == "ldexternalmodulevar"
            and sysai_syspage_needhide_has_aimgr
            and sysai_b3852_custom_ok
            and not sysai_b3852_standard_seen
            and sysai_c3852_nullsafe_ok
            and not intent_has_sysai
        )
        if enable_sb and (
            any(c < 1 for c in sb_ability_counts.values())
            or any(c != 0 for c in sb_old_ability_counts.values())
            or hide_car_ops != ["ldtrue", "return"]
            or emerg_ops != ["ldfalse", "return"]
            or vtc_init_op != "returnundefined"
            or vtc_destroy_op != "returnundefined"
            or not bat_setmenu_nop_ok
            or not bat_click_route_ok
            or not turbo_stock_ok
            or not quickpay_stock_ok
            or not sysai_deeplink_ok
            or and_needhide_ops != ["ldfalse", "return"]
            or not and_route_ok
            or aud_needhide_ops != ["ldfalse", "return"]
            or sys_needhide_ops != ["ldfalse", "return"]
            or not sys_route_ok
            or any(not (fl["bundle_ok"] and fl["ability_ok"]) for fl in sb_backend_flags.values())
        ):
            raise RuntimeError(
                f"ark_disasm Stage B gate failed: new={sb_ability_counts} old={sb_old_ability_counts} "
                f"hide_car={hide_car_ops} emerg={emerg_ops} vtc_init={vtc_init_op!r} vtc_destroy={vtc_destroy_op!r} "
                f"bat_nop={bat_setmenu_nop_ok} bat_route={bat_click_route_ok} "
                f"turbo_stock={turbo_stock_ok} quickpay_stock={quickpay_stock_ok} "
                f"sysai_deeplink={sysai_deeplink_ok} uricheck={sysai_uricheck_ops} "
                f"syspage_nh=({sysai_syspage_needhide_first_op!r},{sysai_syspage_needhide_has_aimgr}) "
                f"c3852_nullsafe={sysai_c3852_nullsafe_ok} intent_sysai={intent_has_sysai} "
                f"and_nh={and_needhide_ops} and_route={and_route_ok} aud_nh={aud_needhide_ops} "
                f"sys_nh={sys_needhide_ops} sys_route={sys_route_ok} backends={sb_backend_flags}"
            )
        disasm_rep.update({
            "legacy_hits": 0,
            "callai_exact_lda_count": 0,
            "new_bundle_lda_count": len(new_bundle_lda),
            "new_bundle_table_offsets": ["0x559f5e", "0x57f2eb"],
            "ability_lda_count": ability_lda,
            "refresh_ui_first_opcode": refresh_ui_first_op,
            "display_color_ability_lda_count": dc_ability_lda,
            "old_landscape_ability_lda_count": old_landscape_ability_lda,
            "needhide5_first_opcodes": needhide5_ops,
            "flc_init_first_opcode": flc_init_first_op,
            "flc_destroy_first_opcode": flc_destroy_first_op,
            "l3479_bundle_ok": l3479_bundle_ok,
            "l3479_ability_ok": l3479_ability_ok,
            "lit_6be55b_50334602_ok": lit_6be55b_has_50334602,
            "stage_b_ability_lda_counts": sb_ability_counts,
            "stage_b_old_ability_lda_counts": sb_old_ability_counts,
            "hide_car_ops": hide_car_ops,
            "emerg_ops": emerg_ops,
            "vtc_init_first_opcode": vtc_init_op,
            "vtc_destroy_first_opcode": vtc_destroy_op,
            "bat_setmenu_nop_ok": bat_setmenu_nop_ok,
            "bat_click_route_ok": bat_click_route_ok,
            "turbo_charge_stock_preserved": turbo_stock_ok,
            "quick_pay_stock_preserved": quickpay_stock_ok,
            "sysai_uricheck_ops": sysai_uricheck_ops,
            "sysai_syspage_needhide_untouched": bool(sysai_syspage_needhide_first_op == "ldexternalmodulevar" and sysai_syspage_needhide_has_aimgr),
            "sysai_b3852_page_type_custom": bool(sysai_b3852_custom_ok and not sysai_b3852_standard_seen),
            "sysai_c3852_nullsafe_ok": sysai_c3852_nullsafe_ok,
            "sysai_intent_adaptor_unblocked": not intent_has_sysai,
            "ic_slot_bounds_audited_count": len(ic_slot_audit),
            "ic_slot_bounds_all_ok": all(v.get("ok") is True for v in ic_slot_audit.values()),
            "ic_slot_bounds_audit": ic_slot_audit,
            "and_needhide_ops": and_needhide_ops,
            "and_route_ok": and_route_ok,
            "aud_needhide_ops": aud_needhide_ops,
            "sys_needhide_ops": sys_needhide_ops,
            "sys_route_ok": sys_route_ok,
            "stage_b_backend_flags": sb_backend_flags,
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
        "display_color_slot_abc": dc_abc_rep,
        "display_color_slot_resources_index": dc_ri_rep,
        "stage_b_abc": sb_abc_rep,
        "stage_b_resources_index": sb_ri_rep,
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
        f"[SETTINGS R8-r9+T4+STAGE-B PASS] bytes={sz1} sha256={h1} R1==R2=True "
        f"abc_str={abc_rep['callai_slot_status']} refresh_ui={abc_rep['refresh_ui_status']} "
        f"dc_slot={dc_abc_rep.get('enabled')} stage_b={sb_abc_rep.get('enabled')} "
        f"ri_sb={sb_ri_rep.get('total_entries', 0)} "
        f"ext={ext_rep['before_count']}->{ext_rep['after_count']} "
        f"tamper=4/4 BIN_HOME=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
