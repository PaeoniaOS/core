#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""b000029 Track 4 Item 4 regression suite:
System Settings "Display & Brightness" static 「小米屏幕多屏同色」 entry
targeting org.paeoniaos.device.services / DisplayColorExtAbility.

Verifies:
  1. Synthetic Panda 24.0.0.0 modules.abc patch + Adler-32 + idempotency + OOBE WLAN skip preservation.
  2. Synthetic RestoolV2 resources.index 24B equal-length replacement for resId 0x03000b8a across 5 locales
     (preserving exact zh_CN term 「小米屏幕多屏同色」).
  3. externalInfo.json + pageInfo.json validation (forced_landscape under display_settings).
  4. Optional real resigned Settings.hap artifact check (4K alignment, v3.2 verify-only, ZIP CRC, zero legacy).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"
PATCHER_PATH = TOOLS_DIR / "patch_and_resign_settings_r8r9.py"


def load_patcher():
    spec = importlib.util.spec_from_file_location("patch_and_resign_settings_r8r9", PATCHER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_synthetic_display_color_slot() -> int:
    mod = load_patcher()
    checks = 0

    # 1. Synthetic Panda 24.0.0.0 modules.abc with all OOBE Wi-Fi + Display Color anchors
    abc = bytearray(0x1360000)
    abc[:8] = b"PANDA\x00\x00\x00"
    abc[12:16] = bytes([24, 0, 0, 0])
    for _nm, (off, exp_b) in mod.PRESERVE_OOBE_WIFI_ANCHORS.items():
        abc[off : off + len(exp_b)] = exp_b
    abc[mod.DISPLAY_COLOR_NEEDHIDE_OFF : mod.DISPLAY_COLOR_NEEDHIDE_OFF + 2] = mod.DISPLAY_COLOR_NEEDHIDE_OLD
    abc[mod.DISPLAY_COLOR_NEEDHIDE_OFF + 2 : mod.DISPLAY_COLOR_NEEDHIDE_OFF + 2 + len(mod.DISPLAY_COLOR_NEEDHIDE_TAIL)] = mod.DISPLAY_COLOR_NEEDHIDE_TAIL
    abc[mod.DISPLAY_COLOR_LIT_HEAD_OFF : mod.DISPLAY_COLOR_LIT_HEAD_OFF + len(mod.DISPLAY_COLOR_LIT_HEAD_ANCHOR)] = mod.DISPLAY_COLOR_LIT_HEAD_ANCHOR
    abc[mod.DISPLAY_COLOR_LIT_RESID_OFF : mod.DISPLAY_COLOR_LIT_RESID_OFF + 4] = mod.DISPLAY_COLOR_LIT_RESID_OLD
    abc[mod.DISPLAY_COLOR_LIT_RESID_OFF + 4 : mod.DISPLAY_COLOR_LIT_RESID_OFF + 4 + len(mod.DISPLAY_COLOR_LIT_TAIL_ANCHOR)] = mod.DISPLAY_COLOR_LIT_TAIL_ANCHOR
    struct.pack_into("<I", abc, mod.DISPLAY_COLOR_LIT_PTR_REFS_EXPECTED[0], mod.DISPLAY_COLOR_LIT_HEAD_OFF)
    abc[mod.DISPLAY_COLOR_BUNDLE_LDA_OFF : mod.DISPLAY_COLOR_BUNDLE_LDA_OFF + 3] = mod.DISPLAY_COLOR_BUNDLE_LDA_OLD
    abc[mod.DISPLAY_COLOR_BUNDLE_LDA_OFF + 3 : mod.DISPLAY_COLOR_BUNDLE_LDA_OFF + 3 + len(mod.DISPLAY_COLOR_BUNDLE_LDA_TAIL)] = mod.DISPLAY_COLOR_BUNDLE_LDA_TAIL
    abc[mod.DISPLAY_COLOR_ABILITY_STR_OFF : mod.DISPLAY_COLOR_ABILITY_STR_OFF + 31] = mod.DISPLAY_COLOR_ABILITY_STR_OLD
    struct.pack_into("<I", abc, mod.DISPLAY_COLOR_ABILITY_PTR_REFS_EXPECTED[0], mod.DISPLAY_COLOR_ABILITY_STR_OFF)
    abc[mod.DISPLAY_COLOR_FLC_INIT_OFF : mod.DISPLAY_COLOR_FLC_INIT_OFF + 2] = mod.DISPLAY_COLOR_FLC_INIT_OLD
    abc[mod.DISPLAY_COLOR_FLC_INIT_OFF + 2 : mod.DISPLAY_COLOR_FLC_INIT_OFF + 2 + len(mod.DISPLAY_COLOR_FLC_INIT_TAIL)] = mod.DISPLAY_COLOR_FLC_INIT_TAIL
    abc[mod.DISPLAY_COLOR_FLC_DESTROY_OFF : mod.DISPLAY_COLOR_FLC_DESTROY_OFF + 2] = mod.DISPLAY_COLOR_FLC_DESTROY_OLD
    abc[mod.DISPLAY_COLOR_FLC_DESTROY_OFF + 2 : mod.DISPLAY_COLOR_FLC_DESTROY_OFF + 2 + len(mod.DISPLAY_COLOR_FLC_DESTROY_TAIL)] = mod.DISPLAY_COLOR_FLC_DESTROY_TAIL
    struct.pack_into("<I", abc, 8, zlib.adler32(memoryview(abc)[12:]) & 0xFFFFFFFF)

    abc1, r1 = mod.patch_display_color_slot_abc(bytes(abc), allow_idempotent=False, check_oobe_wifi=True)
    assert all(v == "patched" for v in r1["sites"].values())
    assert len(r1["oobe_wifi_anchors_verified"]) == 9
    assert abc1[mod.DISPLAY_COLOR_NEEDHIDE_OFF : mod.DISPLAY_COLOR_NEEDHIDE_OFF + 2] == b"\x03\x64"
    assert abc1[mod.DISPLAY_COLOR_LIT_RESID_OFF : mod.DISPLAY_COLOR_LIT_RESID_OFF + 4] == struct.pack("<I", 50334602)
    assert abc1[mod.DISPLAY_COLOR_BUNDLE_LDA_OFF : mod.DISPLAY_COLOR_BUNDLE_LDA_OFF + 3] == b"\x3e\xb0\xad"
    assert abc1[mod.DISPLAY_COLOR_ABILITY_STR_OFF : mod.DISPLAY_COLOR_ABILITY_STR_OFF + 31] == mod.DISPLAY_COLOR_ABILITY_STR_NEW
    assert abc1[mod.DISPLAY_COLOR_FLC_INIT_OFF : mod.DISPLAY_COLOR_FLC_INIT_OFF + 2] == b"\x65\xd5"
    assert abc1[mod.DISPLAY_COLOR_FLC_DESTROY_OFF : mod.DISPLAY_COLOR_FLC_DESTROY_OFF + 2] == b"\x65\xd5"
    assert (zlib.adler32(abc1[12:]) & 0xFFFFFFFF) == struct.unpack_from("<I", abc1, 8)[0]
    checks += 8

    # Idempotency & strict rejection without allow_idempotent
    try:
        mod.patch_display_color_slot_abc(abc1, allow_idempotent=False)
        raise AssertionError("Expected rejection on already-patched abc without allow_idempotent")
    except ValueError:
        checks += 1
    abc2, r2 = mod.patch_display_color_slot_abc(abc1, allow_idempotent=True)
    assert abc2 == abc1 and all(v == "already_patched" for v in r2["sites"].values())
    checks += 1

    # 2. Synthetic RestoolV2 resources.index for 0x03000b8a
    ri = bytearray(0x5C0000)
    ri[: len(mod.RESTOOL_MAGIC)] = mod.RESTOOL_MAGIC
    struct.pack_into("<III", ri, 128, len(ri), mod.RESTOOL_EXPECTED_LKC_CNT, mod.RESTOOL_EXPECTED_DATA_OFF)
    ri[mod.RESTOOL_IDSS_OFF : mod.RESTOOL_IDSS_OFF + 4] = b"IDSS"
    ri[mod.RESTOOL_EXPECTED_DATA_OFF : mod.RESTOOL_EXPECTED_DATA_OFF + 4] = b"DATA"
    for _loc, loff, exp_b in mod.RESTOOL_CAR_RESCUE_CHECKS:
        struct.pack_into("<H", ri, loff, len(exp_b))
        ri[loff + 2 : loff + 2 + len(exp_b)] = exp_b
    struct.pack_into(
        "<III", ri, mod.RESTOOL_DISPLAY_COLOR_REC_OFF,
        mod.RESTOOL_DISPLAY_COLOR_RID, mod.RESTOOL_DISPLAY_COLOR_REC_SZ, mod.RESTOOL_DISPLAY_COLOR_LOCALE_CNT,
    )
    repl_map = {cid: (loff, ob) for _loc, cid, loff, ob, _nb in mod.DISPLAY_COLOR_REPLACEMENTS}
    filler = [c for c in range(1, 64) if c not in repl_map][: mod.RESTOOL_DISPLAY_COLOR_LOCALE_CNT - len(repl_map)]
    dummy_off = 0x220000
    for i, cid in enumerate(sorted(list(repl_map.keys()) + filler)):
        if cid in repl_map:
            loff, ob = repl_map[cid]
            struct.pack_into("<II", ri, mod.RESTOOL_DISPLAY_COLOR_REC_OFF + 12 + i * 8, cid, loff)
            struct.pack_into("<H", ri, loff, len(ob))
            ri[loff + 2 : loff + 2 + len(ob)] = ob
        else:
            struct.pack_into("<II", ri, mod.RESTOOL_DISPLAY_COLOR_REC_OFF + 12 + i * 8, cid, dummy_off)
            struct.pack_into("<H", ri, dummy_off, 4)
            ri[dummy_off + 2 : dummy_off + 6] = b"test"
            dummy_off += 16

    ri1, rr1 = mod.patch_display_color_resources_index(bytes(ri), allow_idempotent=False)
    assert rr1["replaced_count"] == 5 and rr1["already_patched_count"] == 0
    zh_cn_term = "\u5c0f\u7c73\u5c4f\u5e55\u591a\u5c4f\u540c\u8272".encode("utf-8")
    assert ri1[0x579199 + 2 : 0x579199 + 2 + 24] == zh_cn_term
    ri2, rr2 = mod.patch_display_color_resources_index(ri1, allow_idempotent=True)
    assert ri2 == ri1 and rr2["already_patched_count"] == 5
    checks += 3

    # 3. externalInfo.json & pageInfo.json with forced_landscape deduplication (single owner!)
    ext_in = json.dumps({
        "externalInfos": [
            {"bundleName": "com.ohos.sceneboard", "moduleName": "phone_sceneboard", "entryKey": ["desktop_settings", "forced_landscape"]},
            {"bundleName": "com.ohos.sceneboard", "moduleName": "pad_sceneboard", "entryKey": ["desktop_settings", "forced_landscape"]},
            {"bundleName": "com.huawei.hmos.restores", "moduleName": "entry", "entryKey": ["application_restore_settings"]},
            {"bundleName": "org.paeoniaos.device.services", "moduleName": "entry", "entryKey": ["car_rescue_assist_entry", "accessibility_text_call"]},
        ]
    }).encode("utf-8")
    ext1, er1 = mod.patch_external_info_json(ext_in, allow_idempotent=True, enable_display_color_slot=True)
    assert er1["uods_entry_keys"] == ["car_rescue_assist_entry", "accessibility_text_call", "forced_landscape"]
    assert er1["display_color_slot_status"] == "added"
    assert er1["deduped_display_color_owners"] == [
        "com.ohos.sceneboard/phone_sceneboard",
        "com.ohos.sceneboard/pad_sceneboard",
    ]
    assert er1["display_color_sole_owner"] == "org.paeoniaos.device.services/entry"
    ext1_list = json.loads(ext1.decode("utf-8"))["externalInfos"]
    fl_owners = [x["bundleName"] for x in ext1_list if "forced_landscape" in (x.get("entryKey") or [])]
    assert fl_owners == ["org.paeoniaos.device.services"]
    ext2, er2 = mod.patch_external_info_json(ext1, allow_idempotent=True, enable_display_color_slot=True)
    assert ext2 == ext1 and er2["display_color_slot_status"] == "already_present"
    assert er2["deduped_display_color_owners"] == []
    checks += 4

    pg_in = json.dumps({
        "pageInfos": [
            {"entryKey": "car_rescue_assist_entry", "isVisible": True},
            {"entryKey": "accessibility_text_call", "isVisible": True},
            {"entryKey": "fingerprint_key_shortcuts_settings", "isVisible": False},
            {"entryKey": "application_restore_settings", "isVisible": True},
            {"entryKey": "forced_landscape", "parentKey": "display_settings", "isVisible": True},
        ]
    }).encode("utf-8")
    pr = mod.validate_page_info_json(pg_in, check_display_color_slot=True)
    assert pr["display_color_slot_visible"] is True
    checks += 1
    return checks


def verify_resigned_settings_hap(settings_hap: Path) -> int:
    mod = load_patcher()
    defaults = mod.resolve_default_paths()
    checks = 0
    raw = settings_hap.read_bytes()
    mod.check_bin_home_zero(raw)
    zh_cn_term = "\u5c0f\u7c73\u5c4f\u5e55\u591a\u5c4f\u540c\u8272".encode("utf-8")
    with zipfile.ZipFile(settings_hap, "r") as zf:
        assert zf.testzip() is None
        abc = zf.read("ets/modules.abc")
        ri = zf.read("resources.index")
        ext = json.loads(zf.read(mod.EXT_INFO_ENTRY).decode("utf-8"))["externalInfos"]
        uods = [x for x in ext if x.get("bundleName") == mod.NEW_BUNDLE_NAME]
        assert len(uods) == 1
        assert uods[0]["entryKey"] == ["accessibility_text_call", "forced_landscape", *mod.STAGE_B_ENTRY_KEYS]
        assert not any("car_rescue_assist_entry" in (x.get("entryKey") or []) for x in ext)
        pg = json.loads(zf.read(mod.PAGE_INFO_ENTRY).decode("utf-8"))["pageInfos"]
        car = next(x for x in pg if x.get("entryKey") == "car_rescue_assist_entry")
        assert car.get("isVisible") is False
        fl_owners = [
            f"{x.get('bundleName')}/{x.get('moduleName')}"
            for x in ext if "forced_landscape" in (x.get("entryKey") or [])
        ]
        assert fl_owners == [f"{mod.NEW_BUNDLE_NAME}/entry"], f"forced_landscape conflict: {fl_owners}"
        assert abc[mod.DISPLAY_COLOR_NEEDHIDE_OFF : mod.DISPLAY_COLOR_NEEDHIDE_OFF + 2] == b"\x03\x64"
        assert abc[mod.DISPLAY_COLOR_LIT_RESID_OFF : mod.DISPLAY_COLOR_LIT_RESID_OFF + 4] == struct.pack("<I", 50334602)
        assert abc[mod.DISPLAY_COLOR_BUNDLE_LDA_OFF : mod.DISPLAY_COLOR_BUNDLE_LDA_OFF + 3] == b"\x3e\xb0\xad"
        assert abc[mod.DISPLAY_COLOR_ABILITY_STR_OFF : mod.DISPLAY_COLOR_ABILITY_STR_OFF + 31] == mod.DISPLAY_COLOR_ABILITY_STR_NEW
        assert abc[mod.DISPLAY_COLOR_FLC_INIT_OFF : mod.DISPLAY_COLOR_FLC_INIT_OFF + 2] == b"\x65\xd5"
        assert abc[mod.DISPLAY_COLOR_FLC_DESTROY_OFF : mod.DISPLAY_COLOR_FLC_DESTROY_OFF + 2] == b"\x65\xd5"
        for _nm, (off, exp_b) in mod.PRESERVE_OOBE_WIFI_ANCHORS.items():
            assert abc[off : off + len(exp_b)] == exp_b
        assert ri[0x579199 + 2 : 0x579199 + 2 + 24] == zh_cn_term
        # 4K alignment check
        for zi in zf.infolist():
            fn = zi.filename
            fl, el = struct.unpack_from("<HH", raw, zi.header_offset + 26)
            doff = zi.header_offset + 30 + fl + el
            if fn == "ets/modules.abc":
                assert zi.compress_type == 0 and doff == 4096
            elif fn == "resources.index" or (fn.endswith(".so") and zi.compress_type == 0):
                assert doff % 4096 == 0, f"{fn} misaligned: {doff}"
        checks += 10
    vp = subprocess.run(
        [str(defaults["signer"]), "--verify-only", "--in", str(settings_hap), "--cert-dir", str(defaults["cert_dir"])],
        capture_output=True, text=True, check=True,
    )
    out = vp.stdout + vp.stderr
    assert "VERIFY_OK" in out and "cs_libs=4" in out and f"owner_id={mod.EXPECTED_OWNER_ID}" in out
    checks += 1
    return checks


def main() -> int:
    ap = argparse.ArgumentParser(description="b000029 T4 Settings.hap Display Multi-Panel Color static slot tests")
    ap.add_argument("--settings-hap", type=Path, default=None)
    args = ap.parse_args()
    c1 = test_synthetic_display_color_slot()
    c2 = verify_resigned_settings_hap(args.settings_hap) if args.settings_hap else 0
    print(f"B000029_T4_SETTINGS_DISPLAY_COLOR_SLOT PASS total={c1 + c2} synth={c1} artifact={c2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
