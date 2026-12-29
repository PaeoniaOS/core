#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Wave S2 Stage B Settings.hap patch & resign automated gate suite.

Covers:
  1. Synthetic Panda 24.0.0.0 ets/modules.abc Stage B patch (hide car_rescue_assist_entry
     @ 0xbe483e -> 02 64 d5 d5 + 5 dormant category slots + 0x57F2EB/0x400C6D/0x5832cc intact
     + 9 OOBE WLAN skip & 5 Wi-Fi/baseband anchors intact + Adler-32 + idempotency + ULEB128
     ability string match against module.json5).
  2. Synthetic RestoolV2 resources.index Stage B 6 groups x 5 locales = 30 equal-length
     replacements + zero size change + idempotency.
  3. pageInfo.json & externalInfo.json Stage B mutations (hide car_rescue_assist_entry,
     dedupe emergency_rescue_reminder_entry from emergencycommunication, preserve sceneboard
     multi_window_force_switch, sole ownership for org.paeoniaos.device.services/entry).
  4. Optional real signed Stage B Settings.hap artifact verification (--settings-hap).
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

CTRL_ROOT = Path(__file__).resolve().parents[1]
PATCHER_PATH = CTRL_ROOT / "tools/patch_and_resign_settings_r8r9.py"
MODULE_JSON5 = CTRL_ROOT / "app/hap/entry/src/main/module.json5"


def load_patcher():
    spec = importlib.util.spec_from_file_location("patch_and_resign_settings_r8r9", PATCHER_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def decode_panda_1b_str(buf: bytes, off: int) -> str:
    tag = buf[off]
    assert (tag & 0x80) == 0 and (tag & 1) == 1, f"Expected 1B ASCII Panda tag @ {off:#x}, got {tag:#x}"
    slen = tag >> 1
    raw = buf[off + 1 : off + 1 + slen]
    assert buf[off + 1 + slen] == 0, f"Missing NUL terminator after string @ {off:#x}"
    return raw.decode("utf-8")


def test_synthetic_stage_b() -> int:
    mod = load_patcher()
    checks = 0

    mod_j = json.loads(MODULE_JSON5.read_text(encoding="utf-8"))
    ext_names = {e["name"] for e in mod_j["module"]["extensionAbilities"]}
    for ab in mod.STAGE_B_ABILITY_NAMES:
        assert ab in ext_names, f"{ab} missing from module.json5 extensionAbilities"
    checks += 1

    # 1. Synthetic Panda 24.0.0.0 modules.abc
    abc = bytearray(0x1360000)
    abc[:8] = b"PANDA\x00\x00\x00"
    abc[12:16] = bytes([24, 0, 0, 0])
    abc[mod.BUNDLE_STR_OFF : mod.BUNDLE_STR_OFF + len(mod.BUNDLE_STR_EXPECTED)] = mod.BUNDLE_STR_EXPECTED
    abc[mod.ABILITY_ANCHOR_OFF : mod.ABILITY_ANCHOR_OFF + len(mod.ABILITY_ANCHOR_BYTES)] = mod.ABILITY_ANCHOR_BYTES
    abc[mod.UNTOUCHED_MWFS_STR_OFF : mod.UNTOUCHED_MWFS_STR_OFF + len(mod.UNTOUCHED_MWFS_STR_BYTES)] = mod.UNTOUCHED_MWFS_STR_BYTES
    abc[mod.UNTOUCHED_TURBO_BUNDLE_LDA_OFF : mod.UNTOUCHED_TURBO_BUNDLE_LDA_OFF + len(mod.UNTOUCHED_TURBO_BUNDLE_LDA_BYTES)] = mod.UNTOUCHED_TURBO_BUNDLE_LDA_BYTES
    abc[mod.UNTOUCHED_TURBO_ABILITY_STR_OFF : mod.UNTOUCHED_TURBO_ABILITY_STR_OFF + len(mod.UNTOUCHED_TURBO_ABILITY_STR_BYTES)] = mod.UNTOUCHED_TURBO_ABILITY_STR_BYTES
    abc[mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF : mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF + len(mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_BYTES)] = mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_BYTES
    abc[mod.UNTOUCHED_QUICKPAY_ABILITY_STR_OFF : mod.UNTOUCHED_QUICKPAY_ABILITY_STR_OFF + len(mod.UNTOUCHED_QUICKPAY_ABILITY_STR_BYTES)] = mod.UNTOUCHED_QUICKPAY_ABILITY_STR_BYTES
    abc[mod.UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF : mod.UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF + len(mod.UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_BYTES)] = mod.UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_BYTES
    abc[mod.UNTOUCHED_ANN_SLOT4_OFF : mod.UNTOUCHED_ANN_SLOT4_OFF + len(mod.UNTOUCHED_ANN_SLOT4_BYTES)] = mod.UNTOUCHED_ANN_SLOT4_BYTES
    abc[mod.UNTOUCHED_ANN_SLOT5_OFF : mod.UNTOUCHED_ANN_SLOT5_OFF + len(mod.UNTOUCHED_ANN_SLOT5_BYTES)] = mod.UNTOUCHED_ANN_SLOT5_BYTES
    struct.pack_into("<I", abc, mod.STAGE_B_AND_SUB_RESID_OFF, 0x0300008C)
    for _nm, (off, exp_b) in mod.PRESERVE_OOBE_WIFI_ANCHORS.items():
        abc[off : off + len(exp_b)] = exp_b
    for _nm, (off, exp_b) in mod.PRESERVE_ABC_ANCHORS.items():
        abc[off : off + len(exp_b)] = exp_b
    for _hnm, hoff in mod.STAGE_B_TITLE_LIT_HEADS:
        abc[hoff : hoff + len(mod.STAGE_B_LIT_HEAD_BYTES)] = mod.STAGE_B_LIT_HEAD_BYTES
    for _sn, off, old_b, _new_b, tail_b in mod.STAGE_B_BYTE_PATCHES:
        abc[off : off + len(old_b)] = old_b
        abc[off + len(old_b) : off + len(old_b) + len(tail_b)] = tail_b
    for _sn, off, refs, old_b, _new_b in mod.STAGE_B_ABILITY_STRINGS:
        abc[off : off + len(old_b)] = old_b
        for r_off in refs:
            struct.pack_into("<I", abc, r_off, off)
    struct.pack_into("<I", abc, 8, zlib.adler32(memoryview(abc)[12:]) & 0xFFFFFFFF)

    abc1, rep1 = mod.patch_stage_b_abc(bytes(abc), allow_idempotent=False)
    assert rep1["public_bundle_slot_0x57f2eb_intact"] is True
    assert rep1["turbo_charge_page_stock_preserved"] is True
    assert rep1["quick_pay_page_stock_preserved"] is True
    assert rep1["sysai_uricheck_decoupled_from_syspage"] is True
    assert all(v == "patched" for v in rep1["sites"].values())
    assert abc1[mod.HIDE_CAR_RESCUE_OFF : mod.HIDE_CAR_RESCUE_OFF + 4] == b"\x02\x64\xd5\xd5"
    assert abc1[0xBE4CA4 : 0xBE4CA8] == b"\x03\x64\xd5\xd5"
    # P0-2 & R1 P1-1 anti-regression: live TurboChargePage & installed QuickPaySettings 100% untouched
    assert abc1[mod.UNTOUCHED_TURBO_BUNDLE_LDA_OFF : mod.UNTOUCHED_TURBO_BUNDLE_LDA_OFF + 3] == b"\x3e\x9f\x9b"
    assert abc1[mod.UNTOUCHED_TURBO_ABILITY_STR_OFF : mod.UNTOUCHED_TURBO_ABILITY_STR_OFF + 25] == b"\x2fTurboChargeUIExtAbility\x00"
    assert abc1[mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF : mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF + 3] == b"\x3e\xf2\xaf"
    assert abc1[mod.UNTOUCHED_QUICKPAY_ABILITY_STR_OFF : mod.UNTOUCHED_QUICKPAY_ABILITY_STR_OFF + 22] == b"\x29QuickPayUIExtAbility\x00"
    # R1 P1-2: SystemPage.#*@7*#needHide stays untouched while UriCheckUtils.#~@0>@1*#^d -> ldfalse; return; nop
    assert abc1[mod.UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF : mod.UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF + 4] == b"\x7e\x24\x61\x00"
    assert abc1[mod.UNTOUCHED_ANN_SLOT4_OFF : mod.UNTOUCHED_ANN_SLOT4_OFF + len(mod.UNTOUCHED_ANN_SLOT4_BYTES)] == mod.UNTOUCHED_ANN_SLOT4_BYTES
    assert abc1[mod.UNTOUCHED_ANN_SLOT5_OFF : mod.UNTOUCHED_ANN_SLOT5_OFF + len(mod.UNTOUCHED_ANN_SLOT5_BYTES)] == mod.UNTOUCHED_ANN_SLOT5_BYTES
    assert abc1[mod.C3852_SLOTNUM_TAG6_VAL_OFF : mod.C3852_SLOTNUM_TAG6_VAL_OFF + 4] == mod.C3852_SLOTNUM_TAG6_NEW
    assert abc1[0xBBF971 : 0xBBF992] == bytes.fromhex("6004fb130051050461043c1043011750043c204303fe5f04600464d5d5d5d5d5d5")
    assert abc1[0xD669C6 : 0xD669C9] == b"\x03\x64\xd5"
    assert abc1[0xA7767B : 0xA7767F] == bytes.fromhex("420272b1")
    assert abc1[0xBBFA92 : 0xBBFA9A] == bytes.fromhex("3eb0ad3d103e76b1")
    assert (zlib.adler32(abc1[12:]) & 0xFFFFFFFF) == struct.unpack_from("<I", abc1, 8)[0]
    for (_sn, off, _refs, _old_b, _new_b), exp_name in zip(mod.STAGE_B_ABILITY_STRINGS, mod.STAGE_B_ABILITY_NAMES):
        assert decode_panda_1b_str(abc1, off) == exp_name
    checks += 17

    # P0-2 & R1 P1-1 fail-closed: tampered TurboChargePage or QuickPaySettings bytes MUST be rejected
    for bad_off, bad_bytes, label in (
        (mod.UNTOUCHED_TURBO_BUNDLE_LDA_OFF, b"\x3e\xb0\xad", "TurboChargePage"),
        (mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF, b"\x3e\xb0\xad", "QuickPaySettings"),
    ):
        tampered = bytearray(abc)
        tampered[bad_off : bad_off + len(bad_bytes)] = bad_bytes
        struct.pack_into("<I", tampered, 8, zlib.adler32(memoryview(tampered)[12:]) & 0xFFFFFFFF)
        try:
            mod.patch_stage_b_abc(bytes(tampered), allow_idempotent=False)
            raise AssertionError(f"Expected rejection when {label} bundle lda is hijacked")
        except ValueError:
            checks += 1

    try:
        mod.patch_stage_b_abc(abc1, allow_idempotent=False)
        raise AssertionError("Expected rejection without allow_idempotent")
    except ValueError:
        checks += 1
    abc2, rep2 = mod.patch_stage_b_abc(abc1, allow_idempotent=True)
    assert abc2 == abc1 and all(v == "already_patched" for v in rep2["sites"].values())
    checks += 1

    # 2. Synthetic RestoolV2 resources.index with all 6 Stage B groups (30 strings)
    ri = bytearray(0x5E0000)
    ri[: len(mod.RESTOOL_MAGIC)] = mod.RESTOOL_MAGIC
    struct.pack_into("<III", ri, 128, len(ri), mod.RESTOOL_EXPECTED_LKC_CNT, mod.RESTOOL_EXPECTED_DATA_OFF)
    ri[mod.RESTOOL_IDSS_OFF : mod.RESTOOL_IDSS_OFF + 4] = b"IDSS"
    ri[mod.RESTOOL_EXPECTED_DATA_OFF : mod.RESTOOL_EXPECTED_DATA_OFF + 4] = b"DATA"
    for _loc, loff, exp_b in mod.RESTOOL_CAR_RESCUE_CHECKS:
        struct.pack_into("<H", ri, loff, len(exp_b))
        ri[loff + 2 : loff + 2 + len(exp_b)] = exp_b
    dummy_off = 0x240000
    for _gname, rec_off, rid, rec_sz, loc_cnt, repls in mod.STAGE_B_RESTOOL_GROUPS:
        struct.pack_into("<III", ri, rec_off, rid, rec_sz, loc_cnt)
        rmap = {cid: (loff, ob) for _loc, cid, loff, ob, _nb in repls}
        filler = [c for c in range(1, 64) if c not in rmap][: loc_cnt - len(rmap)]
        for i, cid in enumerate(sorted(list(rmap.keys()) + filler)):
            if cid in rmap:
                loff, ob = rmap[cid]
                struct.pack_into("<II", ri, rec_off + 12 + i * 8, cid, loff)
                struct.pack_into("<H", ri, loff, len(ob))
                ri[loff + 2 : loff + 2 + len(ob)] = ob
            else:
                struct.pack_into("<II", ri, rec_off + 12 + i * 8, cid, dummy_off)
                struct.pack_into("<H", ri, dummy_off, 4)
                ri[dummy_off + 2 : dummy_off + 6] = b"test"
                dummy_off += 16

    ri1, rr1 = mod.patch_stage_b_resources_index(bytes(ri), allow_idempotent=False)
    assert len(ri1) == len(ri) and rr1["replaced_count"] == 30 and rr1["already_patched_count"] == 0
    ri2, rr2 = mod.patch_stage_b_resources_index(ri1, allow_idempotent=True)
    assert ri2 == ri1 and rr2["already_patched_count"] == 30
    checks += 2

    # 3. pageInfo.json + externalInfo.json
    pg_in = json.dumps({
        "pageInfos": [
            {"entryKey": "car_rescue_assist_entry", "parentKey": "system_and_updates", "isVisible": True},
            {"entryKey": "accessibility_text_call", "parentKey": "accessibility_feature", "isVisible": True},
            {"entryKey": "forced_landscape", "parentKey": "display_settings", "isVisible": True},
            {"entryKey": "fingerprint_key_shortcuts_settings", "parentKey": "quick_gestures", "isVisible": False},
            {"entryKey": "application_restore_settings", "parentKey": "application_and_service_settings", "isVisible": True},
            {"entryKey": "more_battery_settings", "parentKey": "battery", "isVisible": True},
            {"entryKey": "pad_app_acceleration_service_settings", "parentKey": "application_and_service_settings", "isVisible": True},
            {"entryKey": "system_select_words", "parentKey": "system_and_updates", "isVisible": True},
            {"entryKey": "turbo_charge_settings", "parentKey": "battery", "isVisible": True},
            {"entryKey": "quick_pay", "parentKey": "system_and_updates", "isVisible": True},
            {"entryKey": "system_ai_models", "parentKey": "system_and_updates", "isVisible": True},
            {"entryKey": "eid_detail_entry", "parentKey": "about_device", "isVisible": True},
            {"entryKey": "virtual_touchpad_entry", "parentKey": "system_and_updates", "isVisible": True},
            {"entryKey": "emergency_rescue_reminder_entry", "parentKey": "system_and_updates", "isVisible": True},
            {"entryKey": "multi_screen_collaboration_entry", "parentKey": "more_connections_settings", "isVisible": True},
        ]
    }).encode("utf-8")
    pg1, pr1 = mod.patch_page_info_json(pg_in, allow_idempotent=False, hide_car_rescue=True)
    assert pr1["car_rescue_status"] == "hidden" and pr1["car_rescue_visible"] is False
    vr = mod.validate_page_info_json(pg1, check_display_color_slot=True, expect_car_rescue_hidden=True, check_stage_b_slots=True)
    assert (
        len(vr["stage_b_slots_visible"]) == 5
        and vr["system_ai_models_slot_visible"] is True
        and vr["turbo_charge_stock_visible"] is True
        and vr["quick_pay_stock_visible"] is True
    )
    pg2, pr2 = mod.patch_page_info_json(pg1, allow_idempotent=True, hide_car_rescue=True)
    assert pg2 == pg1 and pr2["car_rescue_status"] == "already_hidden"
    checks += 3

    ext_in = json.dumps({
        "externalInfos": [
            {"bundleName": "com.huawei.batterycare", "moduleName": "batterycare", "entryKey": ["turbo_charge_settings", "battery_health_entry"]},
            {"bundleName": "com.huawei.hmos.quickpay", "moduleName": "entry", "entryKey": ["scan_code", "quick_pay"]},
            {"bundleName": "com.huawei.hmos.hmmodelfoundation", "moduleName": "entry", "entryKey": ["system_ai_models"]},
            {"bundleName": "com.ohos.sceneboard", "moduleName": "phone_sceneboard", "entryKey": ["forced_landscape", "multi_window_force_switch"]},
            {"bundleName": "com.ohos.sceneboard", "moduleName": "default_notificationmanagement", "entryKey": ["multi_screen_collaboration_entry", "other_notif"]},
            {"bundleName": "com.huawei.hmos.emergencycommunication", "moduleName": "entry", "entryKey": ["sos_emergency_help_entry", "emergency_rescue_reminder_entry"]},
            {"bundleName": "com.huawei.hmos.restores", "moduleName": "entry", "entryKey": ["application_restore_settings"]},
            {"bundleName": "org.paeoniaos.device.services", "moduleName": "entry", "entryKey": ["car_rescue_assist_entry", "accessibility_text_call", "forced_landscape"]},
        ]
    }).encode("utf-8")
    ext1, er1 = mod.patch_external_info_json(ext_in, allow_idempotent=True, enable_display_color_slot=True, enable_stage_b_slots=True)
    assert er1["removed_car_rescue_assist_entry"] is True
    assert er1["uods_entry_keys"] == ["accessibility_text_call", "forced_landscape", *mod.STAGE_B_ENTRY_KEYS]
    assert "turbo_charge_settings" not in er1["uods_entry_keys"]
    assert "quick_pay" not in er1["uods_entry_keys"]
    assert er1["turbo_charge_owners"] == ["com.huawei.batterycare/batterycare"]
    assert er1["quick_pay_owners"] == ["com.huawei.hmos.quickpay/entry"]
    ext1_j = json.loads(ext1.decode("utf-8"))["externalInfos"]
    bc_item = next(x for x in ext1_j if x["bundleName"] == mod.BATTERY_CARE_BUNDLE_NAME)
    assert bc_item["entryKey"] == ["turbo_charge_settings", "battery_health_entry"]
    qp_item = next(x for x in ext1_j if x["bundleName"] == mod.QUICKPAY_BUNDLE_NAME)
    assert qp_item["entryKey"] == ["scan_code", "quick_pay"]
    hm_item = next(x for x in ext1_j if x["bundleName"] == mod.HMMODEL_BUNDLE_NAME)
    assert hm_item["entryKey"] == []
    sb_item = next(x for x in ext1_j if x["bundleName"] == "com.ohos.sceneboard" and x["moduleName"] == "phone_sceneboard")
    assert "multi_window_force_switch" in sb_item["entryKey"] and "forced_landscape" not in sb_item["entryKey"]
    sb_notif = next(x for x in ext1_j if x["bundleName"] == mod.SCENEBOARD_BUNDLE_NAME and x["moduleName"] == "default_notificationmanagement")
    assert sb_notif["entryKey"] == ["other_notif"]
    em_item = next(x for x in ext1_j if x["bundleName"] == mod.EMERGENCY_COMM_BUNDLE_NAME)
    assert em_item["entryKey"] == ["sos_emergency_help_entry"]
    assert set(er1["deduped_stage_b_owners"]) == {
        "com.huawei.hmos.hmmodelfoundation/entry:system_ai_models",
        "com.huawei.hmos.emergencycommunication/entry:emergency_rescue_reminder_entry",
        "com.ohos.sceneboard/default_notificationmanagement:multi_screen_collaboration_entry",
    }
    ext2, er2 = mod.patch_external_info_json(ext1, allow_idempotent=True, enable_display_color_slot=True, enable_stage_b_slots=True)
    assert ext2 == ext1 and er2["removed_car_rescue_assist_entry"] is False
    # R1 P1-1 anti-collision gate: battery slot deduped bundle MUST NEVER be in installed bundles
    slots_cfg = json.loads((CTRL_ROOT / "configs/settings_external_slots_r4p10.json").read_text(encoding="utf-8"))
    bat_sec = next(s for s in slots_cfg["sections"] if s["section"] == "battery")
    bat_dedup_bundle = bat_sec["deduped_from"].split("/", 1)[0]
    assert bat_dedup_bundle == mod.HMMODEL_BUNDLE_NAME
    installed_known_live_bundles = {
        "com.huawei.batterycare",
        "com.huawei.hmos.quickpay",
        "com.huawei.hmos.settings",
        "com.ohos.sceneboard",
    }
    assert bat_dedup_bundle not in installed_known_live_bundles
    checks += 9

    # R2 P1-NEW: Universal IC slot bounds gate positive + negative adversarial unit tests
    good_pa = [
        "L_ESSlotNumberAnnotation:\n",
        "\tu32 SlotNumber { 0x5 }\n",
        ".language ArkTS\n",
        ".function any com.huawei.hmos.settings.phone_settings.ets.Setting.System.SystemAIModelsPage.#*#c3852(any a0, any a1, any a2, any a3) <static> {\n",
        "#   CODE:\n",
        "\tlda a3 # offset: 0xbbf971, [V8]\n",
        "\tcallruntime.istrue 0x0 # offset: 0xbbf973, [PREF_IMM8]\n",
        "\tjnez jump_label_0 # offset: 0xbbf976, [IMM8]\n",
        "\tcreateemptyobject # offset: 0xbbf978, [NONE]\n",
        "\tsta a3 # offset: 0xbbf979, [V8]\n",
        "jump_label_0:\n",
        "\tldlexvar 0x0, 0x1 # offset: 0xbbf97b, [IMM4_IMM4]\n",
        "\tstobjbyname 0x1, \"bundleName\", a3 # offset: 0xbbf97d, [IMM8_ID16_V8]\n",
        "\tldlexvar 0x0, 0x2 # offset: 0xbbf982, [IMM4_IMM4]\n",
        "\tstobjbyname 0x3, \"abilityName\", a3 # offset: 0xbbf984, [IMM8_ID16_V8]\n",
        "\tlda a3 # offset: 0xbbf989, [V8]\n",
        "\treturn # offset: 0xbbf98b, [NONE]\n",
        "}\n",
    ]
    ic_ok = mod.audit_pa_ic_slot_bounds(
        good_pa,
        ("SystemAIModelsPage.#*#c3852(",),
        patched_code_offsets={0xBBF971},
    )
    assert ic_ok["SystemAIModelsPage.#*#c3852("]["slot_number"] == 5
    assert ic_ok["SystemAIModelsPage.#*#c3852("]["max_slot_end"] == 5
    assert ic_ok["SystemAIModelsPage.#*#c3852("]["overlap_count"] == 0
    checks += 1

    # Neg 1: Exact R2 P1-NEW bug (SlotNumber=0x4 with callruntime.istrue 0x4 -> 4+1=5 > 4) MUST FAIL
    neg_r2 = [
        "L_ESSlotNumberAnnotation:\n",
        "\tu32 SlotNumber { 0x4 }\n",
        ".language ArkTS\n",
        ".function any com.huawei.hmos.settings.phone_settings.ets.Setting.System.SystemAIModelsPage.#*#c3852(any a0, any a1, any a2, any a3) <static> {\n",
        "#   CODE:\n",
        "\tcallruntime.istrue 0x4 # offset: 0xbbf973, [PREF_IMM8]\n",
        "\tstobjbyname 0x0, \"bundleName\", a3 # offset: 0xbbf97d, [IMM8_ID16_V8]\n",
        "\tstobjbyname 0x2, \"abilityName\", a3 # offset: 0xbbf984, [IMM8_ID16_V8]\n",
        "}\n",
    ]
    # Neg 2: Width-2 off-by-one overflow (stobjbyname 0x3 with SlotNumber=0x4 -> 3+2=5 > 4) MUST FAIL
    neg_w2 = [
        "L_ESSlotNumberAnnotation:\n",
        "\tu32 SlotNumber { 0x4 }\n",
        ".language ArkTS\n",
        ".function any Demo.#*#f(any a0) <static> {\n",
        "#   CODE:\n",
        "\tstobjbyname 0x3, \"abilityName\", a3 # offset: 0xbbf984, [IMM8_ID16_V8]\n",
        "}\n",
    ]
    # Neg 3: Missing L_ESSlotNumberAnnotation before patched method MUST FAIL
    neg_no_ann = [
        ".function any Demo.#*#f(any a0) <static> {\n",
        "#   CODE:\n",
        "\tstobjbyname 0x0, \"bundleName\", a3 # offset: 0xbbf97d, [IMM8_ID16_V8]\n",
        "}\n",
    ]
    # Neg 4: Unknown hex-imm opcode in patched method MUST FAIL fail-closed
    neg_unknown = [
        "L_ESSlotNumberAnnotation:\n",
        "\tu32 SlotNumber { 0x10 }\n",
        ".function any Demo.#*#f(any a0) <static> {\n",
        "#   CODE:\n",
        "\tfuture_ic_op 0x0, a3 # offset: 0xbbf97d, [IMM8]\n",
        "}\n",
    ]
    # Neg 5: Overlapping IC slots on strict_no_overlap method c3852 MUST FAIL
    neg_overlap = [
        "L_ESSlotNumberAnnotation:\n",
        "\tu32 SlotNumber { 0x5 }\n",
        ".function any SystemAIModelsPage.#*#c3852(any a0) <static> {\n",
        "#   CODE:\n",
        "\tcallruntime.istrue 0x1 # offset: 0xbbf973, [PREF_IMM8]\n",
        "\tstobjbyname 0x1, \"bundleName\", a3 # offset: 0xbbf97d, [IMM8_ID16_V8]\n",
        "}\n",
    ]
    for label, sample, req_m, offs in (
        ("r2_overflow", neg_r2, ("SystemAIModelsPage.#*#c3852(",), {0xBBF973}),
        ("width2_overflow", neg_w2, ("Demo.#*#f(",), None),
        ("offset_autodiscover_overflow", neg_w2, (), {0xBBF984}),
        ("missing_annotation", neg_no_ann, ("Demo.#*#f(",), None),
        ("unknown_opcode", neg_unknown, ("Demo.#*#f(",), None),
        ("c3852_slot_overlap", neg_overlap, ("SystemAIModelsPage.#*#c3852(",), None),
    ):
        try:
            mod.audit_pa_ic_slot_bounds(sample, req_m, patched_code_offsets=offs)
            raise AssertionError(f"Expected IC slot gate failure for {label}")
        except RuntimeError:
            checks += 1

    return checks


def verify_stage_b_artifact(settings_hap: Path) -> int:
    mod = load_patcher()
    defaults = mod.resolve_default_paths()
    checks = 0
    raw = settings_hap.read_bytes()
    mod.check_bin_home_zero(raw)
    checks += 1
    with zipfile.ZipFile(settings_hap, "r") as zf:
        assert zf.testzip() is None
        abc = zf.read("ets/modules.abc")
        ri = zf.read("resources.index")
        assert len(ri) == 6228508, f"resources.index size drifted: {len(ri)}"
        assert abc[mod.BUNDLE_STR_OFF : mod.BUNDLE_STR_OFF + len(mod.BUNDLE_STR_EXPECTED)] == mod.BUNDLE_STR_EXPECTED
        assert abc[mod.HIDE_CAR_RESCUE_OFF : mod.HIDE_CAR_RESCUE_OFF + 4] == b"\x02\x64\xd5\xd5"
        assert abc[0xBE4CA4 : 0xBE4CA8] == b"\x03\x64\xd5\xd5"
        assert abc[mod.UNTOUCHED_MWFS_STR_OFF : mod.UNTOUCHED_MWFS_STR_OFF + len(mod.UNTOUCHED_MWFS_STR_BYTES)] == mod.UNTOUCHED_MWFS_STR_BYTES
        # P0-2 & R1 P1-1/P1-2 anti-regression on real Settings.hap artifact
        assert abc[mod.UNTOUCHED_TURBO_BUNDLE_LDA_OFF : mod.UNTOUCHED_TURBO_BUNDLE_LDA_OFF + 3] == mod.UNTOUCHED_TURBO_BUNDLE_LDA_BYTES
        assert abc[mod.UNTOUCHED_TURBO_ABILITY_STR_OFF : mod.UNTOUCHED_TURBO_ABILITY_STR_OFF + 25] == mod.UNTOUCHED_TURBO_ABILITY_STR_BYTES
        assert abc[mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF : mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_OFF + 3] == mod.UNTOUCHED_QUICKPAY_BUNDLE_LDA_BYTES
        assert abc[mod.UNTOUCHED_QUICKPAY_ABILITY_STR_OFF : mod.UNTOUCHED_QUICKPAY_ABILITY_STR_OFF + 22] == mod.UNTOUCHED_QUICKPAY_ABILITY_STR_BYTES
        assert abc[mod.UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF : mod.UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_OFF + 4] == mod.UNTOUCHED_SYSAI_SYSPAGE_NEEDHIDE_BYTES
        assert abc[mod.UNTOUCHED_ANN_SLOT4_OFF : mod.UNTOUCHED_ANN_SLOT4_OFF + len(mod.UNTOUCHED_ANN_SLOT4_BYTES)] == mod.UNTOUCHED_ANN_SLOT4_BYTES
        assert abc[mod.UNTOUCHED_ANN_SLOT5_OFF : mod.UNTOUCHED_ANN_SLOT5_OFF + len(mod.UNTOUCHED_ANN_SLOT5_BYTES)] == mod.UNTOUCHED_ANN_SLOT5_BYTES
        assert abc[mod.C3852_SLOTNUM_TAG6_VAL_OFF : mod.C3852_SLOTNUM_TAG6_VAL_OFF + 4] == mod.C3852_SLOTNUM_TAG6_NEW
        assert abc[0xBBF971 : 0xBBF992] == bytes.fromhex("6004fb130051050461043c1043011750043c204303fe5f04600464d5d5d5d5d5d5")
        assert abc[0xD669C6 : 0xD669C9] == b"\x03\x64\xd5"
        assert abc[0xA7767B : 0xA7767F] == bytes.fromhex("420272b1")
        assert abc[0xBBF94D : 0xBBF951] == bytes.fromhex("4205518f")
        assert abc[0xBBFA92 : 0xBBFA9A] == bytes.fromhex("3eb0ad3d103e76b1")
        for _nm, (off, exp_b) in mod.PRESERVE_OOBE_WIFI_ANCHORS.items():
            assert abc[off : off + len(exp_b)] == exp_b
        for _nm, (off, exp_b) in mod.PRESERVE_ABC_ANCHORS.items():
            assert abc[off : off + len(exp_b)] == exp_b
        assert abc[mod.CALLAI_STR_OFF : mod.CALLAI_STR_OFF + len(mod.CALLAI_STR_NEW)] == mod.CALLAI_STR_NEW
        assert abc[mod.REFRESH_UI_OFF : mod.REFRESH_UI_OFF + 2] == mod.REFRESH_UI_NEW
        assert abc[mod.DISPLAY_COLOR_ABILITY_STR_OFF : mod.DISPLAY_COLOR_ABILITY_STR_OFF + 31] == mod.DISPLAY_COLOR_ABILITY_STR_NEW
        for (_sn, off, _refs, _old_b, _new_b), exp_name in zip(mod.STAGE_B_ABILITY_STRINGS, mod.STAGE_B_ABILITY_NAMES):
            assert decode_panda_1b_str(abc, off) == exp_name
        # Verify all 30 RestoolV2 strings read back verbatim
        for gname, _roff, _rid, _rsz, _cnt, repls in mod.STAGE_B_RESTOOL_GROUPS:
            for loc, _cid, loff, _ob, nb in repls:
                ulen = struct.unpack_from("<H", ri, loff)[0]
                assert ulen == len(nb) and ri[loff + 2 : loff + 2 + len(nb)] == nb, f"RI mismatch {gname}/{loc}"
        # Verify pageInfo.json + externalInfo.json
        pg = zf.read(mod.PAGE_INFO_ENTRY)
        vr = mod.validate_page_info_json(pg, check_display_color_slot=True, expect_car_rescue_hidden=True, check_stage_b_slots=True)
        assert vr["car_rescue_visible"] is False and len(vr["stage_b_slots_visible"]) == 5
        ext = json.loads(zf.read(mod.EXT_INFO_ENTRY).decode("utf-8"))["externalInfos"]
        uods = [x for x in ext if x.get("bundleName") == mod.NEW_BUNDLE_NAME]
        assert len(uods) == 1
        assert uods[0]["entryKey"] == ["accessibility_text_call", "forced_landscape", *mod.STAGE_B_ENTRY_KEYS]
        assert not any("car_rescue_assist_entry" in (x.get("entryKey") or []) for x in ext)
        assert "turbo_charge_settings" not in uods[0]["entryKey"]
        assert "quick_pay" not in uods[0]["entryKey"]
        turbo_owners = [
            f"{x.get('bundleName')}/{x.get('moduleName')}"
            for x in ext if "turbo_charge_settings" in (x.get("entryKey") or [])
        ]
        assert turbo_owners == ["com.huawei.batterycare/batterycare"], f"turbo_charge_settings hijacked: {turbo_owners}"
        qp_owners = [
            f"{x.get('bundleName')}/{x.get('moduleName')}"
            for x in ext if "quick_pay" in (x.get("entryKey") or [])
        ]
        assert qp_owners == ["com.huawei.hmos.quickpay/entry"], f"quick_pay hijacked: {qp_owners}"
        for bk in mod.STAGE_B_ENTRY_KEYS:
            owners = [
                f"{x.get('bundleName')}/{x.get('moduleName')}"
                for x in ext if bk in (x.get("entryKey") or [])
            ]
            assert owners == [f"{mod.NEW_BUNDLE_NAME}/entry"], f"Owner conflict for {bk}: {owners}"
        # 4K alignment
        for zi in zf.infolist():
            fl, el = struct.unpack_from("<HH", raw, zi.header_offset + 26)
            doff = zi.header_offset + 30 + fl + el
            if zi.filename == "ets/modules.abc":
                assert zi.compress_type == 0 and doff == 4096
            elif zi.filename == "resources.index" or (zi.filename.endswith(".so") and zi.compress_type == 0):
                assert doff % 4096 == 0, f"{zi.filename} misaligned: {doff}"
        checks += 12
    vp = subprocess.run(
        [str(defaults["signer"]), "--verify-only", "--in", str(settings_hap), "--cert-dir", str(defaults["cert_dir"])],
        capture_output=True, text=True, check=True,
    )
    out = vp.stdout + vp.stderr
    assert "VERIFY_OK" in out and "cs_libs=4" in out and f"owner_id={mod.EXPECTED_OWNER_ID}" in out
    checks += 1
    return checks


def verify_installed_bundle_zero_collision(installed_manifest: Path) -> int:
    mod = load_patcher()
    doc = json.loads(installed_manifest.read_text(encoding="utf-8"))
    installed = set(doc.get("bundles", []))
    assert len(installed) >= 200, f"Unexpectedly small installed bundle list: {len(installed)}"
    assert mod.BATTERY_CARE_BUNDLE_NAME in installed
    assert mod.QUICKPAY_BUNDLE_NAME in installed
    assert mod.HMMODEL_BUNDLE_NAME not in installed, (
        f"Battery slot target bundle {mod.HMMODEL_BUNDLE_NAME} collides with installed bundle!"
    )
    slots_cfg = json.loads((CTRL_ROOT / "configs/settings_external_slots_r4p10.json").read_text(encoding="utf-8"))
    bat_sec = next(s for s in slots_cfg["sections"] if s["section"] == "battery")
    bat_bundle = bat_sec["deduped_from"].split("/", 1)[0]
    assert bat_bundle not in installed, f"Battery slot bundle {bat_bundle} is installed in manifest!"
    return 4


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave S2 Stage B Settings.hap gate suite")
    ap.add_argument("--settings-hap", type=Path, default=None)
    ap.add_argument("--installed-bundles-json", type=Path, default=None)
    args = ap.parse_args()
    c1 = test_synthetic_stage_b()
    c2 = verify_stage_b_artifact(args.settings_hap) if args.settings_hap else 0
    c3 = verify_installed_bundle_zero_collision(args.installed_bundles_json) if args.installed_bundles_json else 0
    print(f"WAVE_S2_SETTINGS_STAGE_B_GATES PASS total={c1 + c2 + c3} synth={c1} artifact={c2} bundle_gate={c3}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
