#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""R8-r9 Lane G comprehensive offline regression test suite (P0 + P1 + P1.5 + P2).

Covers:
  1. Static UI/token/hygiene contracts across all 6 pages + NativeUiKit + SafeAreaBus:
     - Zero U+00B7 / U+30FB, zero createWithLabel, zero legacy aliases, zero host paths.
     - Zero hardcoded light background hexes in Index/InstallSheet/FeedbackLogPage/AnCoPlanBPage,
       and zero hardcoded dark-only hexes in PowerDialog/QuickTile.
     - Zero WordBreak.BREAK_ALL across all 6 pages; maxFontScale >= 1.75 everywhere set.
     - Zero Unicode "←", zero ASCII "[●] "/"[ ] ", zero fake pill toggle buttons
       ("已开启"/"已关闭"/"已启用"/"未启用"), zero "-"/"+" stepper buttons, zero "进入" buttons.
     - Zero user-facing internal engineering jargon tokens in primary strings across all 6 pages.
     - Exact .130 SP10 leaf .pop() contract: zero .pop() calls on Slider/Radio/Divider/SymbolGlyph/TextInput.
     - PoweroffProxyExtAbility.ts retired (absent), PowerProxyRouter.ts & poweroff_config.json intact.
     - resources/dark/element/color.json exists with start_window_background="#000000".
     - PowerDialogExtAbility wires syncColorModeFromConfig + onConfigurationUpdate.
     - Every SYS_SYMBOL numeric ID verified present in ohos_tools id_defined.json (if supplied/found)
       and optionally in extracted .130 SP10 SystemResources.hap.
  2. Node 26 native TypeScript runtime harness:
     - Live dark-mode & light-mode reactivity across ALL 6 pages (distinct backgrounds, `#000000`
       on full-screen pages, adaptive glass palette on PowerDialog & QuickTile).
     - Strict .130 SP10 ViewStackProcessor stack balance (depth returns to 1; leaf .pop() throws).
     - Exactly 1 component create per observeComponentCreation2 callback.
     - Native Toggle switch presence + onChange re-entrancy guard (same-value echo -> 0 writes!).
     - Native Slider presence + SliderChangeMode Begin/Moving preview without commit + End/Click
       commit + same-value echo -> 0 writes + snapClampSliderValue boundary/NaN tests.
     - Native Radio presence in FeedbackLogPage (3 tiers) & PowerDialog (5 actions) + guard.
     - Native Divider (strokeWidth === 0.5) & SymbolGlyph (fontColor array, valid IDs).
     - SectionBus routing for all 6 sections, hub, Actions, pushParams, entryKey, toggleState,
       and SettingsUIExtAbility / TouchAssistExtAbility -> touch_assist (explicit section overrides).
  3. patch_and_resign_settings_r8r9 synthetic unit tests:
     - patch_modules_abc: forward, fail-closed duplicate, idempotent byte-equal, Adler-32 valid,
       shared SettingsUIExtAbility @ 0x400C6D untouched, protected token offsets untouched.
     - patch_resources_index: forward, fail-closed duplicate, idempotent byte-equal, bad u16 fail,
       car_rescue_assist 0x03000112 preservation check.
     - patch_external_info_json: removes callaiservice (N -> N-1), appends accessibility_text_call
       to org.uniohos.device.services/entry, idempotent, preserves restores & batterycare.
     - validate_page_info_json: confirms visible/hidden invariants.
  4. Optional built HAP artifact verification (--uods-hap, --settings-hap, --system-resources-hap).
"""
from __future__ import annotations

import argparse
import getpass
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
CTRL_ROOT = TESTS_DIR.parent
HAP_ROOT = CTRL_ROOT / "app/hap"
ETS_DIR = HAP_ROOT / "entry/src/main/ets"
PAGES_DIR = ETS_DIR / "pages"
MODEL_DIR = ETS_DIR / "model"
EXT_DIR = ETS_DIR / "extension"
TOOLS_DIR = CTRL_ROOT / "tools"
PATCH_R8R9 = TOOLS_DIR / "patch_and_resign_settings_r8r9.py"

FORBIDDEN_MIDDOTS = ("\u00b7", "\u30fb")
EXPECTED_UODS_OWNER_ID = "1709834500321156967"
EXPECTED_SETTINGS_OWNER_ID = "5765880207852919475"

# Allowed literal hexes inside page files (white text on solid accent button, fully transparent)
ALLOWED_PAGE_HEXES = {"#FFFFFF", "#00000000"}

# Jargon tokens forbidden in user-facing UI strings across all 6 pages
# (Comments are stripped before scanning; only literal string tokens inside code are checked)
FORBIDDEN_JARGON_LITERALS = (
    "normal_bypass_enable",
    "game_bypass_enable",
    "bt_spatial_audio_enable",
    "bt_head_tracker_enable",
    "Fail-Closed",
    "IPv4/IPv6",
    "pending_bms_sync",
    "官方融合 NAPI",
    "sysfs",
    "errno",
    "R8-r7",
    "R4P10",
    "Plan B",
    "UID/GID",
    "ctrl-agent",
    "disabled: 1",
    "DJBC",
    "DAX3",
    "DSP=",
    "smartChgHex",
    "PPS 遥测",
    "hilog 尾部",
    "faultlogger",
    "dmesg",
    "pstore",
    "selinux_audit",
    "sidecar",
    "SA 66854",
    "CIT 验真",
    "dijun_anco_freezer",
    "ZIP/APK 魔数",
    "ZIP 归档魔数",
    "Shell 元字符",
    "/sys/power/wake_unlock",
    "/dev/dijun_rekernel_hmos",
    "anco_native_status.json",
    "anco_freezer_status.json",
    "anco_gms_overlay_status.json",
    "xbind_server",
    "套接字",
    "/data/virt_service",
    "erofs",
    "list_apks_dir_read_failed",
)


def strip_comments(src: str) -> str:
    # Remove /* ... */ block comments and // line comments (without stripping inside strings)
    out = re.sub(r"/\*[\s\S]*?\*/", " ", src)
    out = re.sub(r"(?<!:)//[^\n]*", " ", out)
    return out


def extract_string_literals(code: str) -> str:
    # Join all quoted string and template literals (excludes regex matchers like .replace(/Fail-Closed/gi, ...))
    return "\n".join(re.findall(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`', code))


def load_r8r9_patcher():
    spec = importlib.util.spec_from_file_location("patch_and_resign_settings_r8r9", PATCH_R8R9)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_static_p0_p1_p15(id_defined_path: Path | None, sysres_hap: Path | None) -> int:
    checks = 0
    pages = sorted(PAGES_DIR.glob("*.ts"))
    assert len(pages) == 6, f"Expected 6 pages, got {[p.name for p in pages]}"
    checks += 1

    # Retired PoweroffProxyExtAbility.ts must be gone; router & stock config intact
    assert not (EXT_DIR / "PoweroffProxyExtAbility.ts").exists(), "Retired PoweroffProxyExtAbility.ts still exists"
    assert (MODEL_DIR / "PowerProxyRouter.ts").is_file()
    pwr_cfg = json.loads((CTRL_ROOT / "configs/poweroff_config.json").read_text(encoding="utf-8"))
    assert pwr_cfg["bundleName"] == "com.ohos.sceneboard" and pwr_cfg["abilityName"] == "PoweroffAbility"
    checks += 3

    # Dark start_window_background resource
    dark_color = json.loads((HAP_ROOT / "entry/src/main/resources/dark/element/color.json").read_text(encoding="utf-8"))
    assert any(c["name"] == "start_window_background" and c["value"].upper() == "#000000" for c in dark_color["color"])
    checks += 1

    # PowerDialogExtAbility dark mode sync
    pd_ext = (EXT_DIR / "PowerDialogExtAbility.ts").read_text(encoding="utf-8")
    assert "syncColorModeFromConfig" in pd_ext and "onConfigurationUpdate" in pd_ext
    checks += 1

    # module.json5 & pack.info register SettingsUIExtAbility with distinct srcEntry & permission
    mod_j = json.loads((HAP_ROOT / "entry/src/main/module.json5").read_text(encoding="utf-8"))
    exts = {e["name"]: e for e in mod_j["module"]["extensionAbilities"]}
    assert "SettingsUIExtAbility" in exts
    assert exts["SettingsUIExtAbility"]["srcEntry"] == "./ets/extension/TouchAssistExtAbility.ets"
    assert exts["SettingsUIExtAbility"]["type"] == "sys/commonUI"
    assert "ohos.permission.ACCESS_SYSTEM_SETTINGS" in exts["SettingsUIExtAbility"].get("permissions", [])
    src_entries = [e["srcEntry"] for e in mod_j["module"]["extensionAbilities"]]
    assert len(src_entries) == len(set(src_entries)), f"Duplicate extension srcEntry: {src_entries}"
    assert "SettingsUIExtAbility" in mod_j["module"]["requestPermissions"][0]["usedScene"]["abilities"]
    req_perms = {p["name"]: p for p in mod_j["module"]["requestPermissions"]}
    assert "ohos.permission.VIBRATE" in req_perms, "ohos.permission.VIBRATE must be declared"
    vib_abilities = set(req_perms["ohos.permission.VIBRATE"].get("usedScene", {}).get("abilities", []))
    assert {"EntryAbility", "SettingsMenuExtAbility", "SettingsUIExtAbility", "QuickControlTileExtAbility"} <= vib_abilities
    assert req_perms["ohos.permission.VIBRATE"].get("reason") == "$string:perm_vibrate_reason"
    for str_p in (
        HAP_ROOT / "entry/src/main/resources/base/element/string.json",
        HAP_ROOT / "entry/src/main/resources/en_US/element/string.json",
    ):
        str_names = {s["name"]: s["value"] for s in json.loads(str_p.read_text(encoding="utf-8"))["string"]}
        assert str_names.get("perm_vibrate_reason"), f"Missing perm_vibrate_reason in {str_p}"
    # P1-7 UI/copy regressions across HAP sources and strings
    qt_raw = (PAGES_DIR / "QuickTile.ts").read_text(encoding="utf-8")
    assert "打开高级重启菜单" not in qt_raw and "pages/PowerDialog" not in qt_raw
    assert "renderDivider" not in qt_raw
    idx_raw = (PAGES_DIR / "Index.ts").read_text(encoding="utf-8")
    assert "高级电源菜单" in idx_raw and '"pages/PowerDialog"' in idx_raw
    assert '+ " °C"' in idx_raw and '+ " C"' not in idx_raw
    assert "关怀和无障碍" in idx_raw
    for scan_p in sorted(list((HAP_ROOT / "entry/src/main/ets").rglob("*.ts")) + [
        HAP_ROOT / "entry/src/main/resources/base/element/string.json",
    ]):
        stxt = scan_p.read_text(encoding="utf-8")
        assert "安卓方案（安卓容器方案）" not in stxt, f"Duplicate copy in {scan_p}"
        assert "辅助功能" not in stxt, f"Wrong Accessibility label in {scan_p}"
    base_str_map = {
        s["name"]: s["value"]
        for s in json.loads((HAP_ROOT / "entry/src/main/resources/base/element/string.json").read_text(encoding="utf-8"))["string"]
    }
    assert base_str_map.get("SearchPathAccessibility_label") == "关怀和无障碍"
    assert "关怀和无障碍" in base_str_map.get("SettingsTouchExt_desc", "")
    pack_j = json.loads((HAP_ROOT / "pack.info").read_text(encoding="utf-8"))
    pack_exts = {e["name"] for e in pack_j["summary"]["modules"][0]["extensionAbilities"]}
    assert "SettingsUIExtAbility" in pack_exts
    checks += 6

    # Verify per-page static rules
    for p in pages:
        raw = p.read_text(encoding="utf-8")
        code = strip_comments(raw)
        for md in FORBIDDEN_MIDDOTS:
            assert md not in raw, f"Forbidden middot in {p.name}"
        assert "createWithLabel" not in code, f"createWithLabel in {p.name}"
        assert "WordBreak.BREAK_ALL" not in code, f"WordBreak.BREAK_ALL remains in {p.name}"
        assert '"←"' not in code and "'←'" not in code, f"Unicode back arrow remains in {p.name}"
        assert "[●]" not in code and '"[ ] "' not in code, f"ASCII radio remains in {p.name}"
        for leaf in ("Slider", "Radio", "Divider", "SymbolGlyph", "TextInput"):
            assert f"{leaf}.pop(" not in code, f"Forbidden {leaf}.pop() in {p.name}"
        # Zero hardcoded hex colors outside white/transparent
        hexes = {h.upper() for h in re.findall(r"#[0-9A-Fa-f]{6,8}\b", code)}
        bad_hexes = hexes - ALLOWED_PAGE_HEXES
        assert not bad_hexes, f"Hardcoded theme hexes in {p.name}: {sorted(bad_hexes)}"
        # Any numeric maxFontScale literal must be >= 1.75
        for m in re.finditer(r"maxFontScale\(\s*([0-9]+(?:\.[0-9]+)?)\s*\)", code):
            val = float(m.group(1))
            assert val >= 1.75, f"maxFontScale({val}) < 1.75 in {p.name}"
        # Zero forbidden jargon literals inside string literals in pages
        lits_blob = extract_string_literals(code)
        for tok in FORBIDDEN_JARGON_LITERALS:
            assert tok not in lits_blob, f"Forbidden jargon {tok!r} in {p.name}"
        checks += 8

    # Also verify NativeUiKit leaf .pop() & zero middots/host leaks
    uikit_raw = (MODEL_DIR / "NativeUiKit.ts").read_text(encoding="utf-8")
    uikit_code = strip_comments(uikit_raw)
    for leaf in ("Slider", "Radio", "Divider", "SymbolGlyph", "TextInput"):
        assert f"{leaf}.pop(" not in uikit_code, f"Forbidden {leaf}.pop() in NativeUiKit.ts"
    assert "Toggle.pop()" in uikit_code, "Toggle.pop() missing in NativeUiKit.ts"
    assert "createWithLabel" not in uikit_code
    checks += 2

    # Check zero old PowerProxy string keys & no host path in patcher/tests/uikit
    for str_p in (
        HAP_ROOT / "entry/src/main/resources/base/element/string.json",
        HAP_ROOT / "entry/src/main/resources/en_US/element/string.json",
    ):
        stxt = str_p.read_text(encoding="utf-8")
        assert "PowerProxy_label" not in stxt and "PowerProxy_desc" not in stxt
        assert "IPv4/IPv6" not in stxt
        for md in FORBIDDEN_MIDDOTS:
            assert md not in stxt
    checks += 2

    # InstallSheet & AnCoPlanBPage must reuse shared sanitizeUserMessage (no stale local sanitizer)
    inst_code = strip_comments((PAGES_DIR / "InstallSheet.ts").read_text(encoding="utf-8"))
    assert "sanitizeUserMessage" in inst_code and "sanitizeInstallReason" not in inst_code
    anco_code = strip_comments((PAGES_DIR / "AnCoPlanBPage.ts").read_text(encoding="utf-8"))
    assert "sanitizeUserMessage" in anco_code
    builder_raw = (TOOLS_DIR / "build_dijun_control_hap.py").read_text(encoding="utf-8")
    assert "if forb in pa_bytes:" in builder_raw and "if forb in src_bytes:" in builder_raw
    checks += 3

    # Verify SYS_SYMBOL & SYS_COLOR_TOKEN_MAP IDs against id_defined.json & optional SystemResources.hap
    m_sym = re.search(r"export const SYS_SYMBOL\s*=\s*\{([\s\S]*?)\}\s*as const;", uikit_raw)
    assert m_sym, "SYS_SYMBOL block missing in NativeUiKit.ts"
    sym_pairs = re.findall(r"^\s*([a-z0-9_]+):\s*(\d+),?\s*$", m_sym.group(1), re.M)
    assert len(sym_pairs) >= 20, f"Expected >=20 SYS_SYMBOL entries, got {len(sym_pairs)}"
    m_col = re.search(r"export const SYS_COLOR_TOKEN_MAP[\s\S]*?=\s*\{([\s\S]*?)\};", uikit_raw)
    assert m_col, "SYS_COLOR_TOKEN_MAP block missing in NativeUiKit.ts"
    col_pairs = re.findall(r'sysName:\s*"([^"]+)",\s*id:\s*(\d+),\s*type:\s*(\d+)', m_col.group(1))
    assert len(col_pairs) >= 10, f"Expected >=10 SYS_COLOR_TOKEN_MAP entries, got {len(col_pairs)}"
    checks += 2
    if id_defined_path and id_defined_path.is_file():
        idd = json.loads(id_defined_path.read_text(encoding="utf-8"))
        id_map = {
            r["name"]: 0x07800000 + int(r["order"])
            for r in idd.get("record", [])
            if "name" in r and "order" in r and r.get("type") == "symbol"
        }
        col_id_map = {
            r["name"]: 0x07800000 + int(r["order"])
            for r in idd.get("record", [])
            if "name" in r and "order" in r and r.get("type") == "color"
        }
        matched_id = 0
        for name, num_s in sym_pairs:
            num = int(num_s)
            assert name in id_map, f"SYS_SYMBOL.{name} missing from id_defined.json"
            assert id_map[name] == num, f"SYS_SYMBOL.{name} mismatch: {num} != {id_map[name]}"
            matched_id += 1
            checks += 1
        assert matched_id == len(sym_pairs), f"SYS_SYMBOL mismatch count: {matched_id}/{len(sym_pairs)}"
        matched_col = 0
        for cname, num_s, _ctype in col_pairs:
            num = int(num_s)
            short_name = cname[len("sys.color."):] if cname.startswith("sys.color.") else cname
            assert short_name in col_id_map, f"SYS_COLOR {cname} missing from id_defined.json"
            assert col_id_map[short_name] == num, f"SYS_COLOR {cname} mismatch: {num} != {col_id_map[short_name]}"
            matched_col += 1
            checks += 1
        assert matched_col == len(col_pairs), f"SYS_COLOR mismatch count: {matched_col}/{len(col_pairs)}"
    if sysres_hap and sysres_hap.is_file():
        with zipfile.ZipFile(sysres_hap, "r") as zf:
            ri = zf.read("resources.index")
        _fsz, _lkc, data_off = struct.unpack_from("<III", ri, 128)
        assert ri[data_off : data_off + 4] == b"DATA"
        # RestoolV2 DATA header: magic(4) + block_size(4) + count(4)
        pos = data_off + 12
        res_ids = set()
        while pos + 12 <= len(ri):
            rid, rsz, cnt = struct.unpack_from("<III", ri, pos)
            if rsz < 12 or rsz != 12 + cnt * 8 or pos + rsz > len(ri):
                break
            res_ids.add(rid)
            pos += rsz
        assert len(res_ids) >= 7000, f"Unexpectedly few SystemResources IDs parsed: {len(res_ids)}"
        for name, num_s in sym_pairs:
            num = int(num_s)
            assert num in res_ids, f"SYS_SYMBOL.{name} ({num:#x}) absent from SystemResources.hap"
            checks += 1
        for cname, num_s, _ctype in col_pairs:
            num = int(num_s)
            assert num in res_ids, f"SYS_COLOR {cname} ({num:#x}) absent from SystemResources.hap"
            checks += 1

    # Also verify no middots in NativeUiKit/SafeAreaBus/SectionBus/TouchAssistExtAbility/PowerDialogExtAbility/AnCoBridge
    # and no host path / username leaks across newly authored/edited files
    user = getpass.getuser()
    home_s = str(Path.home())
    for chk_p in [
        PATCH_R8R9,
        TOOLS_DIR / "build_dijun_control_hap.py",
        MODEL_DIR / "NativeUiKit.ts",
        MODEL_DIR / "SafeAreaBus.ts",
        MODEL_DIR / "SectionBus.ts",
        EXT_DIR / "TouchAssistExtAbility.ts",
        EXT_DIR / "SettingsMenuExtAbility.ts",
        EXT_DIR / "PowerDialogExtAbility.ts",
        EXT_DIR / "QuickControlTileExtAbility.ts",
        ETS_DIR / "entryability/EntryAbility.ts",
        ETS_DIR / "entryability/PackageDirectInstallAbility.ts",
        *pages,
    ]:
        ct = chk_p.read_text(encoding="utf-8")
        for md in FORBIDDEN_MIDDOTS:
            assert md not in ct, f"Forbidden middot in {chk_p.name}"
        if user and len(user) >= 3:
            assert user not in ct, f"Host username leaked in {chk_p.name}"
        assert home_s not in ct, f"Home path leaked in {chk_p.name}"
    checks += 2
    return checks


NODE_HARNESS = r"""
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import module from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const ETS_DIR = process.argv[2];

const calls = {
  setBattery: 0,
  setAudioHaptics: 0,
  setTouchAssist: 0,
  setPrivacyPurify: 0,
  setPrivacyPurifyEx: 0,
  setTorch: 0,
  ancoControl: 0,
  sentPop: 0,
  routerBack: 0
};

const nativeState = {
  chargeLimit: 85, normalBypassEnable: true, bypass80: true,
  gameBypassEnable: false, gameBypassSocMin: 40,
  ppsUnlock: true, powerCapW: 67, nightGuard: true, reverse10w: false,
  battPct: 72, battTempDeciC: 315, battHealthPct: 99, guardOnline: true,
  bypassArmedLive: true, bypassActiveLive: false, chargeEnableLive: true,
  smartChgHex: "0x00000001",
  hapPreset: 0, tapPct: 52, kbdPct: 46, ringPct: 58, clabDms: 60, f0TrimHz: 0,
  usbDacBp: true, spatial_dapDax3Profile: 2, a2hSync: true,
  btSpatialAudioEnable: true, btHeadTrackerEnable: false, btHeadTrackerRecenterSeq: 1,
  audioBackendConfirmed: true, audioBackendSpatialDapDax3Profile: 2,
  audioBackendBtSpatialEnable: true, audioBackendBtHeadTrackerEnable: false,
  audioBackendBtRecenterSeq: 1,
  edgeLevel: 2, wetTouch: true, gloveFilm: false,
  purityMask: 5, offlineNlp: false, legacyGnssNlpOrphan: false,
  ancoEnabled: false, gmsOverlayRo: false, ancoHwAccel: false,
  powerMenuAdvanced: false, physicalPowerKeyStock: true,
  torchLevel: 64, torchCct: 50, torchMa: 90,
  torchDualCctVerified: true, torchThermalState: 0,
  gameBridgeActive: false, gameBridgeBundle: "none", gameBridgeRateHz: 135,
  rebootTarget: 0
};

globalThis.__mockNative = {
  getLastError: () => "",
  getRomVersion: () => "HarmonyOS-NEXT-7.0-dijun-alpha",
  getStateJson: () => JSON.stringify(nativeState),
  setBattery: () => { calls.setBattery++; return true; },
  setAudioHaptics: () => { calls.setAudioHaptics++; return true; },
  setTouchAssist: () => { calls.setTouchAssist++; return true; },
  setPrivacyPurify: () => { calls.setPrivacyPurify++; return true; },
  setPrivacyPurifyEx: () => { calls.setPrivacyPurifyEx++; return JSON.stringify({ ok: true, code: 0, configSaved: true, privacyApplied: true }); },
  setAndroidCompat: () => false,
  setPowerMenuAdvanced: () => false,
  setTorch: (l, c) => {
    calls.setTorch++;
    nativeState.torchLevel = l;
    nativeState.torchCct = c;
    return JSON.stringify({ ok: true, code: 0, level: l, cct: c, effMa: l * 2, dualCctVerified: true, thermalState: 0 });
  },
  execPowerAction: (a, c) => JSON.stringify({ ok: Boolean(c), code: c ? 0 : -13, action: a, message: "ok" }),
  syncGameBridge: () => JSON.stringify({ ok: true, code: 0 }),
  armRebootTarget: () => true,
  installPackage: () => "ok",
  installPackageAsync: async () => JSON.stringify({ ok: true, code: 0, message: "ok" }),
  logPingAsync: async () => JSON.stringify({ ok: true, code: 0, romVersion: "alpha", recording: false }),
  logEstimateAsync: async () => JSON.stringify({ ok: true, code: 0, estMb: "1", rawMb: "2", fileCount: 3, freeMb: "1000", enoughSpace: true, minFreeMb: 100 }),
  logExportAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logStartRecordAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logRecordStatusAsync: async () => JSON.stringify({ ok: true, code: 0, active: false, maxSec: 600 }),
  logStopAndPackAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logCancelRecordAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  ancoGetStatusAsync: async () => JSON.stringify({ ok: true, source: "direct", autoFreeze: true, nativeStatusState: "absent", freezerStatusState: "absent", gmsOverlayStatusState: "absent" }),
  ancoListApksAsync: async () => JSON.stringify({ ok: true, apps: [], listComplete: true }),
  ancoControlAsync: async () => { calls.ancoControl++; return JSON.stringify({ ok: true, code: 0, message: "ok" }); }
};

module.registerHooks({
  resolve(spec, ctx, next) {
    if (spec === "@app:org.uniohos.device.services/entry/dijuncontrolnapi") return { shortCircuit: true, url: "mock://native" };
    if (spec.startsWith("@ohos:")) return { shortCircuit: true, url: "mock://" + spec.slice(6) };
    if ((spec.startsWith("./") || spec.startsWith("../")) && !/\.(ts|js|mjs)$/.test(spec) && ctx.parentURL?.startsWith("file://")) {
      const cand = path.resolve(path.dirname(fileURLToPath(ctx.parentURL)), spec + ".ts");
      if (fs.existsSync(cand)) return { shortCircuit: true, url: pathToFileURL(cand).href };
    }
    return next(spec, ctx);
  },
  load(url, _ctx, next) {
    if (url === "mock://native") return { shortCircuit: true, format: "module", source: "export default globalThis.__mockNative;" };
    if (url === "mock://router") return { shortCircuit: true, format: "module", source: "export default { pushUrl(){}, replaceUrl(){}, back(){ globalThis.__rb++; }, getLength(){ return String(globalThis.__routerLen ?? 1); } };" };
    if (url === "mock://hilog") return { shortCircuit: true, format: "module", source: "export default { info(){}, warn(){}, error(){} };" };
    if (url === "mock://app.ability.UIAbility") return { shortCircuit: true, format: "module", source: "export default class UIAbility {};" };
    if (url === "mock://app.ability.UIExtensionAbility") return { shortCircuit: true, format: "module", source: "export default class UIExtensionAbility {};" };
    if (url === "mock://vibrator") return { shortCircuit: true, format: "module", source: "export default { startVibration(){} };" };
    if (url === "mock://systemParameterEnhance") return { shortCircuit: true, format: "module", source: "export default { getSync(_k, d){ return d; }, setSync(){} };" };
    if (url.startsWith("mock://")) return { shortCircuit: true, format: "module", source: "export default {};" };
    return next(url, _ctx);
  }
});
globalThis.__rb = 0;
globalThis.__routerLen = 1;

let curView = null, curId = -1, nextId = 1, createsInCb = 0;
class ViewPU {
  constructor(_parent, localStorage) { this.localStorage_ = localStorage; this._dirty = new Set(); this._fac = new Map(); this._nodes = new Map(); this._stack = []; this._root = null; this._last = null; this._re = null; }
  id__() { return 1; }
  finalizeConstruction() {}
  aboutToBeDeletedInternal() {}
  observeComponentCreation2(fn) {
    const id = nextId++;
    this._fac.set(id, fn);
    const pv = curView, pi = curId, pc = createsInCb;
    curView = this; curId = id; createsInCb = 0;
    try { fn(id, true); assert.equal(createsInCb, 1, `observeComponentCreation2 must create exactly 1 component (got ${createsInCb})`); }
    finally { curView = pv; curId = pi; createsInCb = pc; }
  }
  updateDirtyElements() {
    const ids = Array.from(this._dirty); this._dirty.clear();
    for (const id of ids) {
      const fn = this._fac.get(id), nd = this._nodes.get(id);
      if (!fn || !nd) continue;
      const pv = curView, pi = curId;
      curView = this; curId = id; this._re = nd;
      try { fn(id, false); } finally { this._re = null; curView = pv; curId = pi; }
    }
    return ids.length;
  }
}
class ObservedPropertySimplePU {
  constructor(v) { this._v = v; this._subs = new Set(); }
  get() { if (curView && curId >= 0) this._subs.add({ v: curView, id: curId }); return this._v; }
  set(v) { if (Object.is(this._v, v)) return; this._v = v; for (const s of this._subs) s.v._dirty.add(s.id); }
  purgeDependencyOnElmtId(id) { for (const s of this._subs) if (s.id === id) this._subs.delete(s); }
  aboutToBeDeleted() { this._subs.clear(); }
}
function makeComp(tag, isLeaf = false) {
  const c = {
    create(...args) {
      const v = curView;
      if (v._re) { v._re.arg = args[0]; v._re.createCount = (v._re.createCount || 0) + 1; return; }
      createsInCb++;
      const n = { tag, arg: args[0], props: {}, children: [], createCount: 1 };
      v._nodes.set(curId, n);
      if (v._stack.length > 0) v._stack[v._stack.length - 1].children.push(n);
      else v._root = n;
      if (!isLeaf) v._stack.push(n);
      v._last = n;
    },
    createWithChild(...args) { this.create(...args); },
    createWithLabel() { throw new Error("FORBIDDEN createWithLabel"); },
    pop() {
      if (isLeaf) throw new Error(`FORBIDDEN .pop() on leaf ${tag}`);
      if (curView && !curView._re) {
        assert.ok(curView._stack.length > 0, `Stack underflow on ${tag}.pop()`);
        const top = curView._stack.pop();
        assert.equal(top.tag, tag, `Mismatched pop: expected ${top.tag}.pop(), got ${tag}.pop()`);
        curView._last = curView._stack[curView._stack.length - 1] || null;
      }
    }
  };
  for (const m of [
    "width", "height", "padding", "margin", "backgroundColor", "borderRadius", "border", "backdropBlur",
    "justifyContent", "alignItems", "layoutWeight", "flexShrink", "constraintSize",
    "fontSize", "maxFontScale", "fontWeight", "fontColor", "textAlign", "maxLines",
    "textOverflow", "wordBreak", "visibility", "onClick", "onChange", "placeholderColor",
    "align", "clip", "scrollBar", "edgeEffect", "strokeWidth", "color", "vertical", "checked",
    "draggable", "selectedColor", "switchPointColor", "trackColor", "blockColor",
    "trackThickness", "showSteps", "accessibilityText", "enabled"
  ]) {
    c[m] = (val) => {
      const n = curView._re || curView._last || curView._stack[curView._stack.length - 1];
      if (n) n.props[m] = val;
    };
  }
  return c;
}
Object.assign(globalThis, {
  ViewPU, ObservedPropertySimplePU, SubscriberManager: { Get: () => ({ delete() {} }) },
  Column: makeComp("Column"), Row: makeComp("Row"), Scroll: makeComp("Scroll"),
  Text: makeComp("Text"), TextInput: makeComp("TextInput", true), Button: makeComp("Button"),
  Toggle: makeComp("Toggle"),
  Slider: makeComp("Slider", true), Radio: makeComp("Radio", true),
  Divider: makeComp("Divider", true), SymbolGlyph: makeComp("SymbolGlyph", true),
  ButtonType: { Normal: 0 }, ToggleType: { Checkbox: 0, Switch: 1, Button: 2 },
  SliderStyle: { OutSet: 0, InSet: 1 }, Axis: { Vertical: 0, Horizontal: 1 },
  HorizontalAlign: { Start: 0, Center: 1 }, VerticalAlign: { Center: 1 },
  Alignment: { TopStart: 0 }, FlexAlign: { Center: 1, SpaceBetween: 3 },
  FontWeight: { Normal: 400, Medium: 500, Bold: 700 }, TextAlign: { Center: 1 },
  TextOverflow: { Ellipsis: 1 }, WordBreak: { NORMAL: 0, BREAK_ALL: 1, BREAK_WORD: 2 },
  Visibility: { Visible: 0, None: 2 }, BarState: { Auto: 1 }, EdgeEffect: { Spring: 0 },
  __namedRoutes: {},
  registerNamedRoute: (builder, _empty, opts) => {
    if (opts && opts.pagePath && typeof builder === "function") {
      globalThis.__namedRoutes[opts.pagePath] = builder;
    }
  }
});

function walk(n, fn) { if (!n) return; fn(n); for (const c of n.children) walk(c, fn); }
function collect(root, tag) { const r = []; walk(root, (n) => { if (n.tag === tag) r.push(n); }); return r; }
function btnText(b) { const t = []; walk(b, (n) => { if (n.tag === "Text") t.push(String(n.arg ?? "")); }); return t.join(""); }
function render(v) { curView = v; curId = -1; try { v.initialRender(); } finally { curView = null; curId = -1; } assert.equal(v._stack.length, 0, "ViewStack unbalanced after render"); }

let pass = 0;
const ok = (c, m) => { assert.ok(c, m); pass++; };

const safe = await import(pathToFileURL(path.join(ETS_DIR, "model/SafeAreaBus.ts")).href);
const sec = await import(pathToFileURL(path.join(ETS_DIR, "model/SectionBus.ts")).href);
const kit = await import(pathToFileURL(path.join(ETS_DIR, "model/NativeUiKit.ts")).href);
const instBus = await import(pathToFileURL(path.join(ETS_DIR, "model/InstallUriBus.ts")).href);
const { Index } = await import(pathToFileURL(path.join(ETS_DIR, "pages/Index.ts")).href);
const { AnCoPlanBPage } = await import(pathToFileURL(path.join(ETS_DIR, "pages/AnCoPlanBPage.ts")).href);
const { FeedbackLogPage } = await import(pathToFileURL(path.join(ETS_DIR, "pages/FeedbackLogPage.ts")).href);
const { InstallSheet } = await import(pathToFileURL(path.join(ETS_DIR, "pages/InstallSheet.ts")).href);
const { PowerDialog } = await import(pathToFileURL(path.join(ETS_DIR, "pages/PowerDialog.ts")).href);
const { QuickTile } = await import(pathToFileURL(path.join(ETS_DIR, "pages/QuickTile.ts")).href);
const TouchAssistExt = (await import(pathToFileURL(path.join(ETS_DIR, "extension/TouchAssistExtAbility.ts")).href)).default;
const SettingsMenuExt = (await import(pathToFileURL(path.join(ETS_DIR, "extension/SettingsMenuExtAbility.ts")).href)).default;
const PowerDialogExt = (await import(pathToFileURL(path.join(ETS_DIR, "extension/PowerDialogExtAbility.ts")).href)).default;
const QuickControlTileExt = (await import(pathToFileURL(path.join(ETS_DIR, "extension/QuickControlTileExtAbility.ts")).href)).default;
const EntryAbility = (await import(pathToFileURL(path.join(ETS_DIR, "entryability/EntryAbility.ts")).href)).default;

/* 1. snapClampSliderValue edge cases */
ok(kit.snapClampSliderValue(NaN, 0, 100, 5) === undefined, "slider NaN ignored");
ok(kit.snapClampSliderValue(Infinity, 0, 100, 5) === undefined, "slider Infinity ignored");
ok(kit.snapClampSliderValue(-10, 20, 95, 5) === 20, "slider clamps min");
ok(kit.snapClampSliderValue(150, 20, 95, 5) === 95, "slider clamps max");
ok(kit.snapClampSliderValue(42.6, 20, 95, 5) === 45, "slider snaps nearest step");

/* 2. All 6 pages: stack balance, 1 create/callback, live dark/light switching, zero fake controls */
const fullPages = [
  ["Index", () => { sec.initSectionEntry("hub"); return new Index(undefined, {}); }],
  ["AnCoPlanBPage", () => new AnCoPlanBPage(undefined, {})],
  ["FeedbackLogPage", () => new FeedbackLogPage(undefined, {})],
  ["InstallSheet", () => new InstallSheet(undefined, {})],
];
for (const [name, factory] of fullPages) {
  safe.setDarkMode(false);
  const v = factory();
  render(v);
  ok(v._root.props.backgroundColor === "#F1F3F5", `${name} light bg`);
  safe.setDarkMode(true);
  ok(v.updateDirtyElements() > 0, `${name} reacts to dark mode`);
  ok(v._root.props.backgroundColor === "#000000", `${name} dark bg === #000000`);
  for (const b of collect(v._root, "Button")) {
    const bt = btnText(b);
    ok(!/^(已开启|已关闭|已启用|未启用|进入|-|\+|←)$/.test(bt), `${name} no fake pill/stepper button: ${bt}`);
  }
  for (const d of collect(v._root, "Divider")) {
    ok(d.props.strokeWidth === 0.5, `${name} Divider strokeWidth === 0.5`);
  }
  for (const sg of collect(v._root, "SymbolGlyph")) {
    ok(sg.arg && sg.arg.type === 40000 && typeof sg.arg.id === "number", `${name} SymbolGlyph valid Resource`);
    ok(Array.isArray(sg.props.fontColor) && sg.props.fontColor.length === 1, `${name} SymbolGlyph fontColor is array`);
  }
  v.aboutToBeDeleted();
}

for (const [name, factory] of [
  ["PowerDialog", () => new PowerDialog(undefined, {})],
  ["QuickTile", () => new QuickTile(undefined, {})],
]) {
  safe.setDarkMode(false);
  const v = factory();
  render(v);
  const lightScrim = v._root.props.backgroundColor;
  safe.setDarkMode(true);
  ok(v.updateDirtyElements() > 0, `${name} reacts to dark mode`);
  ok(v._root.props.backgroundColor !== lightScrim, `${name} dark scrim differs from light`);
  for (const b of collect(v._root, "Button")) {
    const bt = btnText(b);
    ok(!/^(已开启|已关闭|已启用|未启用|选择|已选中|-16|\+16|更暖|更冷)$/.test(bt), `${name} no legacy button: ${bt}`);
  }
  for (const d of collect(v._root, "Divider")) {
    ok(d.props.strokeWidth === 0.5, `${name} Divider strokeWidth === 0.5`);
  }
  for (const sg of collect(v._root, "SymbolGlyph")) {
    ok(sg.arg && sg.arg.type === 40000 && typeof sg.arg.id === "number", `${name} SymbolGlyph valid Resource`);
    ok(Array.isArray(sg.props.fontColor) && sg.props.fontColor.length === 1, `${name} SymbolGlyph fontColor is array`);
  }
  v.aboutToBeDeleted();
}

/* 2b. QuickTile CCT slider strictly hidden when torchDualCctVerified === false, plus same-value guard */
nativeState.torchDualCctVerified = false;
const qtNoCct = new QuickTile(undefined, {});
render(qtNoCct);
ok(collect(qtNoCct._root, "Slider").length === 1, "QuickTile hides CCT slider when dualCctVerified=false");
const tBefore = calls.setTorch;
collect(qtNoCct._root, "Slider")[0].props.onChange(64); // same as torchLevel=64
ok(calls.setTorch === tBefore, "QuickTile slider same-value echo causes 0 writes");
qtNoCct.aboutToBeDeleted();
nativeState.torchDualCctVerified = true;

/* 2c. P1-1 battery health UI parity & zero-fabrication (never show 100%/0% when offline or unreadable) */
{
  const cbMod = await import(pathToFileURL(path.join(ETS_DIR, "model/ControlBridge.ts")).href);
  ok(cbMod.defaultControlState().battHealthPct === 0, "defaultControlState().battHealthPct === 0 (never 100)");
  const idxH = new Index(undefined, {});
  const sOk = { ...cbMod.defaultControlState(), guardOnline: true, battPct: 80, battTempDeciC: 264, battHealthPct: 95 };
  ok(idxH.formatBattSummary(sOk).includes("温度 26.4 °C") && idxH.formatBattSummary(sOk).includes("健康度 95%"),
     `formatBattSummary 95% & °C ok: ${idxH.formatBattSummary(sOk)}`);
  const sZero = { ...sOk, battHealthPct: 0 };
  ok(idxH.formatBattSummary(sZero).includes("健康度 --"),
     `formatBattSummary 0 -> '--': ${idxH.formatBattSummary(sZero)}`);
  const sOffline = { ...sOk, guardOnline: false };
  ok(idxH.formatBattSummary(sOffline).includes("健康度 --"),
     `formatBattSummary offline -> '--': ${idxH.formatBattSummary(sOffline)}`);
  const sOob = { ...sOk, battHealthPct: 101 };
  ok(idxH.formatBattSummary(sOob).includes("健康度 --"),
     `formatBattSummary >100 -> '--': ${idxH.formatBattSummary(sOob)}`);
  idxH.aboutToBeDeleted();
}

/* 3. Index Toggle re-entrancy guard & Slider mode/same-value guard */
safe.setDarkMode(false);
sec.initSectionEntry("battery");
const idx = new Index(undefined, {});
render(idx);
const toggles = collect(idx._root, "Toggle");
ok(toggles.length >= 16, `Index has >=16 native Toggle controls (got ${toggles.length})`);
const ppsToggle = toggles[0]; // ppsUnlock === true
const batBefore = calls.setBattery;
ppsToggle.props.onChange(true); // programmatic echo matching current state
ok(calls.setBattery === batBefore, "Toggle onChange same-value echo causes 0 writes");
ppsToggle.props.onChange(false); // real flip
ok(calls.setBattery === batBefore + 1, "Toggle onChange flip writes once");

const sliders = collect(idx._root, "Slider");
ok(sliders.length === 8, `Index has 8 native Sliders (got ${sliders.length})`);
const limitSlider = sliders[0]; // chargeLimit === 85
const sBefore = calls.setBattery;
limitSlider.props.onChange(90, 0); // Begin
limitSlider.props.onChange(90, 1); // Moving (preview only)
ok(calls.setBattery === sBefore, "Slider Begin/Moving does not spam writes");
limitSlider.props.onChange(85, 2); // End back at original committed value
ok(calls.setBattery === sBefore, "Slider End at committed value causes 0 writes");
limitSlider.props.onChange(90, 2); // End at new value
ok(calls.setBattery === sBefore + 1, "Slider End at new value commits once");
idx.aboutToBeDeleted();

/* 4. Radio counts */
const fb = new FeedbackLogPage(undefined, {});
render(fb);
ok(collect(fb._root, "Radio").length === 3, "FeedbackLogPage has 3 native Radios");
fb.aboutToBeDeleted();

const pd = new PowerDialog(undefined, {});
render(pd);
ok(collect(pd._root, "Radio").length === 5, "PowerDialog has 5 native Radios");
pd.aboutToBeDeleted();

/* 5. PowerDialogExtAbility syncs dark mode */
const pde = new PowerDialogExt();
pde.context = { config: { colorMode: 0 } };
safe.setDarkMode(false);
pde.onCreate();
ok(safe.getDarkMode() === true, "PowerDialogExtAbility onCreate dark");
pde.onConfigurationUpdate({ colorMode: 1 });
ok(safe.getDarkMode() === false, "PowerDialogExtAbility onConfigurationUpdate light");

/* 6. P2 SectionBus & TouchAssistExtAbility routing */
ok(sec.resolveSectionFromWant({ abilityName: "SettingsUIExtAbility" }).section === "touch_assist", "abilityName SettingsUIExtAbility -> touch_assist");
ok(sec.resolveSectionFromWant({ parameters: { toggleState: false } }).section === "touch_assist", "toggleState -> touch_assist");
ok(sec.resolveSectionFromWant({ parameters: { entryKey: "accessibility_text_call" } }).section === "touch_assist", "entryKey accessibility_text_call -> touch_assist");
ok(sec.resolveSectionFromWant({ abilityName: "SettingsUIExtAbility", parameters: { section: "battery" } }).section === "battery", "explicit section overrides abilityName");
const taExt = new TouchAssistExt();
const loaded = [];
const pops = [];
taExt.onSessionCreate({ parameters: { toggleState: false, navigationMode: 0 } }, {
  loadContent: (p) => loaded.push(p),
  sendData: (d) => pops.push(d)
});
ok(loaded[0] === "pages/Index" && sec.getActiveSection() === "touch_assist" && sec.getEntryRootSection() === "touch_assist",
   "TouchAssistExtAbility boots directly into touch_assist root");
ok(safe.requestHostBack() === true && pops.length === 1 && pops[0].action === "pop", "host back pops");
taExt.onDestroy();

/* 7. Standalone Index hub hides back arrow; embedded hub shows it */
safe.setHostEmbedded(false);
sec.initSectionEntry("hub");
const idxStandalone = new Index(undefined, {});
render(idxStandalone);
const backBtnsS = collect(idxStandalone._root, "Button").filter((b) =>
  b.children.some((c) => c.tag === "SymbolGlyph" && c.arg && c.arg.id === 125833534)
);
ok(backBtnsS.length === 1 && backBtnsS[0].props.visibility === Visibility.None, "standalone hub hides back button");
safe.setHostEmbedded(true);
idxStandalone.updateDirtyElements();
ok(backBtnsS[0].props.visibility === Visibility.Visible, "embedded hub shows back button");
idxStandalone.aboutToBeDeleted();
safe.setHostEmbedded(false);

/* 8. AnCoPlanBPage native Toggle switches + re-entrancy guard + enum ordinal check */
const anco = new AnCoPlanBPage(undefined, {});
render(anco);
const ancoToggles = collect(anco._root, "Toggle");
ok(ancoToggles.length >= 2, `AnCoPlanBPage has >=2 native Toggles (got ${ancoToggles.length})`);
ok(ancoToggles.every((t) => t.arg && t.arg.type === ToggleType.Switch), "AnCoPlanBPage toggles use ToggleType.Switch");
const acBefore = calls.ancoControl;
ancoToggles[0].props.onChange(Boolean(ancoToggles[0].arg.isOn));
ok(calls.ancoControl === acBefore, "AnCoPlanBPage Toggle echo causes 0 writes");
/* 8b. AnCoPlanBPage Toggle failure snapback */
const ancoOrigOn = Boolean(ancoToggles[0].arg.isOn);
const ancoOrigCount = ancoToggles[0].createCount;
const origAnCoCtl = globalThis.__mockNative.ancoControlAsync;
globalThis.__mockNative.ancoControlAsync = async () => JSON.stringify({ ok: false, code: -13, message: "denied (Fail-Closed)" });
ancoToggles[0].props.onChange(!ancoOrigOn);
await new Promise((r) => setTimeout(r, 20));
anco.updateDirtyElements();
ok(ancoToggles[0].createCount > ancoOrigCount, "AnCoPlanBPage failed Toggle re-invokes create to snap back");
ok(Boolean(ancoToggles[0].arg.isOn) === ancoOrigOn, "AnCoPlanBPage failed Toggle keeps original isOn");
ok(!String(anco.__noticeMsg.get() || "").includes("Fail-Closed"), "AnCoPlanBPage failed Toggle notice sanitized");
globalThis.__mockNative.ancoControlAsync = origAnCoCtl;
anco.aboutToBeDeleted();

/* 9. SettingsMenuExtAbility calls setWindowBackgroundColor strictly AFTER loadContent (fixes ret=6 uiContent is null) */
for (const [mode, expHex] of [[0, "#000000"], [1, "#F1F3F5"]]) {
  const order = [];
  const sm = new SettingsMenuExt();
  sm.context = { config: { colorMode: mode } };
  const sess = {
    loadContent: (p) => order.push(["loadContent", p]),
    setWindowBackgroundColor: (c) => order.push(["setBg", c]),
    sendData: () => {}
  };
  sm.onSessionCreate({ parameters: { section: "battery" } }, sess);
  const lcIdx = order.findIndex((e) => e[0] === "loadContent");
  const bgIdx = order.findIndex((e) => e[0] === "setBg");
  ok(lcIdx >= 0 && bgIdx > lcIdx, `SettingsMenuExtAbility mode=${mode} sets bg AFTER loadContent (${JSON.stringify(order)})`);
  ok(order[bgIdx][1] === expHex, `SettingsMenuExtAbility mode=${mode} bg=${order[bgIdx][1]} === ${expHex}`);
  sm.onDestroy();
}

/* 9b. EntryAbility reapplies window theme inside loadContent callback */
{
  const ea = new EntryAbility();
  ea.context = { config: { colorMode: 0 } };
  ea.onCreate({}, {});
  const bgCalls = [];
  const mainWin = {
    setWindowBackgroundColor: (c) => bgCalls.push(c),
    setWindowLayoutFullScreen: () => Promise.resolve(),
    getWindowAvoidArea: () => ({ visible: false })
  };
  let savedCb = null;
  ea.onWindowStageCreate({
    getMainWindow: (cb) => cb(null, mainWin),
    loadContent: (_p, cb) => { savedCb = cb; }
  });
  const beforeCb = bgCalls.length;
  savedCb(null);
  ok(bgCalls.length > beforeCb && bgCalls[bgCalls.length - 1] === "#000000", "EntryAbility applies dark bg after loadContent callback");
  ea.onDestroy();
}

/* 10. Multi-instance overlapping UIExtensionAbility session lifecycle does not clobber hostEmbedded */
{
  safe.clearExtensionSession();
  safe.setHostEmbedded(false);
  const extA = new SettingsMenuExt();
  const extB = new TouchAssistExt();
  const popsA = [], popsB = [];
  const sA = { loadContent() {}, setWindowBackgroundColor() {}, sendData: (d) => popsA.push(d) };
  const sB = { loadContent() {}, setWindowBackgroundColor() {}, sendData: (d) => popsB.push(d) };
  extA.onSessionCreate({ parameters: { section: "hub" } }, sA);
  extB.onSessionCreate({ abilityName: "SettingsUIExtAbility" }, sB);
  ok(safe.getHostEmbedded() === true && safe.getActiveExtensionSession() === sB, "B on top of A");
  extA.onSessionDestroy(sA);
  ok(safe.getHostEmbedded() === true && safe.getActiveExtensionSession() === sB, "destroying A keeps B embedded & active");
  extA.onDestroy();
  ok(safe.getHostEmbedded() === true && safe.getActiveExtensionSession() === sB, "onDestroy A keeps B embedded & active");
  extB.onSessionDestroy(sB);
  ok(safe.getHostEmbedded() === false && safe.getActiveExtensionSession() === undefined, "destroying last B clears hostEmbedded");

  /* Reverse destroy order: B closes while A remains -> restores A */
  const extA2 = new SettingsMenuExt();
  const extB2 = new TouchAssistExt();
  extA2.onSessionCreate({ parameters: { section: "hub" } }, sA);
  extB2.onSessionCreate({ abilityName: "SettingsUIExtAbility" }, sB);
  extB2.onSessionDestroy(sB);
  ok(safe.getHostEmbedded() === true && safe.getActiveExtensionSession() === sA, "destroying B restores A as active & embedded");
  extA2.onSessionDestroy(sA);
  ok(safe.getHostEmbedded() === false && safe.getActiveExtensionSession() === undefined, "destroying A clears hostEmbedded");
  extA2.onDestroy();
  extB2.onDestroy();
}

/* 10b. TouchAssistExtAbility preserves non-enumerable parameters on Want */
{
  const ta = new TouchAssistExt();
  const proto = { get parameters() { return { section: "privacy_purify" }; } };
  const wantWithName = Object.create(proto);
  wantWithName.abilityName = "SettingsUIExtAbility";
  const s1 = { loadContent() {}, setWindowBackgroundColor() {}, sendData() {} };
  ta.onSessionCreate(wantWithName, s1);
  ok(sec.getActiveSection() === "privacy_purify", "TouchAssistExt preserves prototype parameters when abilityName set");
  ta.onSessionDestroy(s1);
  const wantNoName = Object.create(proto);
  const s2 = { loadContent() {}, setWindowBackgroundColor() {}, sendData() {} };
  ta.onSessionCreate(wantNoName, s2);
  ok(sec.getActiveSection() === "privacy_purify", "TouchAssistExt preserves prototype parameters when abilityName omitted");
  ta.onDestroy();
}

/* 11. Horizontal SliderStyle.InSet trackThickness === 20 + failure snapback + jargon sanitization */
{
  safe.setDarkMode(false);
  sec.initSectionEntry("battery");
  nativeState.ppsUnlock = true;
  nativeState.chargeLimit = 85;
  nativeState.spatial_dapDax3Profile = 99; // out-of-range guard
  const idxF = new Index(undefined, {});
  render(idxF);
  const allTexts = collect(idxF._root, "Text").map((t) => String(t.arg ?? ""));
  ok(!allTexts.some((t) => t.includes("undefined")), "Index guards out-of-range spatial_dapDax3Profile");
  const idxSliders = collect(idxF._root, "Slider");
  ok(idxSliders.length === 8 && idxSliders.every((s) => s.props.trackThickness === 20), "All 8 Index InSet sliders use trackThickness 20");
  const idxToggles = collect(idxF._root, "Toggle");
  const origSetBat = globalThis.__mockNative.setBattery;
  globalThis.__mockNative.setBattery = () => false;
  globalThis.__mockNative.getLastError = () => "按需控制代理拒绝写入 (Fail-Closed)";
  const t0 = idxToggles[0];
  const tcBefore = t0.createCount;
  t0.props.onChange(false);
  idxF.updateDirtyElements();
  ok(t0.createCount > tcBefore && t0.arg.isOn === true, "Index failed Toggle re-invokes create & stays true");
  const banner = String(idxF.__bannerNote.get() || "");
  ok(!banner.includes("Fail-Closed") && !banner.includes("按需控制代理"), `Index banner sanitized: ${banner}`);
  const s0 = idxSliders[0];
  const scBefore = s0.createCount;
  s0.props.onChange(90, 2);
  idxF.updateDirtyElements();
  ok(s0.createCount > scBefore && s0.arg.value === 85, "Index failed Slider re-invokes create & stays 85");
  globalThis.__mockNative.setBattery = origSetBat;
  globalThis.__mockNative.getLastError = () => "";
  nativeState.spatial_dapDax3Profile = 2;
  idxF.aboutToBeDeleted();

  /* QuickTile CCT trackThickness === 20 + failure snapback + sanitization */
  nativeState.torchDualCctVerified = true;
  nativeState.torchLevel = 64;
  const qtF = new QuickTile(undefined, {});
  render(qtF);
  const qtSliders = collect(qtF._root, "Slider");
  ok(qtSliders.length === 2 && qtSliders[1].props.trackThickness === 20, "QuickTile CCT InSet slider uses trackThickness 20");
  const origSetTorch = globalThis.__mockNative.setTorch;
  globalThis.__mockNative.setTorch = () => JSON.stringify({ ok: false, code: -16, error: "相机占用 (Fail-Closed)" });
  const qscBefore = qtSliders[0].createCount;
  qtSliders[0].props.onChange(128);
  qtF.updateDirtyElements();
  ok(qtSliders[0].createCount > qscBefore && qtSliders[0].arg.value === 64, "QuickTile failed Slider snaps back to 64");
  ok(!String(qtF.__statusNote.get() || "").includes("Fail-Closed"), "QuickTile status sanitized");
  globalThis.__mockNative.setTorch = origSetTorch;
  qtF.aboutToBeDeleted();
}

/* 12. Runtime backend message sanitization across sanitizeUserMessage, Index, PowerDialog, InstallSheet, AnCoPlanBPage */
{
  const mid1 = String.fromCharCode(183);
  const mid2 = String.fromCharCode(12539);
  const s1 = kit.sanitizeUserMessage("未检测到有效的绑定安装请求 (Fail-Closed 已拒绝)", "fb");
  ok(!s1.includes("Fail-Closed") && !s1.includes("(") && s1.includes("已安全拒绝"), `sanitize (Fail-Closed 已拒绝): ${s1}`);
  const s2 = kit.sanitizeUserMessage("官方融合 NAPI (@ohos:hmos_fusion_manager_napi) 不可用 (Fail-Closed)", "fb");
  ok(s2 === "官方融合服务不可用", `sanitize fusion NAPI: ${s2}`);
  const s3 = kit.sanitizeUserMessage("已通过官方融合 NAPI 停止安卓方案并恢复零常驻", "fb");
  ok(!s3.includes("NAPI") && s3.includes("官方融合服务停止"), `sanitize fusion ok stop: ${s3}`);
  const s4 = kit.sanitizeUserMessage("待核验 (pending_bms_sync) " + mid1 + " ctrl-agent " + mid2 + " Shell 元字符", "fb");
  ok(!s4.includes("pending_bms_sync") && !s4.includes("ctrl-agent") && !s4.includes("Shell") &&
     !s4.includes(mid1) && !s4.includes(mid2), `sanitize misc tokens & middots: ${s4}`);
  const s5 = kit.sanitizeUserMessage("停服接口返回成功但容器仍处于运行态 (running=true 未收敛)，已按 Fail-Closed 中止", "fb");
  ok(s5.includes("running=true 未收敛") && !s5.includes("Fail-Closed"), `sanitize preserves running=true 未收敛: ${s5}`);
  ok(kit.sanitizeUserMessage(" (Fail-Closed) ", "默认回退") === "默认回退", "sanitize falls back when stripped empty");
  const s6 = kit.sanitizeUserMessage("按需控制代理套接字不存在，请确认服务已就绪 (ENOENT)", "fb");
  ok(!s6.includes("套接字") && !s6.includes("ENOENT") && !s6.includes("按需控制代理") && s6.includes("系统设置服务连接"),
     `sanitize ctrl socket ENOENT: ${s6}`);
  const s7 = kit.sanitizeUserMessage("参数非法 (Fail-Closed, rc=-22)", "fb");
  ok(s7 === "参数非法（rc=-22）", `sanitize Fail-Closed rc: ${s7}`);
  const s8 = kit.sanitizeUserMessage("操作被拒绝（Fail-Closed）", "fb");
  ok(s8 === "操作被拒绝", `sanitize fullwidth Fail-Closed: ${s8}`);
  const s9 = kit.sanitizeUserMessage("Option 1 controller missing structured JSON receipt (Fail-Closed: pmsInstalled unconfirmed)", "fb");
  ok(!s9.includes("Option 1") && !s9.includes("Fail-Closed") && !s9.includes("pmsInstalled") && s9.includes("未返回有效回执"),
     `sanitize missing receipt: ${s9}`);
  const s10 = kit.sanitizeUserMessage("Option 1 controller receipt did not confirm pmsInstalled=true (Fail-Closed)", "fb");
  ok(!s10.includes("Option 1") && !s10.includes("Fail-Closed") && !s10.includes("pmsInstalled") && s10.includes("未确认安装成功"),
     `sanitize unconfirmed receipt: ${s10}`);
  const s11 = kit.sanitizeUserMessage("空间音效 DAX3 未就绪", "fb");
  ok(s11 === "空间音效全景声 未就绪" || s11 === "空间音效全景声未就绪", `sanitize DAX3: ${s11}`);
  const s12 = kit.sanitizeUserMessage("BLOCKED: 缺少 DJBC 校验分区", "fb");
  ok(!s12.includes("BLOCKED") && !s12.includes("DJBC") && s12.includes("启动引导标记"), `sanitize BLOCKED/DJBC: ${s12}`);
  const s13 = kit.sanitizeUserMessage(" persist.dijun.anco_mitee_pay.enable=1 persist.dijun.anco_gms_overlay.mode=off persist.dijun.anco_native.enable=1 ", "fb");
  ok(!s13.includes("persist.dijun.") && s13.includes("指纹支付开关") && s13.includes("覆层模式配置") && s13.includes("容器启动开关"),
     `sanitize persist.dijun.anco props: ${s13}`);
  ok(kit.sanitizeUserMessage("list_apks_dir_read_failed", "fb") === "无法读取应用清单", "sanitize list_apks_dir_read_failed");
  const s14 = kit.sanitizeUserMessage("只读日志代理与特权安装代理忙 (EBUSY)", "fb");
  ok(!s14.includes("代理") && !s14.includes("EBUSY") && s14.includes("只读日志服务") && s14.includes("系统安装服务"),
     `sanitize log/install proxies: ${s14}`);
  ok(kit.sanitizeUserMessage(" EROFS ", "只读镜像") === "只读镜像", "sanitize bare EROFS falls back");
  ok(kit.sanitizeUserMessage("/data/x/img.erofs", "只读镜像") === "/data/x/img.erofs", "sanitize preserves .erofs path");

  /* PowerDialog.ts:235 (ok) & 239 (error) */
  const origExecPwr = globalThis.__mockNative.execPowerAction;
  globalThis.__mockNative.execPowerAction = (a) => JSON.stringify({
    ok: false, code: -13, action: a, error: "按需控制代理拒绝电源动作 (Fail-Closed) NAPI"
  });
  const pdSan = new PowerDialog(undefined, {});
  pdSan.selectPending("reboot");
  ok(pdSan.confirmPending() === false, "PowerDialog failure returns false");
  const pdErr = String(pdSan.__statusNote.get() || "");
  ok(!pdErr.includes("Fail-Closed") && !pdErr.includes("按需控制代理") && !pdErr.includes("NAPI") && pdErr.includes("系统设置服务"),
     `PowerDialog error sanitized: ${pdErr}`);
  globalThis.__mockNative.execPowerAction = (a) => JSON.stringify({
    ok: true, code: 0, action: a, message: "按需控制代理已提交重启 (Fail-Closed)"
  });
  ok(pdSan.confirmPending() === true, "PowerDialog success returns true");
  const pdOk = String(pdSan.__statusNote.get() || "");
  ok(!pdOk.includes("Fail-Closed") && !pdOk.includes("按需控制代理") && pdOk.includes("系统设置服务"),
     `PowerDialog ok message sanitized: ${pdOk}`);
  globalThis.__mockNative.execPowerAction = origExecPwr;
  pdSan.aboutToBeDeleted();

  /* InstallSheet.ts: unbound guard (Fail-Closed 已拒绝) + installPackageAsync failure + APK pending_bms_sync */
  const origInstPkg = globalThis.__mockNative.installPackageAsync;
  const origInstApk = globalThis.__mockNative.ancoInstallApkAsync;
  const isUnbound = new InstallSheet(undefined, {});
  isUnbound.confirmInstallAsync();
  const isGuardMsg = String(isUnbound.__statusMsg.get() || "");
  ok(!isGuardMsg.includes("Fail-Closed") && !isGuardMsg.includes("("), `InstallSheet guard sanitized: ${isGuardMsg}`);
  isUnbound.aboutToBeDeleted();

  const recHap = instBus.createInstallRequest({ uri: "/storage/Users/currentUser/Download/demo.hap", source: "test" }, "owner-san-1");
  globalThis.__mockNative.installPackageAsync = async () => JSON.stringify({
    ok: false, code: -13, message: "按需控制代理拒绝安装 (Fail-Closed)"
  });
  const isHap = new InstallSheet(undefined, { requestId: recHap.requestId });
  isHap.confirmInstallAsync();
  await new Promise((r) => setTimeout(r, 15));
  const isHapMsg = String(isHap.__statusMsg.get() || "");
  ok(!isHapMsg.includes("Fail-Closed") && !isHapMsg.includes("按需控制代理") && !isHapMsg.includes("()"),
     `InstallSheet hap error sanitized: ${isHapMsg}`);
  isHap.aboutToBeDeleted();

  const recApk = instBus.createInstallRequest({ uri: "/storage/Users/currentUser/Download/demo.apk", source: "test" }, "owner-san-2");
  globalThis.__mockNative.ancoInstallApkAsync = async () => JSON.stringify({
    ok: true, code: 0, message: "INSTALL_OK kind=5 id=com.demo.san pms=1",
    installDetail: {
      freezerUnfrozen: false, freezerLeaseAcquired: false, containerRunning: true,
      pmsInstalled: true, installedRecordWritten: true, stagingCleaned: true,
      bmsSyncState: "pending_bms_sync", sa66816Synced: false, hasWarnings: false, cleanupError: ""
    }
  });
  const isApk = new InstallSheet(undefined, { requestId: recApk.requestId });
  isApk.confirmInstallAsync();
  await new Promise((r) => setTimeout(r, 15));
  const isApkMsg = String(isApk.__statusMsg.get() || "");
  ok(!isApkMsg.includes("pending_bms_sync") && !isApkMsg.includes("Fail-Closed"),
     `InstallSheet apk message sanitized: ${isApkMsg}`);
  isApk.aboutToBeDeleted();
  globalThis.__mockNative.installPackageAsync = origInstPkg;
  globalThis.__mockNative.ancoInstallApkAsync = origInstApk;

  /* Index.ts:628 res.ok branch sanitization (both raw res.message and NAPI/Fail-Closed text) */
  const origAnCoCtl2 = globalThis.__mockNative.ancoControlAsync;
  sec.initSectionEntry("android_compat");
  const idxSan = new Index(undefined, {});
  const ancoBr = idxSan.bridge.getAnCoFusionBridge();
  const origSetEn = ancoBr.setContainerEnableAsync.bind(ancoBr);
  ancoBr.setContainerEnableAsync = async () => ({
    ok: true, code: 0, action: "disable", via: "hmos_fusion",
    message: "已通过官方融合 NAPI 停止安卓方案并恢复零常驻 (Fail-Closed)"
  });
  idxSan.__ancoLiveEnabled.set(true);
  idxSan.toggleAnCoLiveAsync();
  await new Promise((r) => setTimeout(r, 20));
  const idxOkNote = String(idxSan.__bannerNote.get() || "");
  ok(!idxOkNote.includes("NAPI") && !idxOkNote.includes("Fail-Closed") && idxOkNote.includes("官方融合服务"),
     `Index res.ok notice sanitized: ${idxOkNote}`);
  ancoBr.setContainerEnableAsync = origSetEn;
  idxSan.aboutToBeDeleted();

  /* AnCoPlanBPage.ts: status error, s4_pay empty version (no literal "erofs"), s4_pay error, control fail, apk install/validate fail */
  const origAnCoSt = globalThis.__mockNative.ancoGetStatusAsync;
  globalThis.__mockNative.ancoGetStatusAsync = async () => JSON.stringify({
    ok: false, error: "读取 anco_native_status.json 失败 (Fail-Closed) NAPI"
  });
  const apErr = new AnCoPlanBPage(undefined, {});
  await new Promise((r) => setTimeout(r, 20));
  const apStNotice = String(apErr.__noticeMsg.get() || "");
  ok(!apStNotice.includes("Fail-Closed") && !apStNotice.includes("NAPI") && !apStNotice.includes("anco_native_status.json"),
     `AnCoPlanBPage status error sanitized: ${apStNotice}`);
  apErr.aboutToBeDeleted();

  globalThis.__mockNative.ancoGetStatusAsync = async () => JSON.stringify({
    ok: true, source: "direct", autoFreeze: true,
    nativeStatusState: "absent", freezerStatusState: "absent", gmsOverlayStatusState: "ok",
    gmsOverlayStatus: {
      mode: "off", active: false, mount_count: 0, resident_daemons: 0,
      base_partition_dirty: false, restart_required: false, host_mountinfo_leaked: false,
      residual_mounts: 0, residual_loops: 0,
      fail_closed: { keybox_injected: false, strongbox_spoofed: false, tee_untouched: true, drm_hdcp_untouched: true },
      packages: {
        microg: { present: false, ready: false, version: "", file_count: 0, error: "" },
        gms: { present: true, ready: false, version: "", file_count: 0, error: "GMS 校验失败 (Fail-Closed)" },
        s4_pay: { present: true, ready: true, version: "", file_count: 1, error: "" }
      },
      s4_version: "", last_error: "覆层探测失败 (Fail-Closed) NAPI"
    }
  });
  const apErofs = new AnCoPlanBPage(undefined, {});
  await new Promise((r) => setTimeout(r, 20));
  const miteeDet = String(apErofs.__miteePayDetail.get() || "");
  const gmsDet = String(apErofs.__gmsPkgDetail.get() || "");
  const gmsErr = String(apErofs.__gmsErrorHint.get() || "");
  ok(!miteeDet.toLowerCase().includes("erofs") && miteeDet.includes("只读镜像"), `AnCoPlanBPage s4_pay fallback hides erofs: ${miteeDet}`);
  ok(!gmsDet.includes("Fail-Closed"), `AnCoPlanBPage gmsPkg.error sanitized: ${gmsDet}`);
  ok(!gmsErr.includes("Fail-Closed") && !gmsErr.includes("NAPI"), `AnCoPlanBPage lastError sanitized: ${gmsErr}`);

  globalThis.__mockNative.ancoGetStatusAsync = async () => JSON.stringify({
    ok: true, source: "direct", autoFreeze: true,
    nativeStatusState: "absent", freezerStatusState: "absent", gmsOverlayStatusState: "ok",
    gmsOverlayStatus: {
      mode: "off", active: false, mount_count: 0, resident_daemons: 0,
      packages: {
        microg: { present: false, ready: false, version: "", file_count: 0, error: "" },
        gms: { present: false, ready: false, version: "", file_count: 0, error: "" },
        s4_pay: { present: true, ready: true, version: "erofs", file_count: 1, error: "" }
      },
      s4_version: "", last_error: ""
    }
  });
  apErofs.refreshStatusAsync();
  await new Promise((r) => setTimeout(r, 20));
  const miteeDetLit = String(apErofs.__miteePayDetail.get() || "");
  ok(!miteeDetLit.toLowerCase().includes("erofs") && miteeDetLit.includes("只读镜像"),
     `AnCoPlanBPage s4_pay literal version erofs hidden: ${miteeDetLit}`);

  globalThis.__mockNative.ancoGetStatusAsync = async () => JSON.stringify({
    ok: true, source: "direct", autoFreeze: true,
    nativeStatusState: "absent", freezerStatusState: "absent", gmsOverlayStatusState: "ok",
    gmsOverlayStatus: {
      mode: "off", active: false, mount_count: 0, resident_daemons: 0,
      packages: {
        microg: { present: false, ready: false, version: "", file_count: 0, error: "" },
        gms: { present: false, ready: false, version: "", file_count: 0, error: "" },
        s4_pay: { present: true, ready: false, version: "", file_count: 0, error: "签名异常 (Fail-Closed) NAPI" }
      },
      last_error: ""
    }
  });
  apErofs.refreshStatusAsync();
  await new Promise((r) => setTimeout(r, 20));
  const miteeDetErr = String(apErofs.__miteePayDetail.get() || "");
  ok(!miteeDetErr.includes("Fail-Closed") && !miteeDetErr.includes("NAPI"), `AnCoPlanBPage s4PayPkg.error sanitized: ${miteeDetErr}`);

  globalThis.__mockNative.ancoControlAsync = async () => JSON.stringify({
    ok: false, code: -13, message: "官方融合 NAPI 拒绝写入 (Fail-Closed)"
  });
  apErofs.__containerEnabled.set(false);
  apErofs.toggleContainerEnableAsync();
  await new Promise((r) => setTimeout(r, 20));
  const apCtlNotice = String(apErofs.__noticeMsg.get() || "");
  ok(!apCtlNotice.includes("Fail-Closed") && !apCtlNotice.includes("NAPI"), `AnCoPlanBPage toggle error sanitized: ${apCtlNotice}`);

  apErofs.__apkInputPath.set("/storage/Users/currentUser/Download/a;id.apk");
  apErofs.installCurrentApkAsync();
  ok(!String(apErofs.__apkResultMsg.get() || "").includes("Shell"), "AnCoPlanBPage validateApkPath sanitized");
  globalThis.__mockNative.ancoInstallApkAsync = async () => JSON.stringify({
    ok: false, code: -13, message: "ZIP/APK 魔数损坏 (Fail-Closed) NAPI"
  });
  apErofs.__apkInputPath.set("/storage/Users/currentUser/Download/bad.apk");
  apErofs.installCurrentApkAsync();
  await new Promise((r) => setTimeout(r, 20));
  const apApkMsg = String(apErofs.__apkResultMsg.get() || "");
  ok(!apApkMsg.includes("Fail-Closed") && !apApkMsg.includes("NAPI") && !apApkMsg.includes("魔数"),
     `AnCoPlanBPage apk install error sanitized: ${apApkMsg}`);
  apErofs.aboutToBeDeleted();
  globalThis.__mockNative.ancoGetStatusAsync = origAnCoSt;
  globalThis.__mockNative.ancoControlAsync = origAnCoCtl2;
  globalThis.__mockNative.ancoInstallApkAsync = origInstApk;
}

/* 13. QuickTile & PowerDialog cross-session close isolation (NEVER pop background SettingsMenuExtAbility / TouchAssistExtAbility) */
{
  const findCloseBtn = (view, isQuickTile) => collect(view._root, "Button").find((b) =>
    isQuickTile
      ? b.children.some((c) => c.tag === "SymbolGlyph" && c.arg && c.arg.id === 125831487)
      : btnText(b) === "关闭"
  );

  safe.clearExtensionSession();
  safe.setHostEmbedded(false);
  globalThis.__routerLen = 1;

  const settingsPops = [];
  const settingsSess = { loadContent() {}, setWindowBackgroundColor() {}, sendData: (d) => settingsPops.push(d) };
  const settingsExt = new SettingsMenuExt();
  settingsExt.onSessionCreate({ parameters: { section: "hub" } }, settingsSess);

  /* 13a. QuickControlTileExtAbility (no LocalStorage) closes own session, never pops Settings */
  let qTerm = 0, qCtxTerm = 0;
  const qPops = [];
  const qExt = new QuickControlTileExt();
  qExt.context = { config: { colorMode: 1 }, terminateSelf: () => { qCtxTerm++; return Promise.resolve(); } };
  const qSess = {
    loadContent() {},
    terminateSelf: () => { qTerm++; return Promise.resolve(); },
    sendData: (d) => qPops.push(d)
  };
  qExt.onSessionCreate({}, qSess);
  ok(safe.getHostEmbedded() === true && safe.getActiveExtensionSession() === settingsSess,
     "QuickControlTileExtAbility does not clobber Settings hostEmbedded/activeExtSession");
  const qtStandalone = new QuickTile(undefined, {});
  render(qtStandalone);
  findCloseBtn(qtStandalone, true).props.onClick();
  ok(qTerm === 1 && qPops.length === 0 && settingsPops.length === 0,
     `QuickTile closes via own session.terminateSelf without popping Settings (qTerm=${qTerm}, sPops=${settingsPops.length})`);
  qtStandalone.aboutToBeDeleted();
  qExt.onSessionDestroy(qSess);

  /* 13b. PowerDialogExtAbility closes own session; stale click after destroy fails closed (0 Settings pops) */
  let pTerm = 0;
  const pPops = [];
  const pExt = new PowerDialogExt();
  const pSess = { loadContent() {}, terminateSelf: () => { pTerm++; return Promise.resolve(); }, sendData: (d) => pPops.push(d) };
  pExt.onSessionCreate({}, pSess);
  const pdStandalone = new PowerDialog(undefined, {});
  render(pdStandalone);
  findCloseBtn(pdStandalone, false).props.onClick();
  ok(pTerm === 1 && settingsPops.length === 0, "PowerDialogExtAbility closes own session without popping Settings");
  pExt.onSessionDestroy(pSess);
  findCloseBtn(pdStandalone, false).props.onClick();
  ok(pTerm === 1 && settingsPops.length === 0, "Stale PowerDialog close after destroy fails closed without popping Settings");
  pdStandalone.aboutToBeDeleted();

  /* 13c. Rejected session.terminateSelf falls back to context.terminateSelf; sendData-only uses own session */
  let q2CtxTerm = 0;
  const q2Ext = new QuickControlTileExt();
  q2Ext.context = { terminateSelf: () => { q2CtxTerm++; return Promise.resolve(); } };
  const q2Sess = { loadContent() {}, terminateSelf: () => Promise.reject(new Error("deny")) };
  q2Ext.onSessionCreate({}, q2Sess);
  const qt2 = new QuickTile(undefined, {});
  render(qt2);
  findCloseBtn(qt2, true).props.onClick();
  await new Promise((r) => setTimeout(r, 15));
  ok(q2CtxTerm === 1 && settingsPops.length === 0, "Rejected session.terminateSelf falls back to own context.terminateSelf");
  qt2.aboutToBeDeleted();
  q2Ext.onDestroy();

  const q3Pops = [];
  const q3Ext = new QuickControlTileExt();
  const q3Sess = { loadContent() {}, sendData: (d) => q3Pops.push(d) };
  q3Ext.onSessionCreate({ parameters: { tileMode: "power" } }, q3Sess);
  const pdTile = new PowerDialog(undefined, {});
  render(pdTile);
  findCloseBtn(pdTile, false).props.onClick();
  ok(q3Pops.length === 1 && q3Pops[0].action === "pop" && settingsPops.length === 0,
     "tileMode=power sendData-only panel pops own session, not Settings");
  pdTile.aboutToBeDeleted();
  q3Ext.onDestroy();

  /* 13d. Concurrent PowerDialogExtAbility + SettingsMenuExtAbility direct pages/PowerDialog with LocalStorage */
  class TestLocalStorage {
    constructor(init = {}) { this._m = new Map(Object.entries(init || {})); }
    get(k) { return this._m.get(k); }
    setOrCreate(k, v) { this._m.set(k, v); return true; }
  }
  globalThis.LocalStorage = TestLocalStorage;
  let capturedPanelLs = null, capturedSettingsLs = null, pConcTerm = 0;
  const sConcPops = [];
  const pConcExt = new PowerDialogExt();
  const pConcSess = {
    loadContent: (_p, ls) => { capturedPanelLs = ls; },
    terminateSelf: () => { pConcTerm++; return Promise.resolve(); }
  };
  pConcExt.onSessionCreate({}, pConcSess);
  const sConcExt = new SettingsMenuExt();
  const sConcSess = {
    loadContent: (_p, ls) => { capturedSettingsLs = ls; },
    setWindowBackgroundColor() {},
    sendData: (d) => sConcPops.push(d)
  };
  sConcExt.onSessionCreate({ action: "org.uniohos.device.services.OPEN_POWER_MENU" }, sConcSess);
  const pdFromPanel = new PowerDialog(undefined, {}, capturedPanelLs);
  const pdFromSettings = new PowerDialog(undefined, {}, capturedSettingsLs);
  render(pdFromPanel);
  render(pdFromSettings);
  findCloseBtn(pdFromPanel, false).props.onClick();
  ok(pConcTerm === 1 && sConcPops.length === 0 && settingsPops.length === 0,
     "Concurrent panel-owned PowerDialog closes panel session only");
  findCloseBtn(pdFromSettings, false).props.onClick();
  ok(pConcTerm === 1 && sConcPops.length === 1 && sConcPops[0].action === "pop",
     "Concurrent settings-owned PowerDialog pops settings session only");
  pdFromPanel.aboutToBeDeleted();
  pdFromSettings.aboutToBeDeleted();
  pConcExt.onDestroy();
  sConcExt.onDestroy();
  delete globalThis.LocalStorage;

  /* 13e. TouchAssistExtAbility in background + EntryAbility hostContext isolation + router.getLength() > 1 */
  const taPops = [];
  const taExt2 = new TouchAssistExt();
  const taSess2 = { loadContent() {}, setWindowBackgroundColor() {}, sendData: (d) => taPops.push(d) };
  taExt2.onSessionCreate({ abilityName: "SettingsUIExtAbility" }, taSess2);
  let entryTerm = 0;
  const qtEntry = new QuickTile(undefined, {});
  qtEntry.getUIContext = () => ({
    getHostContext: () => ({ abilityInfo: { name: "EntryAbility" }, terminateSelf: () => { entryTerm++; return Promise.resolve(); } })
  });
  render(qtEntry);
  findCloseBtn(qtEntry, true).props.onClick();
  ok(entryTerm === 1 && taPops.length === 0 && settingsPops.length === 0,
     "EntryAbility-hosted QuickTile calls entryCtx.terminateSelf, never pops TouchAssist/Settings");
  globalThis.__routerLen = 2;
  const rbBefore = globalThis.__rb;
  findCloseBtn(qtEntry, true).props.onClick();
  ok(globalThis.__rb === rbBefore + 1 && entryTerm === 1, "routerLen > 1 calls router.back()");
  globalThis.__routerLen = 1;
  qtEntry.aboutToBeDeleted();

  /* 13f. Unclaimed panel session cannot be stolen by EntryAbility or SettingsMenuExtAbility once hostContext is available */
  let qStolenTerm = 0, eStolenTerm = 0;
  const qStolenExt = new QuickControlTileExt();
  const qStolenSess = { loadContent() {}, terminateSelf: () => { qStolenTerm++; return Promise.resolve(); } };
  qStolenExt.onSessionCreate({}, qStolenSess);
  const qtEntryRace = new QuickTile(undefined, {});
  qtEntryRace.getUIContext = () => ({
    getHostContext: () => ({ abilityInfo: { name: "EntryAbility" }, terminateSelf: () => { eStolenTerm++; return Promise.resolve(); } })
  });
  render(qtEntryRace);
  findCloseBtn(qtEntryRace, true).props.onClick();
  ok(eStolenTerm === 1 && qStolenTerm === 0 && taPops.length === 0 && settingsPops.length === 0,
     "EntryAbility with mismatched pending token terminates itself, never QuickControlTileExtAbility");
  qtEntryRace.aboutToBeDeleted();
  qStolenExt.onDestroy();

  /* 13g. Stolen DESTROYED token of another ability must NOT deadlock EntryAbility or PowerDialogExtAbility */
  const qDeadExt = new QuickControlTileExt();
  const qDeadSess = { loadContent() {}, terminateSelf: () => Promise.resolve() };
  qDeadExt.onSessionCreate({}, qDeadSess);
  const qtEntryDead = new QuickTile(undefined, {});
  qDeadExt.onSessionDestroy(qDeadSess);
  let eDeadTerm = 0;
  qtEntryDead.getUIContext = () => ({
    getHostContext: () => ({ abilityInfo: { name: "EntryAbility" }, terminateSelf: () => { eDeadTerm++; return Promise.resolve(); } })
  });
  render(qtEntryDead);
  findCloseBtn(qtEntryDead, true).props.onClick();
  ok(eDeadTerm === 1 && taPops.length === 0 && settingsPops.length === 0,
     "EntryAbility still terminates after stolen QuickControlTileExtAbility token is destroyed");
  qtEntryDead.aboutToBeDeleted();
  qDeadExt.onDestroy();

  const sDeadExt = new SettingsMenuExt();
  const sDeadPops = [];
  const sDeadSess = { loadContent() {}, setWindowBackgroundColor() {}, sendData: (d) => sDeadPops.push(d) };
  sDeadExt.onSessionCreate({ action: "org.uniohos.device.services.OPEN_POWER_MENU" }, sDeadSess);
  let pLiveTerm = 0;
  const pLiveCtx = { extensionAbilityInfo: { name: "PowerDialogExtAbility" }, terminateSelf: () => Promise.resolve() };
  const pLiveExt = new PowerDialogExt();
  pLiveExt.context = pLiveCtx;
  const pLiveSess = { loadContent() {}, terminateSelf: () => { pLiveTerm++; return Promise.resolve(); } };
  pLiveExt.onSessionCreate({}, pLiveSess);
  const pdStolenDead = new PowerDialog(undefined, {});
  sDeadExt.onSessionDestroy(sDeadSess);
  pdStolenDead.getUIContext = () => ({ getHostContext: () => pLiveCtx });
  render(pdStolenDead);
  findCloseBtn(pdStolenDead, false).props.onClick();
  ok(pLiveTerm === 1 && sDeadPops.length === 0 && settingsPops.length === 0,
     "PowerDialogExtAbility still closes after stolen Settings token is destroyed");
  pdStolenDead.aboutToBeDeleted();
  pLiveExt.onDestroy();

  /* 13h. Same-ability destroyed token Q1 STILL fails closed (never kills live Q2 or shared hostCtx) */
  let sameCtxTerm = 0, sameQ2Term = 0;
  const sameCtx = { extensionAbilityInfo: { name: "QuickControlTileExtAbility" }, terminateSelf: () => { sameCtxTerm++; return Promise.resolve(); } };
  const sameExt = new QuickControlTileExt();
  sameExt.context = sameCtx;
  const sameQ1Sess = { loadContent() {}, terminateSelf: () => Promise.resolve() };
  const sameQ2Sess = { loadContent() {}, terminateSelf: () => { sameQ2Term++; return Promise.resolve(); } };
  sameExt.onSessionCreate({}, sameQ1Sess);
  const qtSame1 = new QuickTile(undefined, {});
  qtSame1.getUIContext = () => ({ getHostContext: () => sameCtx });
  sameExt.onSessionCreate({}, sameQ2Sess);
  const qtSame2 = new QuickTile(undefined, {});
  qtSame2.getUIContext = () => ({ getHostContext: () => sameCtx });
  sameExt.onSessionDestroy(sameQ1Sess);
  render(qtSame1);
  findCloseBtn(qtSame1, true).props.onClick();
  ok(sameQ2Term === 0 && sameCtxTerm === 0,
     "Destroyed same-ability token Q1 fails closed without killing live sibling Q2 or hostCtx");
  qtSame1.aboutToBeDeleted();
  qtSame2.aboutToBeDeleted();
  sameExt.onDestroy();

  /* 13i. Fresh viewToken via getSharedLocalStorage overrides mismatched boundToken on shared hostCtx */
  globalThis.LocalStorage = TestLocalStorage;
  let shQ1Term = 0, shQ2Term = 0;
  const shCtx = { extensionAbilityInfo: { name: "QuickControlTileExtAbility" } };
  const shExt = new QuickControlTileExt();
  shExt.context = shCtx;
  let shLs1 = null, shLs2 = null;
  const shQ1Sess = { loadContent: (_p, ls) => { shLs1 = ls; }, terminateSelf: () => { shQ1Term++; return Promise.resolve(); } };
  const shQ2Sess = { loadContent: (_p, ls) => { shLs2 = ls; }, terminateSelf: () => { shQ2Term++; return Promise.resolve(); } };
  shExt.onSessionCreate({}, shQ1Sess);
  shExt.onSessionCreate({}, shQ2Sess);
  const pOtherExt = new PowerDialogExt();
  const pOtherSess = { loadContent() {}, terminateSelf: () => Promise.resolve() };
  pOtherExt.onSessionCreate({}, pOtherSess);
  const wrongTok = safe.registerHostSession("settings", "SettingsMenuExtAbility", "pages/QuickTile", { sendData() {} });
  const qtFresh = new QuickTile(undefined, {});
  qtFresh.boundHostSessionToken = wrongTok;
  qtFresh.getUIContext = () => ({ getHostContext: () => shCtx, getSharedLocalStorage: () => shLs1 });
  render(qtFresh);
  findCloseBtn(qtFresh, true).props.onClick();
  ok(shQ1Term === 1 && shQ2Term === 0,
     "Fresh getSharedLocalStorage token overrides mismatched boundToken and closes Q1 only");
  /* Ambiguous 2 active sessions on same hostCtx with NO distinguishing token fails closed */
  let ambCtxTerm = 0, ambQ1Term = 0, ambQ2Term = 0;
  const ambCtx = { extensionAbilityInfo: { name: "QuickControlTileExtAbility" }, terminateSelf: () => { ambCtxTerm++; return Promise.resolve(); } };
  const ambExt = new QuickControlTileExt();
  ambExt.context = ambCtx;
  ambExt.onSessionCreate({}, { loadContent() {}, terminateSelf: () => { ambQ1Term++; return Promise.resolve(); } });
  ambExt.onSessionCreate({}, { loadContent() {}, terminateSelf: () => { ambQ2Term++; return Promise.resolve(); } });
  const qtAmb = new QuickTile(undefined, {});
  qtAmb.boundHostSessionToken = "";
  qtAmb.getUIContext = () => ({ getHostContext: () => ambCtx });
  ok(safe.requestPanelClose(qtAmb, "", false) === false && ambQ1Term === 0 && ambQ2Term === 0 && ambCtxTerm === 0,
     "Multiple active panel sessions without distinguishing token fail closed");
  qtAmb.aboutToBeDeleted();
  ambExt.onDestroy();
  safe.unregisterHostSession(wrongTok);
  qtFresh.aboutToBeDeleted();
  shExt.onDestroy();
  pOtherExt.onDestroy();
  delete globalThis.LocalStorage;

  /* 13j. Late async reject after destroy must NOT kill sharedCtx; sibling active session prevents ctx.terminateSelf */
  let lateCtxTerm = 0;
  const lateCtx = { extensionAbilityInfo: { name: "QuickControlTileExtAbility" }, terminateSelf: () => { lateCtxTerm++; return Promise.resolve(); } };
  const lateExt = new QuickControlTileExt();
  lateExt.context = lateCtx;
  let rejectLate = null;
  const lateQ1Pops = [];
  const lateQ1 = { loadContent() {}, terminateSelf: () => new Promise((_res, rej) => { rejectLate = rej; }), sendData: (d) => lateQ1Pops.push(d) };
  const lateQ2 = { loadContent() {}, terminateSelf: () => Promise.resolve() };
  lateExt.onSessionCreate({}, lateQ1);
  const qtLate1 = new QuickTile(undefined, {});
  render(qtLate1);
  findCloseBtn(qtLate1, true).props.onClick();
  lateExt.onSessionDestroy(lateQ1);
  lateExt.onSessionCreate({}, lateQ2);
  rejectLate(new Error("late deny"));
  await new Promise((r) => setTimeout(r, 15));
  ok(lateCtxTerm === 0 && lateQ1Pops.length === 0,
     "Late async terminateSelf reject after onSessionDestroy does not kill shared context or pop destroyed session");
  qtLate1.aboutToBeDeleted();
  lateExt.onDestroy();

  let sibCtxTerm = 0;
  const sibCtx = { extensionAbilityInfo: { name: "QuickControlTileExtAbility" }, terminateSelf: () => { sibCtxTerm++; return Promise.resolve(); } };
  const sibExt = new QuickControlTileExt();
  sibExt.context = sibCtx;
  const sibQ1Pops = [];
  const sibQ1 = { loadContent() {}, terminateSelf: () => Promise.reject(new Error("deny")), sendData: (d) => sibQ1Pops.push(d) };
  const sibQ2 = { loadContent() {}, terminateSelf: () => Promise.resolve() };
  sibExt.onSessionCreate({}, sibQ1);
  const qtSib1 = new QuickTile(undefined, {});
  sibExt.onSessionCreate({}, sibQ2);
  render(qtSib1);
  findCloseBtn(qtSib1, true).props.onClick();
  await new Promise((r) => setTimeout(r, 15));
  ok(sibCtxTerm === 0 && sibQ1Pops.length === 1 && sibQ1Pops[0].action === "pop",
     "Active sibling session prevents shared ctx.terminateSelf on reject and falls back to own sendData pop");
  qtSib1.aboutToBeDeleted();
  sibExt.onDestroy();

  /* 13k. loadContent throw cleans up dangling pending token on PowerDialogExt, QuickControlTileExt, SettingsMenuExt */
  const pThrowExt = new PowerDialogExt();
  pThrowExt.onSessionCreate({}, { loadContent() { throw new Error("boom"); } });
  const qThrowExt = new QuickControlTileExt();
  qThrowExt.onSessionCreate({}, { loadContent() { throw new Error("boom"); } });
  const sThrowExt = new SettingsMenuExt();
  const sThrowSess = { loadContent() { throw new Error("boom"); }, setWindowBackgroundColor() {} };
  sThrowExt.onSessionCreate({ action: "org.uniohos.device.services.OPEN_POWER_MENU" }, sThrowSess);
  ok(safe.resolvePageHostSessionToken("pages/PowerDialog") === "", "loadContent throw leaves no pending PowerDialog token");
  ok(safe.resolvePageHostSessionToken("pages/QuickTile") === "", "loadContent throw leaves no pending QuickTile token");
  sThrowExt.onSessionDestroy(sThrowSess);

  /* 13l. SettingsMenuExtAbility hostCtx fallback pops matching S1, NOT top-of-stack TouchAssist S2 */
  const s1Pops = [], s2Pops = [];
  const s1Ctx = { extensionAbilityInfo: { name: "SettingsMenuExtAbility" } };
  const s1Ext = new SettingsMenuExt();
  s1Ext.context = s1Ctx;
  const s1Sess = { loadContent() {}, setWindowBackgroundColor() {}, sendData: (d) => s1Pops.push(d) };
  s1Ext.onSessionCreate({ action: "org.uniohos.device.services.OPEN_POWER_MENU" }, s1Sess);
  const s2Ext = new TouchAssistExt();
  const s2Sess = { loadContent() {}, setWindowBackgroundColor() {}, sendData: (d) => s2Pops.push(d) };
  s2Ext.onSessionCreate({ abilityName: "SettingsUIExtAbility" }, s2Sess);
  const pdS1 = new PowerDialog(undefined, {});
  pdS1.boundHostSessionToken = "";
  pdS1.getUIContext = () => ({ getHostContext: () => s1Ctx });
  render(pdS1);
  findCloseBtn(pdS1, false).props.onClick();
  ok(s1Pops.length === 1 && s2Pops.length === 0,
     "SettingsMenuExtAbility hostCtx fallback pops matching S1 instead of TouchAssist S2");
  pdS1.aboutToBeDeleted();
  s2Ext.onDestroy();
  s1Ext.onDestroy();

  /* 13m. Pushed sub-page (routerLen > 1) does not steal pending root token; registerNamedRoute handles numeric arg */
  const pPushExt = new PowerDialogExt();
  const pPushSess = { loadContent() {}, terminateSelf: () => Promise.resolve() };
  pPushExt.onSessionCreate({}, pPushSess);
  globalThis.__routerLen = 2;
  const pdPushed = new PowerDialog(undefined, {});
  ok(pdPushed.boundHostSessionToken === "", "Pushed PowerDialog (routerLen > 1) does not steal pending root token");
  globalThis.__routerLen = 1;
  const pdRoot = new PowerDialog(undefined, {});
  ok(pdRoot.boundHostSessionToken.startsWith("panel-sess-"), "Pending root token remains available for root PowerDialog");
  pdPushed.aboutToBeDeleted();
  pdRoot.aboutToBeDeleted();
  pPushExt.onDestroy();

  const sharedLs = new TestLocalStorage({ [safe.HOST_SESSION_TOKEN_KEY]: "panel-sess-shared-42" });
  class SharedLocalStorage extends TestLocalStorage {
    static getShared() { return sharedLs; }
  }
  globalThis.LocalStorage = SharedLocalStorage;
  const pdRouteFn = globalThis.__namedRoutes["pages/PowerDialog"];
  const qtRouteFn = globalThis.__namedRoutes["pages/QuickTile"];
  ok(typeof pdRouteFn === "function" && typeof qtRouteFn === "function", "registerNamedRoute captured both panels");
  const pdFromNum = pdRouteFn(42);
  const qtFromNum = qtRouteFn(42);
  ok(pdFromNum.boundHostSessionToken === "panel-sess-shared-42" && qtFromNum.boundHostSessionToken === "panel-sess-shared-42",
     "registerNamedRoute ignores truthy non-object arg and reads LocalStorage.getShared()");
  pdFromNum.aboutToBeDeleted();
  qtFromNum.aboutToBeDeleted();
  delete globalThis.LocalStorage;

  taExt2.onDestroy();
  settingsExt.onDestroy();
}

console.log(`NODE_R8R9_PASS checks=${pass}`);
"""


def test_node_runtime() -> int:
    proc = subprocess.run(
        ["node", "--input-type=module", "-", str(ETS_DIR)],
        input=NODE_HARNESS,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Node harness failed rc={proc.returncode}:\n{proc.stdout}\n{proc.stderr}")
    line = proc.stdout.strip().splitlines()[-1]
    assert line.startswith("NODE_R8R9_PASS checks="), line
    return int(line.split("checks=")[1])


def test_r8r9_patcher_synthetic() -> int:
    mod = load_r8r9_patcher()
    checks = 0

    # 1. Synthetic Panda modules.abc
    abc = bytearray(0x120B500)
    abc[:8] = b"PANDA\x00\x00\x00"
    abc[12:16] = bytes([24, 0, 0, 0])
    abc[mod.BUNDLE_STR_OFF : mod.BUNDLE_STR_OFF + len(mod.BUNDLE_STR_EXPECTED)] = mod.BUNDLE_STR_EXPECTED
    abc[mod.ABILITY_ANCHOR_OFF : mod.ABILITY_ANCHOR_OFF + len(mod.ABILITY_ANCHOR_BYTES)] = mod.ABILITY_ANCHOR_BYTES
    struct.pack_into("<I", abc, mod.BUNDLE_PTR_REFS_EXPECTED[0], mod.BUNDLE_STR_OFF)
    abc[mod.CALLAI_STR_OFF : mod.CALLAI_STR_OFF + len(mod.CALLAI_STR_OLD)] = mod.CALLAI_STR_OLD
    struct.pack_into("<I", abc, mod.CALLAI_PTR_REFS_EXPECTED[0], mod.CALLAI_STR_OFF)
    for _nm, (off, exp_b) in mod.PRESERVE_ABC_ANCHORS.items():
        abc[off : off + len(exp_b)] = exp_b
    abc[mod.REFRESH_UI_OFF : mod.REFRESH_UI_OFF + 2] = mod.REFRESH_UI_OLD
    abc[mod.REFRESH_UI_OFF + 2 : mod.REFRESH_UI_OFF + 2 + len(mod.REFRESH_UI_TAIL_ANCHOR)] = mod.REFRESH_UI_TAIL_ANCHOR
    # Plant protected tokens to confirm untouched
    abc[0x700000 : 0x700000 + len(b"application_restore_settings")] = b"application_restore_settings"
    abc[0x700100 : 0x700100 + len(b"com.huawei.batterycare")] = b"com.huawei.batterycare"
    struct.pack_into("<I", abc, 8, zlib.adler32(memoryview(abc)[12:]) & 0xFFFFFFFF)

    abc1, r1 = mod.patch_modules_abc(bytes(abc), allow_idempotent=False)
    assert r1["callai_slot_status"] == "replaced" and r1["refresh_ui_status"] == "patched"
    assert abc1[mod.SHARED_UIEXT_ABILITY_OFF : mod.SHARED_UIEXT_ABILITY_OFF + len(mod.SHARED_UIEXT_ABILITY_BYTES)] == mod.SHARED_UIEXT_ABILITY_BYTES
    assert (zlib.adler32(abc1[12:]) & 0xFFFFFFFF) == struct.unpack_from("<I", abc1, 8)[0]
    checks += 3

    try:
        mod.patch_modules_abc(abc1, allow_idempotent=False)
        raise AssertionError("Expected failure without allow_idempotent")
    except ValueError:
        checks += 1
    abc2, r2 = mod.patch_modules_abc(abc1, allow_idempotent=True)
    assert abc2 == abc1 and r2["callai_slot_status"] == "already_patched" and r2["refresh_ui_status"] == "already_patched"
    checks += 2

    # 2. Synthetic RestoolV2 resources.index
    ri = bytearray(0x5B0000)
    ri[: len(mod.RESTOOL_MAGIC)] = mod.RESTOOL_MAGIC
    struct.pack_into("<III", ri, 128, len(ri), mod.RESTOOL_EXPECTED_LKC_CNT, mod.RESTOOL_EXPECTED_DATA_OFF)
    ri[mod.RESTOOL_IDSS_OFF : mod.RESTOOL_IDSS_OFF + 4] = b"IDSS"
    ri[mod.RESTOOL_EXPECTED_DATA_OFF : mod.RESTOOL_EXPECTED_DATA_OFF + 4] = b"DATA"
    for _loc, loff, exp_b in mod.RESTOOL_CAR_RESCUE_CHECKS:
        struct.pack_into("<H", ri, loff, len(exp_b))
        ri[loff + 2 : loff + 2 + len(exp_b)] = exp_b
    struct.pack_into(
        "<III", ri, mod.RESTOOL_TEXT_CALL_REC_OFF,
        mod.RESTOOL_TEXT_CALL_RID, mod.RESTOOL_TEXT_CALL_REC_SZ, mod.RESTOOL_TEXT_CALL_LOCALE_CNT,
    )
    repl_map = {cid: (loff, ob) for _loc, cid, loff, ob, _nb in mod.TEXT_CALL_REPLACEMENTS}
    filler = [c for c in range(1, 64) if c not in repl_map][: mod.RESTOOL_TEXT_CALL_LOCALE_CNT - len(repl_map)]
    dummy_off = 0x200000
    for i, cid in enumerate(sorted(list(repl_map.keys()) + filler)):
        if cid in repl_map:
            loff, ob = repl_map[cid]
            struct.pack_into("<II", ri, mod.RESTOOL_TEXT_CALL_REC_OFF + 12 + i * 8, cid, loff)
            struct.pack_into("<H", ri, loff, len(ob))
            ri[loff + 2 : loff + 2 + len(ob)] = ob
        else:
            struct.pack_into("<II", ri, mod.RESTOOL_TEXT_CALL_REC_OFF + 12 + i * 8, cid, dummy_off)
            struct.pack_into("<H", ri, dummy_off, 4)
            ri[dummy_off + 2 : dummy_off + 6] = b"test"
            dummy_off += 16
    ri1, rr1 = mod.patch_resources_index(bytes(ri), allow_idempotent=False)
    assert rr1["replaced_count"] == 5 and rr1["already_patched_count"] == 0
    ri2, rr2 = mod.patch_resources_index(ri1, allow_idempotent=True)
    assert ri2 == ri1 and rr2["already_patched_count"] == 5
    checks += 2

    # 3. Synthetic externalInfo.json & pageInfo.json
    ext_in = json.dumps({
        "externalInfos": [
            {"bundleName": "com.huawei.hmos.callaiservice", "moduleName": "entry", "entryKey": ["accessibility_text_call"]},
            {"bundleName": "com.huawei.hmos.restores", "moduleName": "entry", "entryKey": ["application_restore_settings"]},
            {"bundleName": "org.uniohos.device.services", "moduleName": "entry", "entryKey": ["car_rescue_assist_entry"]},
        ]
    }).encode("utf-8")
    ext1, er1 = mod.patch_external_info_json(ext_in, allow_idempotent=False)
    assert er1["before_count"] == 3 and er1["after_count"] == 2
    assert er1["uods_entry_keys"] == ["car_rescue_assist_entry", "accessibility_text_call"]
    ext2, _er2 = mod.patch_external_info_json(ext1, allow_idempotent=True)
    assert ext2 == ext1
    checks += 3

    pg_in = json.dumps({
        "pageInfos": [
            {"entryKey": "car_rescue_assist_entry", "isVisible": True},
            {"entryKey": "accessibility_text_call", "isVisible": True},
            {"entryKey": "fingerprint_key_shortcuts_settings", "isVisible": False},
            {"entryKey": "application_restore_settings", "isVisible": True},
        ]
    }).encode("utf-8")
    pr = mod.validate_page_info_json(pg_in)
    assert pr["accessibility_text_call_visible"] is True and pr["application_restore_untouched"] is True
    checks += 1
    return checks


def verify_artifacts(uods_hap: Path | None, settings_hap: Path | None) -> int:
    mod = load_r8r9_patcher()
    defaults = mod.resolve_default_paths()
    checks = 0
    if uods_hap:
        raw = uods_hap.read_bytes()
        mod.check_bin_home_zero(raw)
        with zipfile.ZipFile(uods_hap, "r") as zf:
            assert zf.testzip() is None
            mj = json.loads(zf.read("module.json").decode("utf-8"))
            exts = {e["name"] for e in mj["module"]["extensionAbilities"]}
            assert "SettingsUIExtAbility" in exts and "SettingsMenuExtAbility" in exts
            sp = json.loads(zf.read("resources/rawfile/searchConfig/searchPage.json").decode("utf-8"))
            ta = [p for p in sp["searchPages"] if p["params"] == "touch_assist"]
            assert len(ta) == 1 and ta[0]["entryKey"] == "accessibility_text_call"
            abc = zf.read("ets/modules.abc")
            assert b"NativeUiKit" in abc and b"TouchAssistExtAbility" in abc
            assert b"PoweroffProxyExtAbility" not in abc
        vp = subprocess.run(
            [str(defaults["signer"]), "--verify-only", "--require-owner-id", "--in", str(uods_hap), "--cert-dir", str(defaults["cert_dir"])],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_OK" in (vp.stdout + vp.stderr) and f"owner_id={EXPECTED_UODS_OWNER_ID}" in (vp.stdout + vp.stderr)
        checks += 6

    if settings_hap:
        raw = settings_hap.read_bytes()
        mod.check_bin_home_zero(raw)
        with zipfile.ZipFile(settings_hap, "r") as zf:
            assert zf.testzip() is None
            ext = json.loads(zf.read("resources/rawfile/searchConfig/externalInfo.json").decode("utf-8"))["externalInfos"]
            assert len(ext) == 54
            assert not any(it.get("bundleName") == "com.huawei.hmos.callaiservice" for it in ext)
            assert any(it.get("bundleName") == "com.huawei.hmos.restores" for it in ext)
            uods = [it for it in ext if it.get("bundleName") == "org.uniohos.device.services"]
            assert len(uods) == 1 and uods[0]["entryKey"] == ["car_rescue_assist_entry", "accessibility_text_call"]
            abc = zf.read("ets/modules.abc")
            assert abc[mod.CALLAI_STR_OFF : mod.CALLAI_STR_OFF + 31] == mod.CALLAI_STR_NEW
            assert abc[mod.REFRESH_UI_OFF : mod.REFRESH_UI_OFF + 2] == mod.REFRESH_UI_NEW
            assert abc[mod.SHARED_UIEXT_ABILITY_OFF : mod.SHARED_UIEXT_ABILITY_OFF + len(mod.SHARED_UIEXT_ABILITY_BYTES)] == mod.SHARED_UIEXT_ABILITY_BYTES
        vp = subprocess.run(
            [str(defaults["signer"]), "--verify-only", "--in", str(settings_hap), "--cert-dir", str(defaults["cert_dir"])],
            capture_output=True, text=True, check=True,
        )
        out = vp.stdout + vp.stderr
        assert "VERIFY_OK" in out and "cs_libs=4" in out and f"owner_id={EXPECTED_SETTINGS_OWNER_ID}" in out
        checks += 7
    return checks


def main() -> int:
    ap = argparse.ArgumentParser(description="R8-r9 Lane G UI & Settings slot regression tests")
    ap.add_argument("--uods-hap", type=Path, default=None)
    ap.add_argument("--settings-hap", type=Path, default=None)
    ap.add_argument("--id-defined", type=Path, default=None)
    ap.add_argument("--system-resources-hap", type=Path, default=None)
    args = ap.parse_args()

    c1 = test_static_p0_p1_p15(args.id_defined, args.system_resources_hap)
    c2 = test_node_runtime()
    c3 = test_r8r9_patcher_synthetic()
    c4 = verify_artifacts(args.uods_hap, args.settings_hap)
    print(f"R8R9_LANE_G_UI_SLOTS ALL_PASS total={c1+c2+c3+c4} static={c1} node={c2} synth={c3} artifact={c4}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
