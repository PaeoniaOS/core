#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Wave S2 gate: Zero raw engineer error strings across all 8 TS files (single,
double, and backtick template literals with balanced-paren hilog stripping),
zero direct __noticeMsg.set bypasses + real Node toastTimer lifecycle test,
dead stub removal (6 items + reverse10w hidden), BT Spatial Audio 3 controls +
audioBackendConfirmed footer kept (per Wave S2-BT-Spatial), privacy purityMask
default 0x07, 13 cross-track contracts intact, U1..U5 visual upgrades, and
7-way CommonUIExtensionSettings searchPage.json / module.json5 / SectionBus parity.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

CTRL_ROOT = Path(__file__).resolve().parents[1]
HAP_ROOT = CTRL_ROOT / "app/hap"
ETS_DIR = HAP_ROOT / "entry/src/main/ets"

USER_SCANNED_FILES = (
    ETS_DIR / "model/AnCoBridge.ts",
    ETS_DIR / "model/ControlBridge.ts",
    ETS_DIR / "pages/AnCoPlanBPage.ts",
    ETS_DIR / "pages/FeedbackLogPage.ts",
    ETS_DIR / "pages/Index.ts",
    ETS_DIR / "pages/InstallSheet.ts",
    ETS_DIR / "pages/PowerDialog.ts",
    ETS_DIR / "pages/QuickTile.ts",
)

RAW_ERROR_RE = re.compile(
    r"Fail-Closed|stale_enable_epoch|ok!=true|ok=false|status_present=false|"
    r"config_cache_synced|isulad_running|s3_sync_prepared|s4_mitee_sock_ready|"
    r"setPrivacyStatusV2|prepareEnvAsync|startContainer|stopContainer|getRunningStatus|"
    r"ancoGetStatusAsync|getEnvState|envState=|running=false|running=true|fusion_ctl_ret=|"
    r"错误码|(?<!\w)PID\s|\bcontainer_id\b|sha256=|TransferApk|transferApkV2|fileFd|cloudProfileFd|"
    r"\buuid\b|com\.google\.android\.gms|android_compat\.conf|P1-01|P0-09|"
    r"SA\s*668\d*|\bNAPI\b|Shell\s*元字符|rmdir_[a-z_]+|cleanupErr|"
    r"\b(?:ENOENT|EACCES|EPERM|EINVAL|ENODEV|ECONNREFUSED|ENOTEMPTY|EROFS)\b|"
    r"按需控制代理|按需日志代理|pmsInstalled=false|pending_bms_sync|JSON|"
    r"persist\.dijun\.|anco_native_status\.json|EBUSY|ETIMEDOUT|enable=0|code="
)

# Strictly allowlisted non-user-facing exact literals (internal enum / package ID / telemetry tag)
ALLOWED_INTERNAL_LITERALS = {
    "com.google.android.gms",
    "hmos_fusion_transferApkV2",
    "pending_bms_sync",
    "cleanupErr",
    "已同步 SA 66816",  # AnCoBridge.ts indexOf filter rejecting fabricated BMS sync receipt
}


def strip_comments_preserve_lines(src: str) -> str:
    """Strip // and /* */ comments while preserving quotes (so '//' inside strings never unbalances quotes)."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch in ('"', "'", "`"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == q:
                    break
            continue
        if ch == "/" and i + 1 < n:
            nxt = src[i + 1]
            if nxt == "/":
                while i < n and src[i] != "\n":
                    i += 1
                continue
            if nxt == "*":
                start = i
                i += 2
                while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                    i += 1
                i = min(n, i + 2)
                out.append("\n" * src[start:i].count("\n"))
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_hilog_calls(code: str) -> str:
    """Strip hilog.{info,warn,error,debug}(...) calls using balanced parens and string awareness."""
    out: list[str] = []
    i = 0
    n = len(code)
    pat = re.compile(r"\bhilog\.(?:info|warn|error|debug)\s*\(")
    while i < n:
        m = pat.search(code, i)
        if not m:
            out.append(code[i:])
            break
        out.append(code[i : m.start()])
        j = m.end()
        depth = 1
        in_q: str | None = None
        while j < n and depth > 0:
            ch = code[j]
            if in_q is not None:
                if ch == "\\":
                    j += 2
                    continue
                if ch == in_q:
                    in_q = None
            else:
                if ch in ('"', "'", "`"):
                    in_q = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            j += 1
        # Preserve line numbers for accurate diagnostics
        out.append("\n" * code[m.start() : j].count("\n"))
        i = j
    return "".join(out)


def iter_string_literals(code: str):
    """Yield (lineno, literal_text) for single-quoted, double-quoted, and backtick template chunks."""
    i = 0
    n = len(code)
    line = 1
    while i < n:
        ch = code[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in ('"', "'"):
            start_line = line
            quote = ch
            i += 1
            buf: list[str] = []
            while i < n:
                c = code[i]
                if c == "\\" and i + 1 < n:
                    if code[i + 1] == "\n":
                        line += 1
                    buf.append(code[i : i + 2])
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                if c == "\n":
                    line += 1
                buf.append(c)
                i += 1
            yield start_line, "".join(buf)
            continue
        if ch == "`":
            start_line = line
            i += 1
            buf = []
            while i < n:
                c = code[i]
                if c == "\\" and i + 1 < n:
                    if code[i + 1] == "\n":
                        line += 1
                    buf.append(code[i : i + 2])
                    i += 2
                    continue
                if c == "$" and i + 1 < n and code[i + 1] == "{":
                    yield start_line, "".join(buf)
                    buf = []
                    i += 2
                    bdepth = 1
                    while i < n and bdepth > 0:
                        bc = code[i]
                        if bc == "\n":
                            line += 1
                        elif bc == "{":
                            bdepth += 1
                        elif bc == "}":
                            bdepth -= 1
                        i += 1
                    start_line = line
                    continue
                if c == "`":
                    i += 1
                    break
                if c == "\n":
                    line += 1
                buf.append(c)
                i += 1
            yield start_line, "".join(buf)
            continue
        i += 1


def check_zero_raw_errors() -> int:
    hits: list[str] = []
    for f in USER_SCANNED_FILES:
        code = strip_hilog_calls(strip_comments_preserve_lines(f.read_text(encoding="utf-8")))
        lines = code.splitlines()
        for lineno, s in iter_string_literals(code):
            line = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
            if re.search(r"^\s*(?:import|export\s+(?:const|interface|type))", line):
                continue
            if "const " in line and "_KEY" in line:
                continue
            if s in ALLOWED_INTERNAL_LITERALS:
                continue
            m = RAW_ERROR_RE.search(s)
            if m:
                hits.append(f"{f.name}:{lineno} [{m.group(0)}] -> {s!r}")
    assert not hits, "Raw engineer error literals remain:\n" + "\n".join(hits)
    # Self-test scanner catches backtick literal, envState=, SA 66854, preserves '//' inside strings,
    # and does not swallow code after hilog
    sample = 'const u = "a//b"; hilog.warn(0x1, "T", "x);"); const msg = `bad envState=1 SA 66854 EROFS`;'
    stripped = strip_hilog_calls(strip_comments_preserve_lines(sample))
    found = [s for _ln, s in iter_string_literals(stripped) if RAW_ERROR_RE.search(s)]
    assert len(found) == 1 and "envState=1" in found[0], f"Scanner self-test failed: {found}"
    return 2


def check_toast_timer_lifecycle() -> int:
    anco_src = (ETS_DIR / "pages/AnCoPlanBPage.ts").read_text(encoding="utf-8")
    anco_code = strip_comments_preserve_lines(anco_src)
    direct_count = anco_code.count("this.__noticeMsg.set(")
    assert direct_count == 2, f"Expected strictly 2 __noticeMsg.set calls inside setNotice(), found {direct_count}"
    sn_m = re.search(r"private setNotice\([\s\S]*?\n  \}\n", anco_code)
    assert sn_m and sn_m.group(0).count("this.__noticeMsg.set(") == 2

    node_script = r"""
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
const src = fs.readFileSync(path.join(process.argv[1], "pages/AnCoPlanBPage.ts"), "utf8");
const clearMatch = src.match(/private clearToastTimer\(\): void \{[\s\S]*?\n  \}/);
const setMatch = src.match(/private setNotice\(msg: string, isError: boolean = false\): void \{[\s\S]*?\n  \}/);
const disMatch = src.match(/aboutToDisappear\(\): void \{[\s\S]*?\n  \}/);
const delMatch = src.match(/aboutToBeDeleted\(\): void \{[\s\S]*?\n  \}/);
assert.ok(clearMatch && setMatch && disMatch && delMatch, "Missing toast lifecycle methods");
const mkProp = () => ({ v: null, set(x) { this.v = x; }, get() { return this.v; } });
let nextId = 1;
const timers = new Map();
const cleared = [];
const fakeSetTimeout = (fn, ms) => { const id = nextId++; timers.set(id, { fn: () => { timers.delete(id); fn(); }, ms }); return id; };
const fakeClearTimeout = (id) => { cleared.push(id); timers.delete(id); };
const body = [
  clearMatch[0].replace(/^private /, "").replace(/\): void/, ")"),
  setMatch[0].replace(/^private /, "").replace(/\(msg: string, isError: boolean = false\): void/, "(msg, isError = false)"),
  disMatch[0].replace(/\): void/, ")"),
  delMatch[0].replace(/\): void/, ")"),
].join("\n");
const cls = new Function("setTimeout", "clearTimeout", "removeSafeAreaListener", "removeHostEmbeddedListener", "removeDarkModeListener", "SubscriberManager",
  `return class T {
    constructor() { this.toastTimer = undefined; this.disposed = false; this.__isError = { v: false, set(x){this.v=x;} }; this.__noticeMsg = { v: "", set(x){this.v=x;} }; this.obsList = []; }
    id__() { return 1; }
    aboutToBeDeletedInternal() {}
    ${body}
  };`
)(fakeSetTimeout, fakeClearTimeout, () => {}, () => {}, () => {}, { Get: () => ({ delete() {} }) });
const inst = new cls();
// 1. Info notice auto-clears after 2800ms
inst.setNotice("info", false);
assert.equal(inst.__noticeMsg.v, "info");
assert.equal(inst.__isError.v, false);
assert.equal(timers.size, 1);
const [id1, t1] = [...timers.entries()][0];
assert.equal(t1.ms, 2800);
t1.fn();
assert.equal(inst.__noticeMsg.v, "");
assert.equal(inst.__isError.v, false);
assert.equal(inst.toastTimer, undefined);
// 2. Consecutive calls cancel previous timer and reset countdown (error = 4200ms)
inst.setNotice("first", false);
const [idA] = [...timers.entries()][0];
inst.setNotice("second err", true);
assert.ok(cleared.includes(idA), "Previous timer must be cleared on consecutive setNotice");
assert.equal(timers.size, 1);
const [idB, tB] = [...timers.entries()][0];
assert.notEqual(idB, idA);
assert.equal(tB.ms, 4200);
tB.fn();
assert.equal(inst.__noticeMsg.v, "");
// 3. aboutToDisappear clears pending timer and blocks late callback mutation
inst.setNotice("pending disappear", false);
const [idC, tC] = [...timers.entries()][0];
inst.aboutToDisappear();
assert.ok(cleared.includes(idC));
assert.equal(inst.toastTimer, undefined);
tC.fn(); // Even if fired late by runtime, disposed guards mutation
assert.equal(inst.__noticeMsg.v, "pending disappear");
// 4. aboutToBeDeleted clears pending timer
const inst2 = new cls();
inst2.setNotice("pending delete", true);
const [idD] = [...timers.entries()][0];
inst2.aboutToBeDeleted();
assert.ok(cleared.includes(idD));
assert.equal(inst2.toastTimer, undefined);
console.log("TOAST_TIMER_LIFECYCLE_OK");
"""
    r = subprocess.run(["node", "--input-type=module", "-e", node_script, str(ETS_DIR)], capture_output=True, text=True, check=True)
    assert "TOAST_TIMER_LIFECYCLE_OK" in r.stdout
    return 2


def check_dead_stubs_and_cross_track_contracts() -> int:
    checks = 0
    idx = strip_comments_preserve_lines((ETS_DIR / "pages/Index.ts").read_text(encoding="utf-8"))
    cb = strip_comments_preserve_lines((ETS_DIR / "model/ControlBridge.ts").read_text(encoding="utf-8"))

    # 1. 6 true dead UI stubs removed & reverse10w hidden
    for dead_ui in (
        "__nightGuard", "__reverse10w", "__a2hSync",
        "__wetTouch", "__gloveFilm", "夜间智能温控慢充", "10W 无线反向应急充电",
        "音振协同", "湿手触控增强", "手套与厚膜模式", "电池保护与反充",
    ):
        assert dead_ui not in idx, f"Dead stub {dead_ui!r} still in Index.ts"
    # 1b. BT Spatial Audio 3 controls + audioBackendConfirmed footer preserved (Option B / Wave S2-BT-Spatial)
    for kept_bt in (
        "__btSpatialEnable", "__btHeadTrackerEnable", "__btRecenterSeq",
        "__audioBackendSummary", "formatAudioBackendSummary(",
        "蓝牙空间音频", "蓝牙动态头部追踪", "头部追踪重新居中",
    ):
        assert kept_bt in idx, f"BT Spatial Audio contract missing in Index.ts: {kept_bt!r}"
    checks += 2

    # 2. Retired TS dead methods & redundant fields removed from ControlBridge.ts
    for dead_cb in ("saveAndroidCompat(", "setPowerMenuAdvanced(", "gmsOverlayRo", "ancoHwAccel", "powerMenuAdvanced"):
        assert dead_cb not in cb, f"Dead TS contract {dead_cb!r} still in ControlBridge.ts"
    assert "st.powerCapW, 0, 0," in cb
    assert "st.usbDacBp ? 1 : 0, st.spatial_dapDax3Profile, 0, m," in cb
    assert "spatial ? 1 : 0, ht ? 1 : 0, seq" in cb
    assert "st.edgeLevel, 0, 0" in cb
    assert "purityMask: 0x07," in cb and "purityMask: 63," not in cb
    checks += 2

    # 3. 13 CROSS_TRACK_KEEP_CONTRACT fields & methods intact
    for disp_field in (
        "dispMultiScreenSameColor", "dispColorModePreset", "dispCie2015D75",
        "dispTruetoneEnable", "dispDcEnable", "dispDcBacklight", "dispGirPolicy",
        "dispDbiEnable", "dispPaperMatteEbook", "dispNonblankBlFloorHw", "dispDbiRaw",
        "saveDisplayColor(", "setWaveH2DisplayFeature(",
    ):
        assert disp_field in cb, f"Display contract missing: {disp_field}"
    for torch_field in (
        "torchLevel", "torchCct", "torchMa", "torchDualCctVerified",
        "torchThermalState", "torchThermalSensorOk", "torchThermalCapMa",
        "torchMaxLevel", "torchFlashThermDeciC", "torchShutoffLatched",
        "torchRememberedLevel", "torchPowerOwner", "setTorch(",
    ):
        assert torch_field in cb, f"Torch contract missing: {torch_field}"
    for gb_field in ("gameBridgeActive", "gameBridgeBundle", "gameBridgeRateHz", "syncGameBridge("):
        assert gb_field in cb, f"GameBridge contract missing: {gb_field}"
    checks += 3

    # 4. U1..U5 UI checks
    anco = strip_comments_preserve_lines((ETS_DIR / "pages/AnCoPlanBPage.ts").read_text(encoding="utf-8"))
    fb = strip_comments_preserve_lines((ETS_DIR / "pages/FeedbackLogPage.ts").read_text(encoding="utf-8"))
    assert "renderFloatingToast(" in anco and "Status Notice Banner" not in anco
    assert "renderSegmentedControl(" in anco
    assert fb.count("renderSegmentedControl(") == 2
    assert "sanitizeUserMessage(" in fb
    for tick in ('["0%", "32%", "64%"]', '["4.5ms", "8.0ms", "12.0ms"]', '["-8Hz", "0Hz", "+8Hz"]', '["关闭", "轻度", "标准", "强效"]'):
        assert tick in idx, f"Missing tickLabels {tick} in Index.ts"
    assert idx.count("integratedInSettings: true") == 7
    assert "充电上限、快充功率与旁路供电" in idx and "边缘防误触与游戏触控状态" in idx
    checks += 5

    # 5. NativeUiKit sanitizeUserMessage defense-in-depth guards
    uikit = (ETS_DIR / "model/NativeUiKit.ts").read_text(encoding="utf-8")
    for pat in (
        "stale_enable_epoch", "ok!=true", "running=", "fusion_ctl_ret=", "错误码",
        "container_id", "sha256=", "transferApkV2", "config_cache_synced",
        "setPrivacyStatusV2", "android_compat", "JSON", "envState=", "SA\\s*668", "rmdir_",
    ):
        assert pat in uikit, f"sanitizeUserMessage missing guard for {pat}"
    checks += 1
    return checks


def check_search_and_section_routing() -> int:
    sp = json.loads((HAP_ROOT / "entry/src/main/resources/rawfile/searchConfig/searchPage.json").read_text(encoding="utf-8"))
    pages = sp["searchPages"]
    assert len(pages) == 7
    assert all(p["entryKey"] != "car_rescue_assist_entry" for p in pages)
    expected_map = {
        "display_color": ("forced_landscape", "DisplayColorExtAbility"),
        "battery": ("system_ai_models", "BatteryExtAbility"),
        "audio_haptics": ("virtual_touchpad_entry", "AudioHapticsExtAbility"),
        "touch_assist": ("accessibility_text_call", "SettingsUIExtAbility"),
        "privacy_purify": ("emergency_rescue_reminder_entry", "PrivacyPurifyExtAbility"),
        "android_compat": ("eid_detail_entry", "AndroidCompatExtAbility"),
        "system_tools": ("multi_screen_collaboration_entry", "SystemToolsExtAbility"),
    }
    mod_j = json.loads((HAP_ROOT / "entry/src/main/module.json5").read_text(encoding="utf-8"))
    exts = {e["name"] for e in mod_j["module"]["extensionAbilities"]}
    for sec, (ek, ab) in expected_map.items():
        assert ab in exts, f"{ab} missing in module.json5"
        pg = next(p for p in pages if p["params"] == sec)
        assert pg["entryKey"] == ek, f"{sec}: {pg['entryKey']} != {ek}"

    node_script = """
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";
const sec = await import(pathToFileURL(path.join(process.argv[1], "model/SectionBus.ts")).href);
const map = {
  display_color: ["forced_landscape", "DisplayColorExtAbility", "pages/Index"],
  battery: ["system_ai_models", "BatteryExtAbility", "pages/Index"],
  audio_haptics: ["virtual_touchpad_entry", "AudioHapticsExtAbility", "pages/Index"],
  touch_assist: ["accessibility_text_call", "SettingsUIExtAbility", "pages/Index"],
  privacy_purify: ["emergency_rescue_reminder_entry", "PrivacyPurifyExtAbility", "pages/Index"],
  android_compat: ["eid_detail_entry", "AndroidCompatExtAbility", "pages/AnCoPlanBPage"],
  system_tools: ["multi_screen_collaboration_entry", "SystemToolsExtAbility", "pages/Index"],
};
for (const [s, [ek, ab, pg]] of Object.entries(map)) {
  assert.equal(sec.resolveSectionFromWant({ parameters: { entryKey: ek } }).section, s);
  const r = sec.resolveSectionFromWant({ abilityName: ab });
  assert.equal(r.section, s);
  assert.equal(r.page, pg);
}
// P0-2 & R1 P1-1 anti-regression: live turbo_charge_settings & installed quick_pay MUST NOT be hijacked
assert.equal(sec.normalizeSectionId("turbo_charge_settings"), "hub");
assert.equal(sec.normalizeSectionId("quick_pay"), "hub");
// Legacy parent/menu aliases remain resolvable
assert.equal(sec.resolveSectionFromWant({ parameters: { entryKey: "more_battery_settings" } }).section, "battery");
assert.equal(sec.resolveSectionFromWant({ parameters: { entryKey: "pad_app_acceleration_service_settings" } }).section, "android_compat");
assert.equal(sec.resolveSectionFromWant({ parameters: { entryKey: "system_select_words" } }).section, "system_tools");
console.log("SECTION_BUS_7WAY_OK");
"""
    r = subprocess.run(["node", "--input-type=module", "-e", node_script, str(ETS_DIR)], capture_output=True, text=True, check=True)
    assert "SECTION_BUS_7WAY_OK" in r.stdout
    return 2


def main() -> int:
    c1 = check_zero_raw_errors()
    c2 = check_toast_timer_lifecycle()
    c3 = check_dead_stubs_and_cross_track_contracts()
    c4 = check_search_and_section_routing()
    print(f"WAVE_S2_UI_ZERO_RAW_ERRORS_AND_SWITCHES PASS total={c1 + c2 + c3 + c4}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
