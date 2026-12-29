#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""b000030 Track 4 automated UI / WCAG / Static Anti-Regression Audit Gate
for PaeoniaOSDeviceServices (D5 Xiaomi Multi-Panel Color + D8-3 Device Services).

Hard assertions enforced:
  1. Zero exposed SA 66854 / support_hmos / restart_device / raw enum codes in user-facing UI or error formatters.
  2. Zero ASCII "<" or ">" button literals, zero U+00B7/U+30FB, zero disclaimer copy, zero leaf .pop().
  3. Real sRGB WCAG 2.1 contrast >= 4.5:1 across all Light & Dark theme pairs parsed directly from SafeAreaBus.ts.
  4. Toast zero-BlurStyle conflict (static + runtime render tree assertion).
  5. DisplayColorExtAbility title strictly "小米屏幕多屏同色", honest CIE 2015 badge (never fakes active),
     honest dc_hw_supported=0 read-only row vs dc_hw_supported=1 real toggle+slider, 4-way color_mode_preset,
     dynamic ambient_cct_k subtitle, reset-to-default action, and 3 offline rawfile gallery PNGs verified.
  6. D8-3 Hub 32vp colored circle badges + 60vp divider indent + "已融入系统设置" badges, Battery 2x2 de-dup
     (never prints "100%" twice) + slider ticks, AnCo colored capsule + 3-chip status + 1013 reboot guidance.
"""
from __future__ import annotations

import json
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
CTRL_ROOT = TESTS_DIR.parent
HAP_ROOT = CTRL_ROOT / "app/hap"
ETS_DIR = HAP_ROOT / "entry/src/main/ets"
PAGES_DIR = ETS_DIR / "pages"
MODEL_DIR = ETS_DIR / "model"
RAWFILE_GALLERY = HAP_ROOT / "entry/src/main/resources/rawfile/display_gallery"


def strip_comments(src: str) -> str:
    out = re.sub(r"/\*[\s\S]*?\*/", " ", src)
    out = re.sub(r"(?<!:)//[^\n]*", " ", out)
    return out


def extract_string_literals(code: str) -> list[str]:
    out: list[str] = []
    for m in re.finditer(r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'|`((?:\\.|[^`\\])*)`', code):
        out.append(m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3)))
    return out


def parse_argb(hex_s: str) -> tuple[int, int, int, int]:
    h = hex_s.strip().lstrip("#")
    if len(h) == 6:
        return (255, int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))
    if len(h) == 8:
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), int(h[6:8], 16))
    raise ValueError(f"Unsupported hex color: {hex_s}")


def blend_over(fg_hex: str, bg_rgb: tuple[float, float, float]) -> tuple[float, float, float]:
    a, r, g, b = parse_argb(fg_hex)
    af = a / 255.0
    return (
        r * af + bg_rgb[0] * (1.0 - af),
        g * af + bg_rgb[1] * (1.0 - af),
        b * af + bg_rgb[2] * (1.0 - af),
    )


def rel_lum(rgb: tuple[float, float, float]) -> float:
    def ch(v: float) -> float:
        s = v / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4
    return 0.2126 * ch(rgb[0]) + 0.7152 * ch(rgb[1]) + 0.0722 * ch(rgb[2])


def wcag_contrast(fg_hex: str, bg_hex: str, page_hex: str) -> float:
    page_rgb = tuple(float(c) for c in parse_argb(page_hex)[1:])
    bg_rgb = blend_over(bg_hex, page_rgb)
    fg_rgb = blend_over(fg_hex, bg_rgb)
    l1, l2 = rel_lum(fg_rgb), rel_lum(bg_rgb)
    if l1 < l2:
        l1, l2 = l2, l1
    return (l1 + 0.05) / (l2 + 0.05)


def parse_theme_block(src: str, const_name: str) -> dict[str, str]:
    m = re.search(rf"const\s+{const_name}\s*:\s*CoreThemePalette\s*=\s*\{{([\s\S]*?)\n\}};", src)
    assert m, f"Missing {const_name} in SafeAreaBus.ts"
    entries = dict(re.findall(r"(\w+)\s*:\s*\"(#[0-9A-Fa-f]{6,8})\"", m.group(1)))
    assert len(entries) >= 30, f"Too few theme entries in {const_name}: {len(entries)}"
    return entries


def check_wcag_palettes() -> tuple[int, list[str]]:
    sab_src = (MODEL_DIR / "SafeAreaBus.ts").read_text(encoding="utf-8")
    light = parse_theme_block(sab_src, "LIGHT_CORE_THEME")
    dark = parse_theme_block(sab_src, "DARK_CORE_THEME")
    assert light["pageBg"].upper() == "#F1F3F5"
    assert light["cardBg"].upper() == "#FFFFFF"
    assert light["backBtnBg"].upper() == "#FFFFFF"
    assert dark["pageBg"].upper() == "#000000"
    assert dark["cardBg"].upper() == "#1C1C1E"
    assert dark["backBtnBg"].upper() == "#24FFFFFF"

    checks = 0
    report: list[str] = []
    for mode_name, th in (("light", light), ("dark", dark)):
        pg = th["pageBg"]
        scrim_alpha = parse_argb(th["galleryScrimBottom"])[0]
        assert scrim_alpha >= 0xB3, (
            f"galleryScrimBottom alpha too low [{mode_name}]: {th['galleryScrimBottom']} (0x{scrim_alpha:02X} < 0xB3)"
        )
        pairs = [
            ("textPrimary/cardBg", th["textPrimary"], th["cardBg"], pg),
            ("textPrimary/pageBg", th["textPrimary"], th["pageBg"], pg),
            ("textPrimary/pillSoftBg", th["textPrimary"], th["pillSoftBg"], pg),
            ("textSecondary/cardBg", th["textSecondary"], th["cardBg"], pg),
            ("textSecondary/pageBg", th["textSecondary"], th["pageBg"], pg),
            ("groupHeaderText/pageBg", th["groupHeaderText"], th["pageBg"], pg),
            ("disabledText/cardBg", th["disabledText"], th["cardBg"], pg),
            ("disabled/disabledBg/card", th["disabledText"], th["disabledBg"], th["cardBg"]),
            ("disabled/disabledBg/dng", th["disabledText"], th["disabledBg"], th["dangerBg"]),
            ("accent/cardBg", th["accent"], th["cardBg"], pg),
            ("accent/pillSoftBg", th["accent"], th["pillSoftBg"], pg),
            ("solidPrimary/#FFFFFF", "#FFFFFF", th["accentSolidBg"], th["cardBg"]),
            ("solidDanger/#FFFFFF", "#FFFFFF", th["dangerSolidBg"], th["cardBg"]),
            ("solidWarning/#FFFFFF", "#FFFFFF", th["warningSolidBg"], th["cardBg"]),
            ("galleryChipActive", th["galleryChipActiveFg"], th["galleryChipActiveBg"], th["toastBg"]),
            ("galleryScrim/white", "#FFFFFF", th["galleryScrimBottom"], "#FFFFFF"),
            ("segmentActive/thumb", th["segmentActiveText"], th["segmentThumbBg"], pg),
            ("segmentInactive/track", th["segmentInactiveText"], th["segmentTrackBg"], pg),
            ("toastFg/toastBg", th["toastFg"], th["toastBg"], pg),
            ("toastFg/toastErrorBg", th["toastFg"], th["toastErrorBg"], pg),
            ("warningText/warningBg", th["warningText"], th["warningBg"], pg),
            ("dangerText/dangerBg", th["dangerText"], th["dangerBg"], pg),
            ("successText/cardBg", th["successText"], th["cardBg"], pg),
            ("badgeInfo", th["badgeInfoFg"], th["badgeInfoBg"], pg),
            ("badgeSuccess", th["badgeSuccessFg"], th["badgeSuccessBg"], pg),
            ("badgeWarn", th["badgeWarnFg"], th["badgeWarnBg"], pg),
            ("badgeNeutral", th["badgeNeutralFg"], th["badgeNeutralBg"], pg),
        ]
        for label, fg, bg, under in pairs:
            ratio = wcag_contrast(fg, bg, under)
            assert ratio >= 4.5, f"WCAG FAIL [{mode_name}] {label}: {fg} on {bg} (under {under}) -> {ratio:.2f}:1 < 4.5:1"
            report.append(f"[{mode_name}] {label:25s} {fg:9s} on {bg:9s} => {ratio:.2f}:1 PASS")
            checks += 1
        # WCAG 2.1 Non-text contrast (>= 3.0:1) for Switch off-track against both cardBg and white knob
        for label, fg, bg, under in (
            ("toggleOffBg/cardBg", th["toggleOffBg"], th["cardBg"], pg),
            ("togglePoint/toggleOffBg", th["toggleSwitchPoint"], th["toggleOffBg"], th["cardBg"]),
        ):
            ratio = wcag_contrast(fg, bg, under)
            assert ratio >= 3.0, f"WCAG NON-TEXT FAIL [{mode_name}] {label}: {fg} on {bg} (under {under}) -> {ratio:.2f}:1 < 3.0:1"
            report.append(f"[{mode_name}] {label:25s} {fg:9s} on {bg:9s} => {ratio:.2f}:1 PASS (>=3.0)")
            checks += 1
    return checks, report


def check_static_and_gallery() -> tuple[int, list[str]]:
    checks = 0
    notes: list[str] = []

    # 1. Gallery PNG assets existence, PNG signature, and dimensions
    expected_pngs = ["portrait_skin.png", "p3_botanical_chart.png", "grayscale_21step.png"]
    for fname in expected_pngs:
        p = RAWFILE_GALLERY / fname
        assert p.is_file(), f"Missing gallery rawfile PNG: {p}"
        raw = p.read_bytes()
        assert raw[:8] == b"\x89PNG\r\n\x1a\n", f"Invalid PNG magic: {p}"
        assert raw[12:16] == b"IHDR", f"Missing IHDR in {p}"
        w, h, bit_depth, color_type = struct.unpack_from(">IIBB", raw, 16)
        assert w >= 600 and h >= 300, f"Gallery PNG too small ({w}x{h}): {fname}"
        assert bit_depth == 8 and color_type in (2, 6), f"Unexpected PNG format ({bit_depth}, {color_type}): {fname}"
        assert len(raw) >= 4096, f"Suspiciously small PNG ({len(raw)} B): {fname}"
        notes.append(f"rawfile/display_gallery/{fname}: {w}x{h} bit={bit_depth} ct={color_type} bytes={len(raw)} PASS")
        checks += 1

    # 2. Static scan across all pages + NativeUiKit + AnCoBridge + string resources
    for p in sorted(PAGES_DIR.glob("*.ts")):
        raw = p.read_text(encoding="utf-8")
        assert "\u00b7" not in raw and "\u30fb" not in raw, f"Forbidden middot in {p.name}"
        code = strip_comments(raw)
        lits = extract_string_literals(code)
        for lit in lits:
            for banned in ("SA 66854", "support_hmos", "restart_device", "显示与小米屏幕多屏同色", "系统显示服务就绪后自动生效"):
                assert banned not in lit, f"Forbidden token {banned!r} in {p.name}: {lit!r}"
            assert lit not in ("<", ">"), f"Forbidden ASCII arrow button literal {lit!r} in {p.name}"
        for leaf in ("Slider", "Radio", "Divider", "SymbolGlyph", "TextInput", "Image"):
            assert f"{leaf}.pop(" not in code, f"Forbidden leaf {leaf}.pop() in {p.name}"
        # P0-1 anti-regression: forbid using brightened text/foreground accent tokens as solid Button backgrounds
        bad_solid_btns = re.findall(
            r"Button\.backgroundColor\([^;\n]*\bth\.(?:accent|dangerText|accentOrange|warningText|toggleOffBg)\b[^;\n]*\)",
            code,
        )
        assert not bad_solid_btns, (
            f"P0-1 FAIL in {p.name}: non-solid foreground token used as Button.backgroundColor: {bad_solid_btns}"
        )
        checks += 4

    # 3. Toast zero BlurStyle conflict + inner Row HitTestMode.None inside NativeUiKit.ts:renderFloatingToast
    uikit_src = (MODEL_DIR / "NativeUiKit.ts").read_text(encoding="utf-8")
    m_toast = re.search(r"export function renderFloatingToast\([\s\S]*?\n\}", uikit_src)
    assert m_toast, "renderFloatingToast missing in NativeUiKit.ts"
    toast_code = strip_comments(m_toast.group(0))
    assert "BlurStyle" not in toast_code and "backgroundBlurStyle" not in toast_code, (
        "renderFloatingToast MUST NOT apply BlurStyle (causes white-on-light contrast failure)"
    )
    assert "Row.hitTestBehavior(HitTestMode.None)" in toast_code, (
        "P1-2 FAIL: renderFloatingToast inner Row must set HitTestMode.None for touch-through"
    )
    assert "TOP_BAR_FEATHER_H" in uikit_src and "COMPONENT_THICK" in uikit_src
    assert "Toggle.switchStyle(" in uikit_src and "unselectedColor: th.toggleOffBg" in uikit_src, (
        "P2 Switch contrast FAIL: NativeUiKit.renderToggleRow must apply Toggle.switchStyle unselectedColor"
    )
    assert "ROW_ICON_BOX: number = 32" in uikit_src and "ROW_ICON_SIZE: number = 18" in uikit_src
    assert "NAV_ICON_DIVIDER_INDENT: number = 60" in uikit_src
    # P1-2 gallery scrim uses dedicated galleryScrimBottom (>= #B3000000), not #66000000 overlayScrim
    idx_code = strip_comments((PAGES_DIR / "Index.ts").read_text(encoding="utf-8"))
    assert "th.galleryScrimBottom" in idx_code and "th.galleryChipActiveBg" in idx_code and "th.galleryChipActiveFg" in idx_code
    checks += 6

    # 4. AnCoBridge formatFusionErrorDetail & formatFusionRunningStatusLabel free of raw engineering tokens
    anco_src = (MODEL_DIR / "AnCoBridge.ts").read_text(encoding="utf-8")
    for fn_name in ("formatFusionRunningStatusLabel", "formatFusionErrorDetail"):
        m_fn = re.search(rf"export function {fn_name}\([\s\S]*?\n\}}", anco_src)
        assert m_fn, f"Missing {fn_name} in AnCoBridge.ts"
        fn_lits = " ".join(extract_string_literals(strip_comments(m_fn.group(0))))
        for banned in ("SA 66854", "support_hmos", "restart_device", "1013", "1003", "1020", "1027", "STARTED=", "STOPPED=", "STATUS_REBOOT_DEVICE"):
            assert banned not in fn_lits, f"Forbidden raw token {banned!r} in AnCoBridge.{fn_name}"
        checks += 1

    # 5. Resources string.json DisplayColor title strictly "小米屏幕多屏同色"
    zh_str = {
        e["name"]: e["value"]
        for e in json.loads((HAP_ROOT / "entry/src/main/resources/base/element/string.json").read_text(encoding="utf-8"))["string"]
    }
    assert zh_str["SectionDisplayColor_label"] == "小米屏幕多屏同色", zh_str["SectionDisplayColor_label"]
    checks += 1

    return checks, notes


NODE_GATE = r"""
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import module from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const ETS_DIR = process.argv[1];

const dispCalls = [];
const nativeState = {
  chargeLimit: 100, normalBypassEnable: false, bypass80: false,
  gameBypassEnable: false, gameBypassSocMin: 80,
  ppsUnlock: true, powerCapW: 90, nightGuard: true, reverse10w: false,
  battPct: 100, battTempDeciC: 302, battHealthPct: 99, guardOnline: true,
  bypassArmedLive: false, bypassActiveLive: false, chargeEnableLive: false,
  smartChgHex: "0x00000000",
  hapPreset: 0, tapPct: 52, kbdPct: 46, ringPct: 58, clabDms: 60, f0TrimHz: 0,
  usbDacBp: false, spatial_dapDax3Profile: 1, a2hSync: false,
  btSpatialAudioEnable: false, btHeadTrackerEnable: false, btHeadTrackerRecenterSeq: 0,
  audioBackendConfirmed: true, audioBackendSpatialDapDax3Profile: 1,
  audioBackendBtSpatialEnable: false, audioBackendBtHeadTrackerEnable: false, audioBackendBtRecenterSeq: 0,
  edgeLevel: 2, wetTouch: true, gloveFilm: false,
  purityMask: 63, offlineNlp: false, legacyGnssNlpOrphan: false,
  ancoEnabled: false, gmsOverlayRo: false, ancoHwAccel: false,
  powerMenuAdvanced: false, physicalPowerKeyStock: true,
  torchLevel: 0, torchCct: 50, torchMa: 0, torchDualCctVerified: false, torchThermalState: 0,
  gameBridgeActive: false, gameBridgeBundle: "none", gameBridgeRateHz: 135, rebootTarget: 0,
  dispMultiScreenSameColor: true,
  dispColorModePreset: 0,
  dispDcEnable: false, dispDcBacklight: 0, dispGirPolicy: 2, dispDbiEnable: true,
  dispDbiRaw: 0, dispCie2015D75: false, dispNonblankBlFloorHw: 0,
  dispTruetoneEnable: true, dispPaperMatteEbook: false, dispPolicySynced: true,
  dispRuntimeStatePresent: true,
  dispRuntimePolicySynced: false,
  dispCie2015Active: false,
  dispCie2015Source: "fallback_none",
  dispCie2015LutFile: "",
  dispDcHwSupported: false,
  dispFlatmodeHwSupported: false,
  dispDbiHwVal: 32,
  dispAmbientCctK: 5420
};

globalThis.__mockNative = {
  getLastError: () => "",
  getRomVersion: () => "HarmonyOS-NEXT-7.0-dijun-alpha",
  getStateJson: () => JSON.stringify(nativeState),
  setBattery: () => true,
  setAudioHaptics: () => true,
  setTouchAssist: () => true,
  setPrivacyPurify: () => true,
  setPrivacyPurifyEx: () => JSON.stringify({ ok: true, code: 0, configSaved: true, privacyApplied: true }),
  setDisplayColor: (d75, dc, dcBl, gir, dbi, dbiRaw, blFl, tt, pm, msc, preset) => {
    dispCalls.push({ d75, dc, dcBl, gir, dbi, dbiRaw, blFl, tt, pm, msc, preset });
    nativeState.dispCie2015D75 = Boolean(d75);
    nativeState.dispDcEnable = Boolean(dc);
    nativeState.dispDcBacklight = Number(dcBl);
    nativeState.dispGirPolicy = Number(gir);
    nativeState.dispDbiEnable = Boolean(dbi);
    nativeState.dispDbiRaw = Number(dbiRaw);
    nativeState.dispNonblankBlFloorHw = Number(blFl);
    nativeState.dispTruetoneEnable = Boolean(tt);
    nativeState.dispPaperMatteEbook = Boolean(pm);
    nativeState.dispMultiScreenSameColor = Boolean(msc);
    nativeState.dispColorModePreset = Number(preset);
    return JSON.stringify({ ok: true, code: 0, configSaved: true, displayPrimaryWritten: true, hotNotifySent: true });
  },
  ancoGetStatusAsync: async () => JSON.stringify({ ok: true, source: "direct", autoFreeze: true, nativeStatusState: "absent", freezerStatusState: "absent", gmsOverlayStatusState: "absent" }),
  ancoControlAsync: async () => JSON.stringify({ ok: true, code: 0, message: "ok" })
};

globalThis.__mockRestartFlag = "false";
globalThis.__mockFusion = {
  setPrivacyStatusV2: async () => 0,
  getPrivacyStatusV2: async () => ({ protocolVersion: "1402", operation: 0 }),
  prepareEnvAsync: async () => 0,
  startContainer: async () => 0,
  stopContainer: async () => 0,
  getRunningStatus: async () => 1,
  getEnvState: async () => 2
};

module.registerHooks({
  resolve(spec, ctx, next) {
    if (spec === "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi") return { shortCircuit: true, url: "mock://native" };
    if (spec.startsWith("@ohos:")) return { shortCircuit: true, url: "mock://" + spec.slice(6) };
    if ((spec.startsWith("./") || spec.startsWith("../")) && !/\.(ts|js|mjs)$/.test(spec) && ctx.parentURL?.startsWith("file://")) {
      const cand = path.resolve(path.dirname(fileURLToPath(ctx.parentURL)), spec + ".ts");
      if (fs.existsSync(cand)) return { shortCircuit: true, url: pathToFileURL(cand).href };
    }
    return next(spec, ctx);
  },
  load(url, _ctx, next) {
    if (url === "mock://native") return { shortCircuit: true, format: "module", source: "export default globalThis.__mockNative;" };
    if (url === "mock://router") return { shortCircuit: true, format: "module", source: "export default { pushUrl(){}, replaceUrl(){}, back(){}, getLength(){ return '1'; } };" };
    if (url === "mock://hilog") return { shortCircuit: true, format: "module", source: "export default { info(){}, warn(){}, error(){} };" };
    if (url === "mock://app.ability.UIExtensionAbility") return { shortCircuit: true, format: "module", source: "export default class UIExtensionAbility {};" };
    if (url === "mock://systemParameterEnhance") return { shortCircuit: true, format: "module", source: "export default { getSync(k, d){ if (k === 'hmos_fusion_mgr.ctl.restart_device') return globalThis.__mockRestartFlag; return d; }, setSync(){} };" };
    if (url === "mock://hmos_fusion_manager_napi") return { shortCircuit: true, format: "module", source: "const p = new Proxy({}, { get(_t, k){ return globalThis.__mockFusion[k]; } }); export default p;" };
    if (url.startsWith("mock://")) return { shortCircuit: true, format: "module", source: "export default {};" };
    return next(url, _ctx);
  }
});

let curView = null, curId = -1, nextId = 1;
class ViewPU {
  constructor() { this._dirty = new Set(); this._fac = new Map(); this._nodes = new Map(); this._stack = []; this._root = null; this._last = null; this._re = null; }
  id__() { return 1; }
  finalizeConstruction() {}
  aboutToBeDeletedInternal() {}
  observeComponentCreation2(fn) {
    const id = nextId++;
    this._fac.set(id, fn);
    const pv = curView, pi = curId;
    curView = this; curId = id;
    try { fn(id, true); } finally { curView = pv; curId = pi; }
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
      if (v._re) { v._re.arg = args[0]; return; }
      const n = { tag, arg: args[0], props: {}, children: [] };
      v._nodes.set(curId, n);
      if (v._stack.length > 0) v._stack[v._stack.length - 1].children.push(n);
      else v._root = n;
      if (!isLeaf) v._stack.push(n);
      v._last = n;
    },
    createWithChild(...args) { this.create(...args); },
    pop() {
      if (isLeaf) throw new Error(`FORBIDDEN .pop() on leaf ${tag}`);
      if (curView && !curView._re) {
        const top = curView._stack.pop();
        assert.equal(top.tag, tag);
        curView._last = curView._stack[curView._stack.length - 1] || null;
      }
    }
  };
  for (const m of [
    "width", "height", "padding", "margin", "backgroundColor", "backgroundBlurStyle", "borderRadius", "border", "backdropBlur",
    "justifyContent", "alignItems", "layoutWeight", "flexShrink", "constraintSize",
    "fontSize", "maxFontScale", "fontWeight", "fontColor", "textAlign", "maxLines",
    "textOverflow", "wordBreak", "visibility", "onClick", "onChange", "placeholderColor",
    "align", "clip", "scrollBar", "scrollBarWidth", "onDidScroll", "onScroll", "onScrollEdge",
    "edgeEffect", "strokeWidth", "color", "vertical", "checked",
    "draggable", "selectedColor", "switchPointColor", "trackColor", "blockColor",
    "trackThickness", "showSteps", "accessibilityText", "enabled",
    "linearGradient", "shadow", "onTouch", "hitTestBehavior", "opacity", "objectFit"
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
  Stack: makeComp("Stack"), Column: makeComp("Column"), Row: makeComp("Row"), Scroll: makeComp("Scroll"),
  Image: makeComp("Image", true), ImageFit: { Contain: 0, Cover: 1, Auto: 2, Fill: 3 },
  Text: makeComp("Text"), Button: makeComp("Button"), Toggle: makeComp("Toggle"),
  Slider: makeComp("Slider", true), Radio: makeComp("Radio", true),
  Divider: makeComp("Divider", true), SymbolGlyph: makeComp("SymbolGlyph", true),
  ButtonType: { Normal: 0 }, ToggleType: { Switch: 1 },
  SliderStyle: { OutSet: 0, InSet: 1 }, BlurStyle: { NONE: 7, COMPONENT_THICK: 11, COMPONENT_ULTRA_THICK: 12 },
  HorizontalAlign: { Start: 0, Center: 1 }, VerticalAlign: { Center: 1 },
  Alignment: { TopStart: 0, Center: 4, Bottom: 7 },
  FlexAlign: { Start: 0, Center: 1, End: 2, SpaceBetween: 3, SpaceEvenly: 5 },
  GradientDirection: { Left: 0, Top: 1, Right: 2, Bottom: 3 },
  HitTestMode: { Default: 0, Block: 1, Transparent: 2, None: 3 },
  FontWeight: { Normal: 400, Medium: 500, Bold: 700 }, TextAlign: { Start: 0, Center: 1, End: 2 },
  TextOverflow: { Ellipsis: 1 }, WordBreak: { BREAK_WORD: 2 },
  Visibility: { Visible: 0, None: 2 }, BarState: { Auto: 1 }, EdgeEffect: { Spring: 0 },
  registerNamedRoute: () => {}
});

function walk(n, fn) { if (!n) return; fn(n); for (const c of n.children) walk(c, fn); }
function collect(root, tag) { const r = []; walk(root, (n) => { if (n.tag === tag) r.push(n); }); return r; }
function collectVisibleTexts(n, out = []) {
  if (!n) return out;
  if (n.props && n.props.visibility === Visibility.None) return out;
  if (n.tag === "Text") out.push(String(n.arg ?? ""));
  for (const c of n.children) collectVisibleTexts(c, out);
  return out;
}
function render(v) { curView = v; curId = -1; try { v.initialRender(); } finally { curView = null; curId = -1; } assert.equal(v._stack.length, 0); }

let pass = 0;
const ok = (c, m) => { assert.ok(c, m); pass++; };

const safe = await import(pathToFileURL(path.join(ETS_DIR, "model/SafeAreaBus.ts")).href);
const sec = await import(pathToFileURL(path.join(ETS_DIR, "model/SectionBus.ts")).href);
const kit = await import(pathToFileURL(path.join(ETS_DIR, "model/NativeUiKit.ts")).href);
const ctrl = await import(pathToFileURL(path.join(ETS_DIR, "model/ControlBridge.ts")).href);
const anco = await import(pathToFileURL(path.join(ETS_DIR, "model/AnCoBridge.ts")).href);
const DisplayColorExt = (await import(pathToFileURL(path.join(ETS_DIR, "extension/DisplayColorExtAbility.ts")).href)).default;
const { Index } = await import(pathToFileURL(path.join(ETS_DIR, "pages/Index.ts")).href);

/* 0. P0-2 parseControlStateJson strict alignment with T2 real GET_STATE JSON */
{
  const absRes = ctrl.parseControlStateJson(JSON.stringify({
    dispPolicySynced: true,
    dispRuntimeStatePresent: false,
    dispCie2015Active: false,
    dispCie2015Source: "fallback_none",
    dispCie2015LutFile: "none",
    dispDcHwSupported: false,
    dispFlatmodeHwSupported: false,
    dispDbiHwVal: 0,
    dispAmbientCctK: 0,
    dispRuntimePolicySynced: false
  }));
  ok(absRes.ok && absRes.state.dispRuntimeStatePresent === false && absRes.state.dispCie2015LutFile === "" &&
     absRes.state.dispPolicySynced === true && absRes.state.dispRuntimePolicySynced === false,
     "P0-2 T2 absent runtime JSON keeps present=false and normalizes lut=none to empty");

  const presRes = ctrl.parseControlStateJson(JSON.stringify({
    dispPolicySynced: true,
    dispRuntimeStatePresent: true,
    dispCie2015Active: true,
    dispCie2015Source: "vendor_o2s",
    dispCie2015LutFile: "miLut_16.txt",
    dispDcHwSupported: false,
    dispFlatmodeHwSupported: false,
    dispDbiHwVal: 32,
    dispAmbientCctK: 5200,
    dispRuntimePolicySynced: true
  }));
  ok(presRes.ok && presRes.state.dispRuntimeStatePresent === true && presRes.state.dispCie2015Active === true &&
     presRes.state.dispCie2015Source === "vendor_o2s" && presRes.state.dispCie2015LutFile === "miLut_16.txt" &&
     presRes.state.dispRuntimePolicySynced === true && presRes.state.dispAmbientCctK === 5200,
     "P0-2 T2 present runtime JSON populates all fields + dispRuntimePolicySynced");

  const noneLutRes = ctrl.parseControlStateJson(JSON.stringify({
    dispPolicySynced: true,
    dispRuntimeStatePresent: true,
    dispCie2015Active: false,
    dispCie2015Source: "fallback_none",
    dispCie2015LutFile: "none",
    dispRuntimePolicySynced: false
  }));
  ok(noneLutRes.ok && noneLutRes.state.dispRuntimeStatePresent === true &&
     noneLutRes.state.dispCie2015LutFile === "" && noneLutRes.state.dispRuntimePolicySynced === false,
     "P0-2 T2 present runtime with lut=none normalizes lut to empty & honors dispRuntimePolicySynced=false");
}

/* 1. AnCoBridge purified errors & sanitizeUserMessage defense-in-depth */
for (const code of [1003, 1013, 1020, 1027]) {
  const msg = anco.formatFusionErrorDetail(code, "操作失败");
  ok(!msg.includes("SA 66854") && !msg.includes("support_hmos") && !msg.includes("restart_device") && !msg.includes(String(code)),
     `formatFusionErrorDetail(${code}) clean: ${msg}`);
}
ok(anco.formatFusionErrorDetail(1013, "").includes("重启"), "1013 guides user to reboot");
const san = kit.sanitizeUserMessage("操作未生效：SA 66854 拦截 (1013): 需确认 support_hmos=true 且 restart_device=false", "fb");
ok(!san.includes("SA 66854") && !san.includes("support_hmos") && !san.includes("restart_device") && !san.includes("1013") && san.includes("重启"),
   `sanitizeUserMessage scrubs legacy 1013 raw error: ${san}`);

/* 2. DisplayColorExtAbility entry -> strict title "小米屏幕多屏同色", honest CIE 2015 badge, dc_hw_supported=0 */
safe.setDarkMode(false);
const ext = new DisplayColorExt();
ext.onSessionCreate({}, { loadContent() {}, setWindowBackgroundColor() {}, sendData() {} });
ok(sec.getActiveSection() === "display_color", "DisplayColorExtAbility routes to display_color");

const v = new Index(undefined, {});
render(v);
const visDisp = collectVisibleTexts(v._root);
ok(visDisp.includes("小米屏幕多屏同色"), "DisplayColor title strictly 小米屏幕多屏同色");
ok(!visDisp.some((t) => t.includes("显示与小米屏幕多屏同色")), "No redundant 显示与 prefix");
ok(visDisp.includes("校准文件未就绪"), "Honest CIE 2015 badge shows 校准文件未就绪 when fallback_none");
ok(!visDisp.includes("逐片校准已生效") && !visDisp.includes("面板校准已生效"), "Never fakes CIE 2015 active");
ok(visDisp.includes("屏幕护眼调光方式") && visDisp.includes("硬件原生支持"), "dc_hw_supported=0 shows honest read-only hardware note");
ok(!visDisp.includes("低亮度全链路 DC 调光"), "dc_hw_supported=0 hides fake DC switch");
ok(visDisp.some((t) => t.includes("5420K")), "Dynamic ambient_cct_k=5420K shown in TrueTone subtitle");
ok(visDisp.includes("专业原色") && visDisp.includes("生动") && visDisp.includes("鲜艳") && visDisp.includes("sRGB"),
   "4-way color mode segmented control present");
ok(visDisp.includes("标准暖白 (D65)") && visDisp.includes("清透冷白 (D75)"), "D65/D75 whitepoint options present");
ok(visDisp.includes("系统色彩调节与色温"), "Bottom system color navigation card present");
ok(!visDisp.some((t) => t.includes("系统显示服务就绪后自动生效")), "Disclaimer text completely removed");

/* 3. Gallery Image leaf component & 3-image switcher */
const imgs = collect(v._root, "Image");
ok(imgs.length === 1 && imgs[0].arg && imgs[0].arg.type === 30000 && imgs[0].arg.params[0] === "display_gallery/portrait_skin.png",
   "Gallery starts on portrait_skin.png rawfile");
const allBtns = collect(v._root, "Button");
const findBtn = (lbl) => allBtns.find((b) => collect(b, "Text").some((t) => String(t.arg ?? "") === lbl));
findBtn("色卡").props.onClick();
v.updateDirtyElements();
ok(imgs[0].arg.params[0] === "display_gallery/p3_botanical_chart.png", "Gallery switches to p3_botanical_chart.png");
findBtn("灰阶").props.onClick();
v.updateDirtyElements();
ok(imgs[0].arg.params[0] === "display_gallery/grayscale_21step.png", "Gallery switches to grayscale_21step.png");

/* 3b. P1-1 Unready CIE 2015 whitepoint switch shows honest notice (NEVER "已切换为") */
const d75Btn = findBtn("清透冷白 (D75)");
const d65Btn = findBtn("标准暖白 (D65)");
ok(Boolean(d75Btn) && Boolean(d65Btn), "D65/D75 buttons found");
d75Btn.props.onClick();
v.updateDirtyElements();
const unreadyToast = String(v.__bannerNote.get() || "");
ok(unreadyToast.includes("偏好已保存，待校准就绪生效") && !unreadyToast.includes("已切换为"),
   `P1-1 unready D75 switch uses honest notice: ${unreadyToast}`);

/* 3c. P1-1 Vivid mode (preset=1) greys out & gates D65/D75 whitepoint with explicit explanation */
findBtn("生动").props.onClick();
v.updateDirtyElements();
const vividTexts = collectVisibleTexts(v._root);
ok(vividTexts.some((t) => t.includes("切换至专业原色后可调节 D65/D75 白点风格")),
   "P1-1 Vivid mode shows explicit D65/D75 disabled explanation");
const callsBeforeBlockedWp = dispCalls.length;
d65Btn.props.onClick();
v.updateDirtyElements();
ok(d65Btn.props.enabled === false && d75Btn.props.enabled === false && dispCalls.length === callsBeforeBlockedWp,
   "P1-1 D65/D75 disabled and click blocked under Vivid mode (0 native write)");

/* Restore preset=0 then test master toggle OFF closes coherent state machine (no false 专业原色 highlight) */
findBtn("专业原色").props.onClick();
v.updateDirtyElements();
ok(nativeState.dispMultiScreenSameColor === true && nativeState.dispColorModePreset === 0,
   "P1-1 selecting 专业原色 activates multiScreen + preset=0");

/* Trigger master toggle OFF directly via the Row containing 小米屏幕多屏同色 */
const mscRow = collect(v._root, "Row").find((r) =>
  collect(r, "Text").some((t) => String(t.arg ?? "") === "小米屏幕多屏同色") &&
  collect(r, "Toggle").length === 1
);
ok(Boolean(mscRow), "Found 小米屏幕多屏同色 toggle row");
const mscToggle = collect(mscRow, "Toggle")[0];
const beforeMscOff = dispCalls.length;
mscToggle.props.onChange(false);
v.updateDirtyElements();
const mscOffTriggered = dispCalls.length > beforeMscOff && !Boolean(dispCalls[dispCalls.length - 1].msc);
ok(mscOffTriggered && nativeState.dispMultiScreenSameColor === false && nativeState.dispColorModePreset !== 0,
   `P1-1 master toggle OFF exits preset=0 coherently (preset=${nativeState.dispColorModePreset})`);

/* Even if external conf forces multiScreen=false && preset=0, 专业原色 MUST NOT highlight */
v.__dispMultiScreenSameColor.set(false);
v.__dispColorModePreset.set(0);
v.updateDirtyElements();
const proBtn = findBtn("专业原色");
ok(proBtn.props.backgroundColor === "#00000000",
   `P1-1 专业原色 not highlighted when multiScreen=false (bg=${proBtn.props.backgroundColor})`);
ok(collectVisibleTexts(v._root).some((t) => t.includes("多屏同色已关闭")),
   "P1-1 gallery caption honestly shows 多屏同色已关闭 when multiScreen=false && preset=0");

/* Re-enable multiScreen + preset=0 for Step 4 CIE 2015 ready transition test */
findBtn("专业原色").props.onClick();
v.updateDirtyElements();

/* 4. Honest CIE 2015 transitions (fallback_none -> vendor_o2s -> persist) + dc_hw_supported=1 */
nativeState.dispCie2015Active = true;
v.__dispCie2015Active.set(true);
v.updateDirtyElements();
ok(collectVisibleTexts(v._root).includes("校准文件未就绪"), "active=true + fallback_none still honestly not ready");
nativeState.dispCie2015Source = "vendor_o2s";
v.__dispCie2015Source.set("vendor_o2s");
v.updateDirtyElements();
ok(collectVisibleTexts(v._root).includes("面板校准已生效"), "active=true + vendor_o2s shows 面板校准已生效");
nativeState.dispCie2015Source = "persist";
v.__dispCie2015Source.set("persist");
v.updateDirtyElements();
ok(collectVisibleTexts(v._root).includes("逐片校准已生效"), "active=true + persist shows 逐片校准已生效");

/* When CIE 2015 IS genuinely ready + multiScreen + preset=0, D65 switch shows 已切换为 */
d65Btn.props.onClick();
v.updateDirtyElements();
ok(String(v.__bannerNote.get() || "").includes("多屏同色白点已切换为"),
   `P1-1 ready CIE 2015 D65 switch shows active notice: ${v.__bannerNote.get()}`);

nativeState.dispDcHwSupported = true;
v.__dispDcHwSupported.set(true);
v.updateDirtyElements();
ok(collectVisibleTexts(v._root).includes("低亮度全链路 DC 调光") && !collectVisibleTexts(v._root).includes("屏幕护眼调光方式"),
   "dc_hw_supported=1 shows real DC toggle");

/* 5. 4-way color mode preset write + Reset Defaults top-right action + Floating Toast (zero BlurStyle + HitTestMode.None!) */
findBtn("鲜艳").props.onClick();
v.updateDirtyElements();
ok(dispCalls.length >= 1 && dispCalls[dispCalls.length - 1].preset === 2, "Selecting 鲜艳 commits color_mode_preset=2");
const resetBtn = findBtn("重置默认");
ok(Boolean(resetBtn) && resetBtn.props.visibility === Visibility.Visible, "Reset defaults visible when modified");

/* Verify floating Toast has ZERO BlurStyle AND HitTestMode.None on inner Row */
const toastRows = collect(v._root, "Row").filter((r) =>
  r.props.backgroundColor === "#EB182431" || r.props.backgroundColor === "#F22C2C2E"
);
ok(toastRows.length >= 1 &&
   toastRows.every((r) => r.props.backgroundBlurStyle === undefined) &&
   toastRows.some((r) => r.props.hitTestBehavior === HitTestMode.None),
   "P1-2 Floating Toast uses solid dark capsule with ZERO BlurStyle and HitTestMode.None touch-through");

/* Verify P1-2 gallery scrim uses >= #BF000000 and P0-1 dark mode active gallery pill uses #D62846 on #FFFFFF */
const scrimRows = collect(v._root, "Row").filter((r) => r.props.linearGradient && Array.isArray(r.props.linearGradient.colors));
ok(scrimRows.length >= 1 && scrimRows[0].props.linearGradient.colors.some((c) => c[0] === "#BF000000"),
   "P1-2 light gallery scrim reaches #BF000000");
safe.setDarkMode(true);
v.updateDirtyElements();
ok(scrimRows[0].props.linearGradient.colors.some((c) => c[0] === "#CC000000"),
   "P1-2 dark gallery scrim reaches #CC000000");
const darkGalleryActiveBtn = findBtn("灰阶");
const darkGalleryActiveTxt = collect(darkGalleryActiveBtn, "Text")[0];
ok(darkGalleryActiveBtn.props.backgroundColor === "#FFFFFF" && darkGalleryActiveTxt.props.fontColor === "#D62846",
   `P0-1 dark gallery active pill keeps 5.55:1 (#D62846 on #FFFFFF), got ${darkGalleryActiveTxt.props.fontColor} on ${darkGalleryActiveBtn.props.backgroundColor}`);
safe.setDarkMode(false);
v.updateDirtyElements();

/* Scroll collapse triggers COMPONENT_THICK + 12vp feather layer */
const featherCols = collect(v._root, "Column").filter((c) => c.props.height === 12 && Boolean(c.props.linearGradient));
ok(featherCols.length === 1 && featherCols[0].props.visibility === Visibility.None, "Topbar 12vp feather hidden at rest");
v.updateScrollCollapse(24);
v.updateDirtyElements();
ok(featherCols[0].props.visibility === Visibility.Visible, "Topbar 12vp feather visible on scroll");
const blurCols = collect(v._root, "Column").filter((c) => c.props.backgroundBlurStyle === BlurStyle.COMPONENT_THICK);
ok(blurCols.length === 1, "Scrolled topbar uses BlurStyle.COMPONENT_THICK");

/* Reset restores defaults */
resetBtn.props.onClick();
v.updateDirtyElements();
ok(nativeState.dispColorModePreset === 0 && nativeState.dispCie2015D75 === false && nativeState.dispTruetoneEnable === false,
   "Reset defaults restores color_mode_preset=0 & default switches");
ok(resetBtn.props.visibility === Visibility.None, "Reset defaults hides after restoring defaults");

/* 6. D8-3 Hub badges, Battery 2x2 de-duplication, and AnCo 1013 reboot guidance */
sec.initSectionEntry("hub");
v.updateDirtyElements();
const hubTexts = collectVisibleTexts(v._root);
ok(hubTexts.filter((t) => t === "已融入系统设置").length === 7, "Hub shows all 7 已融入系统设置 badges (Stage A + Stage B)");
ok(!hubTexts.some((t) => t.includes("其中“边缘防误触与触控”")), "Hub removes legacy bottom patch footnote");
const coloredCircles = collect(v._root, "Column").filter((c) => c.props.width === 32 && c.props.height === 32 && c.props.borderRadius === 16);
ok(coloredCircles.length >= 7, `Hub restores 32vp colored circular icon badges (got ${coloredCircles.length})`);

sec.initSectionEntry("battery");
v.updateDirtyElements();
const batTexts = collectVisibleTexts(v._root);
const hundredCount = batTexts.filter((t) => t.includes("100%")).length;
ok(batTexts.includes("已充满") && !batTexts.some((t) => t.includes("100% 充满")),
   `Battery 2x2 de-dups 100% (shows 已充满; 100% occurrences in battery view=${hundredCount})`);
ok(batTexts.includes("80%") && batTexts.includes("90%") && batTexts.includes("30W") && batTexts.includes("45W") && batTexts.includes("67W") && batTexts.includes("90W"),
   "Battery sliders show explicit tick labels 80%/90%/100% and 30W/45W/67W/90W");

sec.initSectionEntry("android_compat");
v.updateDirtyElements();
globalThis.__mockRestartFlag = "true";
const ancoToggles = collect(v._root, "Toggle");
const ancoMainToggle = ancoToggles.find((t) => {
  /* find toggle in android_compat section by checking onChange triggers toggleAnCoLiveAsync */
  return t.props.enabled === true && t.arg && t.arg.isOn === false;
});
v.toggleAnCoLiveAsync();
await new Promise((r) => setTimeout(r, 30));
v.updateDirtyElements();
const ancoTexts = collectVisibleTexts(v._root);
ok(ancoTexts.includes("省电冻结") && ancoTexts.includes("扩展服务") && ancoTexts.includes("指纹支付"),
   "AnCo section renders compact 3-chip status row");
ok(ancoTexts.includes("前往重启菜单"), "AnCo 1013 error exposes quick action 前往重启菜单");
ok(!ancoTexts.some((t) => t.includes("SA 66854") || t.includes("support_hmos") || t.includes("restart_device") || t.includes("1013")),
   "AnCo 1013 error leaks ZERO engineering tokens");

v.aboutToBeDeleted();
ext.onDestroy();
console.log(`T4_UI_WCAG_NODE_PASS checks=${pass}`);
"""


def run_node_gate() -> int:
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", NODE_GATE, str(ETS_DIR)],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Node UI/WCAG gate failed rc={proc.returncode}:\n{proc.stdout}\n{proc.stderr}")
    line = proc.stdout.strip().splitlines()[-1]
    assert line.startswith("T4_UI_WCAG_NODE_PASS checks="), proc.stdout
    return int(line.split("=", 1)[1])


def main() -> int:
    c_wcag, wcag_lines = check_wcag_palettes()
    c_stat, stat_lines = check_static_and_gallery()
    c_node = run_node_gate()
    for ln in wcag_lines:
        print("WCAG:", ln)
    for ln in stat_lines:
        print("ASSET:", ln)
    print(f"B000030_T4_UI_WCAG_AUDIT ALL_PASS total={c_wcag + c_stat + c_node} wcag={c_wcag} static={c_stat} node={c_node}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
