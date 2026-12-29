#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""R8-r7 C-1 standalone offline regression test suite:
  1. Static UI & metadata contract (zero createWithLabel, zero old brand,
     zero U+00B7/U+30FB, versionCode 3000003 / versionName 3.0.3,
     action.settings.search.path + searchPage.json cross-locale $string keys).
  2. Node 26 native TypeScript checks:
     - SectionBus + Index.onBackPress() state machine (hub, multi-hop history,
       direct external entry root, hub reset, legacy setActiveSection, pushParams).
     - Anti-truncation & overflow layout tree audit across Index (hub + all 6
       sections), PowerDialog, and QuickTile (308 vp phone & 260 vp narrow width).
     - EntryAbility & SettingsMenuExtAbility initSectionEntry wiring.
  3. patch_and_resign_settings_r8r7 unit tests on synthetic RestoolV2 6.1.0.003,
     externalInfo.json, and pageInfo.json (forward, idempotent, Fail-Closed).
  4. Optional built HAP artifact verification (--settings-hap, --uods-hap).
"""
from __future__ import annotations

import argparse
import getpass
import importlib.util
import json
import os
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
CTRL_ROOT = TESTS_DIR.parent
HAP_ROOT = CTRL_ROOT / "app/hap"
ETS_DIR = HAP_ROOT / "entry/src/main/ets"
TOOLS_DIR = CTRL_ROOT / "tools"
PATCH_SCRIPT = TOOLS_DIR / "patch_and_resign_settings_r8r7.py"

LEGACY_BUNDLE = "com." + "dijun." + "control"
OLD_BRAND_ZH = "\u7384\u6212"
FORBIDDEN_MIDDOTS = ("\u00b7", "\u30fb")
EXPECTED_VERSION_CODE = 3000004
EXPECTED_VERSION_NAME = "3.0.4"
EXPECTED_UODS_OWNER_ID = "5978396612949849338"
EXPECTED_SETTINGS_OWNER_ID = "5765880207852919475"


def load_patcher_module():
    spec = importlib.util.spec_from_file_location("patch_and_resign_settings_r8r7", PATCH_SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_static_contracts() -> int:
    checks = 0
    pages = sorted((ETS_DIR / "pages").glob("*.ts"))
    assert len(pages) == 7, f"Expected 7 pages, got {[p.name for p in pages]}"
    checks += 1
    for p in pages:
        txt = p.read_text(encoding="utf-8")
        assert "createWithLabel" not in txt, f"Forbidden createWithLabel in {p.name}"
        checks += 1

    # Check zero old brand & middots across app/hap & new scripts
    scan_files = [
        p for p in HAP_ROOT.rglob("*")
        if p.is_file() and p.suffix in {".ts", ".ets", ".json", ".json5", ".info"}
    ] + [PATCH_SCRIPT, Path(__file__).resolve()]
    for f in scan_files:
        txt = f.read_text(encoding="utf-8")
        for md in FORBIDDEN_MIDDOTS:
            assert md not in txt, f"Forbidden middot in {f.name}"
        assert LEGACY_BUNDLE not in txt, f"Forbidden legacy bundle in {f.name}"
        if f.is_relative_to(HAP_ROOT):
            assert OLD_BRAND_ZH not in txt, f"Old brand found in {f}"
        checks += 1

    # Ensure patcher script embeds no host username or home directory path literal
    ptxt = PATCH_SCRIPT.read_text(encoding="utf-8")
    user = getpass.getuser()
    if user and len(user) >= 3:
        assert user not in ptxt, "Host username leaked in patcher script"
    assert str(Path.home()) not in ptxt, "Home path leaked in patcher script"
    checks += 2

    # Version bump in app.json5 and pack.info
    app_j = json.loads((HAP_ROOT / "AppScope/app.json5").read_text(encoding="utf-8"))
    pack_j = json.loads((HAP_ROOT / "pack.info").read_text(encoding="utf-8"))
    assert app_j["app"]["versionCode"] == EXPECTED_VERSION_CODE
    assert app_j["app"]["versionName"] == EXPECTED_VERSION_NAME
    assert pack_j["summary"]["app"]["version"]["code"] == EXPECTED_VERSION_CODE
    assert pack_j["summary"]["app"]["version"]["name"] == EXPECTED_VERSION_NAME
    checks += 4

    # module.json5 search metadata
    mod_j = json.loads((HAP_ROOT / "entry/src/main/module.json5").read_text(encoding="utf-8"))
    metas = mod_j["module"].get("metadata", [])
    assert any(
        m.get("name") == "action.settings.search.path" and m.get("value") == "searchConfig/searchPage.json"
        for m in metas
    ), f"Missing action.settings.search.path metadata: {metas}"
    checks += 1

    # PF-UI1: preserve all 14 extensionAbilities, launcher hidden metadata, zero launcher icon, and 3 page routes
    ext_list = mod_j["module"].get("extensionAbilities", [])
    assert len(ext_list) == 14, f"Expected 14 extensionAbilities, got {len(ext_list)}"
    lb_ext = next(e for e in ext_list if e["name"] == "LocalBackupExtAbility")
    assert any(
        m.get("name") == "metadata.launcher.hidden" and m.get("value") == "true"
        for m in lb_ext.get("metadata", [])
    ), "LocalBackupExtAbility missing metadata.launcher.hidden=true"
    mod_txt = json.dumps(mod_j, ensure_ascii=False)
    assert "entity.system.home" not in mod_txt and "ohos.want.action.home" not in mod_txt
    mp_j = json.loads((HAP_ROOT / "entry/src/main/resources/base/profile/main_pages.json").read_text(encoding="utf-8"))
    for req_route in ("ota/SoftwareUpdatePage", "pages/LocalBackupPage", "euicc/EuiccManagerPage"):
        assert req_route in mp_j.get("src", []), f"Missing route {req_route} in main_pages.json"
    checks += 6

    # searchPage.json + $string cross-locale validation
    sp_path = HAP_ROOT / "entry/src/main/resources/rawfile/searchConfig/searchPage.json"
    sp = json.loads(sp_path.read_text(encoding="utf-8"))
    assert sp.get("version", {}).get("curVersion")
    spages = sp.get("searchPages", [])
    assert len(spages) == 7, f"Expected 7 independent Stage B searchPages, got {len(spages)}"
    base_str = {
        e["name"]: e["value"]
        for e in json.loads((HAP_ROOT / "entry/src/main/resources/base/element/string.json").read_text(encoding="utf-8"))["string"]
    }
    en_str = {
        e["name"]: e["value"]
        for e in json.loads((HAP_ROOT / "entry/src/main/resources/en_US/element/string.json").read_text(encoding="utf-8"))["string"]
    }
    expected_ek_map = {
        "display_color": "forced_landscape",
        "battery": "system_ai_models",
        "audio_haptics": "virtual_touchpad_entry",
        "touch_assist": "accessibility_text_call",
        "privacy_purify": "emergency_rescue_reminder_entry",
        "android_compat": "eid_detail_entry",
        "system_tools": "multi_screen_collaboration_entry",
    }
    seen_params = set()
    for pg in spages:
        expected_ek = expected_ek_map[pg["params"]]
        assert pg["entryKey"] == expected_ek, f"Unexpected entryKey {pg['entryKey']} for {pg['params']}"
        seen_params.add(pg["params"])
        refs = [pg["pageTitle"], pg["pageDescription"], *pg["path"]]
        for it in pg["searchItems"]:
            refs.extend([it["itemTitle"], it["itemDescription"]])
        for ref in refs:
            if ref.startswith("$string:"):
                key = ref.split(":", 1)[1]
                assert key in base_str and base_str[key], f"Missing base string {key}"
                assert key in en_str and en_str[key], f"Missing en_US string {key}"
                checks += 1
    assert seen_params == set(expected_ek_map.keys())
    checks += 1
    return checks


NODE_HARNESS = r"""
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import module from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const ETS_DIR = process.argv[2];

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
  purityMask: 63, offlineNlp: false, legacyGnssNlpOrphan: false,
  ancoEnabled: false, gmsOverlayRo: false, ancoHwAccel: false,
  powerMenuAdvanced: false, physicalPowerKeyStock: true,
  torchLevel: 128, torchCct: 50, torchMa: 180,
  torchDualCctVerified: true, torchThermalState: 0,
  gameBridgeActive: false, gameBridgeBundle: "none", gameBridgeRateHz: 135,
  rebootTarget: 0
};

globalThis.__mockCtrlNative = {
  getLastError: () => "",
  getRomVersion: () => "HarmonyOS-NEXT-7.0-dijun-alpha",
  getStateJson: () => JSON.stringify(nativeState),
  setBattery: () => true, setAudioHaptics: () => true, setTouchAssist: () => true,
  setPrivacyPurify: () => true,
  setPrivacyPurifyEx: () => JSON.stringify({ ok: true, code: 0, configSaved: true, privacyApplied: true }),
  setAndroidCompat: () => false, setPowerMenuAdvanced: () => false,
  setTorch: (l, c) => JSON.stringify({ ok: true, code: 0, level: l, cct: c, effMa: l * 2, dualCctVerified: true, thermalState: 0 }),
  execPowerAction: (a, c) => JSON.stringify({ ok: Boolean(c), code: c ? 0 : -13, action: a, message: "ok" }),
  syncGameBridge: () => JSON.stringify({ ok: true, code: 0 }),
  armRebootTarget: () => true,
  installPackage: () => "ok",
  installPackageAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logPingAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logEstimateAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logExportAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logStartRecordAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logRecordStatusAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logStopAndPackAsync: async () => JSON.stringify({ ok: true, code: 0 }),
  logCancelRecordAsync: async () => JSON.stringify({ ok: true, code: 0 })
};

globalThis.__routerBackCount = 0;
globalThis.__routerLen = 1;
globalThis.__routerPushed = [];
globalThis.__mockRouter = {
  pushUrl: (o) => { globalThis.__routerPushed.push(o.url); },
  replaceUrl: (o) => { globalThis.__routerPushed.push(o.url); },
  back: () => { globalThis.__routerBackCount += 1; },
  getLength: () => String(globalThis.__routerLen)
};

module.registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi") {
      return { shortCircuit: true, url: "mock://native" };
    }
    if (specifier.startsWith("@ohos:")) {
      return { shortCircuit: true, url: "mock://" + specifier.slice(6) };
    }
    if ((specifier.startsWith("./") || specifier.startsWith("../")) &&
        !specifier.endsWith(".ts") && !specifier.endsWith(".js") && !specifier.endsWith(".mjs") &&
        context.parentURL && context.parentURL.startsWith("file:" + "//")) {
      const cand = path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier + ".ts");
      if (fs.existsSync(cand)) return { shortCircuit: true, url: pathToFileURL(cand).href };
    }
    return nextResolve(specifier, context);
  },
  load(url, _context, nextLoad) {
    if (url === "mock://native") return { shortCircuit: true, format: "module", source: "export default globalThis.__mockCtrlNative;" };
    if (url === "mock://router") return { shortCircuit: true, format: "module", source: "export default globalThis.__mockRouter;" };
    if (url === "mock://hilog") return { shortCircuit: true, format: "module", source: "export default { info(){}, error(){}, warn(){} };" };
    if (url === "mock://app.ability.UIAbility") return { shortCircuit: true, format: "module", source: "export default class UIAbility {};" };
    if (url === "mock://app.ability.UIExtensionAbility") return { shortCircuit: true, format: "module", source: "export default class UIExtensionAbility {};" };
    if (url === "mock://vibrator") return { shortCircuit: true, format: "module", source: "export default { startVibration(){} };" };
    if (url.startsWith("mock://")) return { shortCircuit: true, format: "module", source: "export default {};" };
    return nextLoad(url, _context);
  }
});

/* Tree-capturing ArkUI ViewPU mock */
let treeRoot = null;
let stack = [];
let lastNode = null;
function resetTree() {
  treeRoot = { type: "ROOT", props: {}, children: [] };
  stack = [treeRoot];
  lastNode = treeRoot;
}
function makeComp(name, isLeaf = false) {
  const fn = () => {};
  fn.create = (arg) => {
    const node = { type: name, arg, props: {}, children: [], viaChild: false, isLeaf };
    stack[stack.length - 1].children.push(node);
    if (!isLeaf) stack.push(node);
    lastNode = node;
  };
  fn.createWithChild = (arg) => {
    const node = { type: name, arg, props: {}, children: [], viaChild: true, isLeaf: false };
    stack[stack.length - 1].children.push(node);
    stack.push(node);
    lastNode = node;
  };
  fn.createWithLabel = () => { throw new Error("FORBIDDEN createWithLabel called"); };
  fn.pop = () => {
    if (isLeaf) throw new Error(`FORBIDDEN .pop() called on leaf component ${name}`);
    if (stack.length > 1) stack.pop();
    lastNode = stack[stack.length - 1];
  };
  const methods = [
    "width", "height", "padding", "margin", "backgroundColor", "backgroundBlurStyle", "borderRadius", "border", "backdropBlur",
    "justifyContent", "alignItems", "layoutWeight", "flexShrink", "constraintSize",
    "fontSize", "maxFontScale", "fontWeight", "fontColor", "textAlign", "maxLines",
    "textOverflow", "wordBreak", "visibility", "onClick", "trackThickness", "selectedColor",
    "switchPointColor", "trackColor", "blockColor", "showSteps", "onChange", "align",
    "clip", "scrollBar", "scrollBarWidth", "onDidScroll", "onScroll", "onScrollEdge",
    "edgeEffect", "strokeWidth", "color", "vertical", "checked",
    "draggable", "accessibilityText", "enabled", "linearGradient", "shadow", "onTouch",
    "hitTestBehavior", "opacity", "objectFit"
  ];
  for (const m of methods) {
    fn[m] = (v) => { if (lastNode && lastNode.type === name) lastNode.props[m] = v; };
  }
  return fn;
}

globalThis.ViewPU = class ViewPU {
  id__() { return 1; }
  finalizeConstruction() {}
  aboutToBeDeletedInternal() {}
  updateDirtyElements() {}
  observeComponentCreation2(cb) { cb(); }
};
globalThis.ObservedPropertySimplePU = class {
  constructor(v) { this._v = v; }
  get() { return this._v; }
  set(v) { this._v = v; }
  purgeDependencyOnElmtId() {}
  aboutToBeDeleted() {}
};
globalThis.SubscriberManager = { Get: () => ({ delete() {} }) };
globalThis.Stack = makeComp("Stack");
globalThis.Column = makeComp("Column");
globalThis.Row = makeComp("Row");
globalThis.Scroll = makeComp("Scroll");
globalThis.Image = makeComp("Image", true);
globalThis.ImageFit = { Contain: 0, Cover: 1, Auto: 2, Fill: 3 };
globalThis.Text = makeComp("Text");
globalThis.Button = makeComp("Button");
globalThis.Toggle = makeComp("Toggle");
globalThis.Slider = makeComp("Slider", true);
globalThis.Radio = makeComp("Radio", true);
globalThis.Divider = makeComp("Divider", true);
globalThis.SymbolGlyph = makeComp("SymbolGlyph", true);
globalThis.ButtonType = { Normal: 0, Capsule: 1 };
globalThis.ToggleType = { Checkbox: 0, Switch: 1, Button: 2 };
globalThis.SliderStyle = { OutSet: 0, InSet: 1 };
globalThis.SliderChangeMode = { Begin: 0, Moving: 1, End: 2, Click: 3 };
globalThis.Axis = { Vertical: 0, Horizontal: 1 };
globalThis.HorizontalAlign = { Start: 0, Center: 1 };
globalThis.VerticalAlign = { Center: 1 };
globalThis.Alignment = { TopStart: 0, Center: 4, Bottom: 7 };
globalThis.FlexAlign = { Start: 0, Center: 1, End: 2, SpaceBetween: 3, SpaceEvenly: 5 };
globalThis.GradientDirection = { Left: 0, Top: 1, Right: 2, Bottom: 3 };
globalThis.TouchType = { Down: 0, Up: 1, Move: 2, Cancel: 3 };
globalThis.HitTestMode = { Default: 0, Block: 1, Transparent: 2, None: 3 };
globalThis.FontWeight = { Normal: 400, Medium: 500, Bold: 700 };
globalThis.TextAlign = { Center: 1 };
globalThis.TextOverflow = { Ellipsis: 1 };
globalThis.WordBreak = { NORMAL: 0, BREAK_ALL: 1, BREAK_WORD: 2 };
globalThis.Visibility = { Visible: 0, None: 2 };
globalThis.BarState = { Auto: 1 };
globalThis.EdgeEffect = { Spring: 0 };
globalThis.registerNamedRoute = () => {};

function estTextWidthVp(text, fontSize, scale = 1.0) {
  let w = 0;
  for (const ch of String(text)) {
    w += ch.charCodeAt(0) > 0x7F ? fontSize * 1.0 : fontSize * 0.6;
  }
  return w * scale;
}
function hPadOf(p) {
  if (typeof p === "number") return p * 2;
  if (p && typeof p === "object") return Number(p.left || 0) + Number(p.right || 0);
  return 0;
}
function walkNodes(node, cb) {
  cb(node);
  for (const c of node.children) walkNodes(c, cb);
}

let pass = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); pass++; };

const sec = await import(pathToFileURL(path.join(ETS_DIR, "model/SectionBus.ts")).href);
const safe = await import(pathToFileURL(path.join(ETS_DIR, "model/SafeAreaBus.ts")).href);
const { Index } = await import(pathToFileURL(path.join(ETS_DIR, "pages/Index.ts")).href);
const { PowerDialog } = await import(pathToFileURL(path.join(ETS_DIR, "pages/PowerDialog.ts")).href);
const { QuickTile } = await import(pathToFileURL(path.join(ETS_DIR, "pages/QuickTile.ts")).href);
const EntryAbility = (await import(pathToFileURL(path.join(ETS_DIR, "entryability/EntryAbility.ts")).href)).default;
const SettingsMenuExtAbility = (await import(pathToFileURL(path.join(ETS_DIR, "extension/SettingsMenuExtAbility.ts")).href)).default;

/* A. Back-gesture state machine */
sec.initSectionEntry("hub");
const idx = new Index(undefined, {});
ok(idx.onBackPress() === false && sec.getActiveSection() === "hub", "hub root back returns false");

sec.navigateToSection("battery");
ok(sec.getActiveSection() === "battery" && sec.getSectionHistoryDepth() === 1, "hub -> battery");
ok(idx.onBackPress() === true && sec.getActiveSection() === "hub", "battery -> back -> hub (true)");
ok(idx.onBackPress() === false && sec.getActiveSection() === "hub", "hub -> back -> exit (false)");

sec.navigateToSection("battery");
sec.navigateToSection("audio_haptics");
sec.navigateToSection("audio_haptics"); // no-op duplicate
ok(sec.getSectionHistoryDepth() === 2, "duplicate nav ignored");
ok(idx.onBackPress() === true && sec.getActiveSection() === "battery", "audio -> battery");
ok(idx.onBackPress() === true && sec.getActiveSection() === "hub", "battery -> hub");
ok(idx.onBackPress() === false, "hub -> exit");

sec.navigateToSection("battery");
sec.navigateToSection("hub"); // reset history at hub root
ok(sec.getSectionHistoryDepth() === 0 && idx.onBackPress() === false, "return to hub resets history");

/* Direct external entry */
sec.initSectionEntry("battery");
ok(sec.getEntryRootSection() === "battery" && idx.onBackPress() === false, "direct external root exits immediately");
sec.navigateToSection("hub");
sec.navigateToSection("audio_haptics");
ok(idx.onBackPress() === true && sec.getActiveSection() === "hub", "direct: audio -> hub");
ok(idx.onBackPress() === true && sec.getActiveSection() === "battery", "direct: hub -> battery");
ok(idx.onBackPress() === false && sec.getActiveSection() === "battery", "direct: battery -> exit");

/* Legacy setActiveSection from hub root */
sec.initSectionEntry("hub");
sec.setActiveSection("privacy_purify");
ok(idx.onBackPress() === true && sec.getActiveSection() === "hub", "legacy setActiveSection back returns hub");
ok(idx.onBackPress() === false, "legacy back second press exits");

/* History cap 32 */
sec.initSectionEntry("hub");
for (let i = 0; i < 40; ++i) sec.navigateToSection(i % 2 === 0 ? "battery" : "touch_assist");
ok(sec.getSectionHistoryDepth() <= 32, "history capped at 32");

/* pushParams routing */
ok(sec.resolveSectionFromWant({ parameters: { pushParams: "battery" } }).section === "battery", "pushParams plain");
ok(sec.resolveSectionFromWant({ parameters: { pushParams: '{"section":"privacy_purify"}' } }).section === "privacy_purify", "pushParams JSON");
ok(sec.resolveSectionFromWant({ parameters: { pushParams: { section: "audio_haptics" } } }).section === "audio_haptics", "pushParams obj");
ok(sec.resolveSectionFromWant({ parameters: { pushParams: "pages/FeedbackLogPage" } }).page === "pages/FeedbackLogPage", "pushParams page");
ok(sec.resolveSectionFromWant({ parameters: { pushParams: "" } }).section === "hub", "pushParams empty");
ok(sec.resolveSectionFromWant({ parameters: { pushParams: "{bad-json" } }).section === "hub", "pushParams invalid json safe");

/* EntryAbility & SettingsMenuExtAbility wiring */
const ea = new EntryAbility();
ea.onCreate({ parameters: { pushParams: "touch_assist" } }, {});
ok(sec.getActiveSection() === "touch_assist" && sec.getEntryRootSection() === "touch_assist", "EntryAbility initSectionEntry");
ea.onNewWant({ parameters: { pushParams: "system_tools" } }, {});
ok(sec.getActiveSection() === "system_tools" && sec.getEntryRootSection() === "system_tools", "EntryAbility onNewWant initSectionEntry");

const ext = new SettingsMenuExtAbility();
const loadedPages = [];
const sentData = [];
ext.onSessionCreate({ parameters: { pushParams: "audio_haptics" } }, {
  loadContent: (p) => loadedPages.push(p),
  sendData: (d) => sentData.push(d)
});
ok(loadedPages[0] === "pages/Index" && sec.getActiveSection() === "audio_haptics" && sec.getEntryRootSection() === "audio_haptics",
   "SettingsMenuExtAbility initSectionEntry via pushParams");

/* Header back button calls requestHostBack when at entry root */
resetTree();
sec.initSectionEntry("hub");
safe.setHostEmbedded(true);
const idxEmb = new Index(undefined, {});
idxEmb.initialRender();
let arrowBtn = null;
walkNodes(treeRoot, (n) => {
  if (n.type === "Button" && n.children.some((c) => c.type === "SymbolGlyph" && c.arg && c.arg.id === 125833534)) arrowBtn = n;
});
ok(arrowBtn && arrowBtn.props.visibility === Visibility.Visible, "embedded hub shows back arrow");
arrowBtn.props.onClick();
ok(sentData.length === 1 && sentData[0].action === "pop", "back arrow at root sends action:pop");
idx.aboutToBeDeleted();
idxEmb.aboutToBeDeleted();

/* B. Layout geometry & anti-truncation checks */
for (const section of ["hub", "display_color", "battery", "audio_haptics", "touch_assist", "privacy_purify", "android_compat", "system_tools"]) {
  resetTree();
  sec.initSectionEntry(section);
  const v = new Index(undefined, {});
  v.initialRender();
  let scrollOk = false;
  walkNodes(treeRoot, (n) => {
    if (n.type === "Scroll") {
      ok(n.props.align === Alignment.TopStart, `Index(${section}) Scroll align TopStart`);
      ok(n.props.clip === true, `Index(${section}) Scroll clip true`);
      scrollOk = true;
    }
    if (n.type === "Button") {
      ok(n.viaChild === true, `Index(${section}) Button uses createWithChild`);
      ok(n.arg && n.arg.type === ButtonType.Normal, `Index(${section}) Button uses ButtonType.Normal`);
      const txtNode = n.children.find((c) => c.type === "Text");
      if (txtNode && (txtNode.arg === "-" || txtNode.arg === "+")) {
        ok(n.props.padding === 0 && Number(n.props.width) >= 32, `Stepper ${txtNode.arg} padding=0 width>=32`);
      }
    }
    if (n.type === "Row") {
      const btnKids = n.children.filter((c) => c.type === "Button");
      if (n.props.justifyContent === FlexAlign.SpaceBetween) {
        const leftText = n.children.find((c) => c.type === "Text");
        if (leftText && n.children.length >= 2) {
          ok(leftText.props.layoutWeight === 1 && leftText.props.flexShrink === 1,
             `Index(${section}) SpaceBetween Text has layoutWeight=1 flexShrink=1: ${leftText.arg}`);
          for (const sib of n.children) {
            if (sib !== leftText && (sib.type === "Button" || sib.type === "Row" || sib.type === "Toggle" || sib.type === "Radio" || sib.type === "SymbolGlyph")) {
              ok(sib.props.flexShrink === 0, `Index(${section}) SpaceBetween right control has flexShrink=0`);
            }
          }
        }
      }
      if (btnKids.length >= 2 && btnKids.every((b) => b.props.layoutWeight === 1)) {
        ok(btnKids.length <= 5, `Index(${section}) segment row <= 5 buttons`);
        const gap = Number((n.arg && n.arg.space) || 0);
        for (const availW of [308, 260]) {
          const cellW = (availW - gap * (btnKids.length - 1)) / btnKids.length;
          for (const b of btnKids) {
            const minW = b.props.constraintSize && "minWidth" in b.props.constraintSize ? b.props.constraintSize.minWidth : 999;
            ok(minW <= 0, `Index(${section}) segment btn minWidth<=0`);
            const pad = hPadOf(b.props.padding);
            const tn = b.children.find((c) => c.type === "Text");
            const maxLines = Number((tn && tn.props.maxLines) || 1);
            if (tn && maxLines === 1) {
              ok(pad <= 8, `Index(${section}) 1-line segment pad<=8`);
              const fs = Number(tn.props.fontSize || 12);
              const need = estTextWidthVp(tn.arg, fs, 1.0);
              ok(need <= cellW - pad + 0.5,
                 `Index(${section}) @${availW}vp "${tn.arg}" need=${need.toFixed(1)} > inner=${(cellW - pad).toFixed(1)}`);
            }
          }
        }
      }
    }
  });
  ok(scrollOk, `Index(${section}) has Scroll`);
  if (section === "system_tools") {
    const pfUi1Targets = [
      ["软件更新", "在线检查、本地安装包校验与系统更新", "ota/SoftwareUpdatePage"],
      ["本地加密备份与恢复", "加密备份、恢复与外置存储迁移", "pages/LocalBackupPage"],
      ["eSIM 实体卡管理", "扫码写卡、双卡槽状态与号码管理", "euicc/EuiccManagerPage"]
    ];
    for (const [titleTxt, subTxt, expectedUrl] of pfUi1Targets) {
      let matchedBtn = null;
      walkNodes(treeRoot, (n) => {
        if (n.type === "Button" && typeof n.props.onClick === "function") {
          const texts = [];
          walkNodes(n, (c) => { if (c.type === "Text") texts.push(String(c.arg ?? "")); });
          if (texts.includes(titleTxt)) {
            ok(texts.includes(subTxt), `PF-UI1 ${titleTxt} subtitle matches`);
            matchedBtn = n;
          }
        }
      });
      ok(matchedBtn !== null, `PF-UI1 nav row present: ${titleTxt}`);
      globalThis.__routerPushed.length = 0;
      matchedBtn.props.onClick();
      ok(globalThis.__routerPushed.length === 1 && globalThis.__routerPushed[0] === expectedUrl,
         `PF-UI1 ${titleTxt} routes to ${expectedUrl}, got ${JSON.stringify(globalThis.__routerPushed)}`);
    }
    const origPush = globalThis.__mockRouter.pushUrl;
    globalThis.__mockRouter.pushUrl = () => { throw new Error("mock push err"); };
    try {
      let otaBtn = null;
      walkNodes(treeRoot, (n) => {
        if (n.type === "Button" && typeof n.props.onClick === "function") {
          const texts = [];
          walkNodes(n, (c) => { if (c.type === "Text") texts.push(String(c.arg ?? "")); });
          if (texts.includes("软件更新")) otaBtn = n;
        }
      });
      otaBtn.props.onClick();
      ok(v.__bannerIsError.get() === true && v.__bannerNote.get() === "打开软件更新页面失败",
         "PF-UI1 router failure shows safe Chinese toast");
    } finally {
      globalThis.__mockRouter.pushUrl = origPush;
    }
  }
  v.aboutToBeDeleted();
}

/* PowerDialog layout + close fallback */
resetTree();
globalThis.__routerLen = 1;
const pd = new PowerDialog(undefined, {});
pd.initialRender();
let closeBtn = null;
walkNodes(treeRoot, (n) => {
  if (n.type === "Button") {
    ok(n.viaChild && n.arg && n.arg.type === ButtonType.Normal, "PowerDialog Button Normal");
    if (n.children.some((c) => c.type === "Text" && c.arg === "关闭")) closeBtn = n;
  }
});
ok(closeBtn !== null, "PowerDialog has close button");
const sentBefore = sentData.length;
closeBtn.props.onClick();
ok(sentData.length === sentBefore + 1 && sentData[sentData.length - 1].action === "pop",
   "PowerDialog close falls back to requestHostBack when router len <= 1");
pd.aboutToBeDeleted();

/* QuickTile layout */
resetTree();
const qt = new QuickTile(undefined, {});
qt.initialRender();
walkNodes(treeRoot, (n) => {
  if (n.type === "Button") {
    ok(n.viaChild && n.arg && n.arg.type === ButtonType.Normal, "QuickTile Button Normal");
  }
  if (n.type === "Row") {
    const btnKids = n.children.filter((c) => c.type === "Button");
    if (btnKids.length >= 2 && btnKids.every((b) => b.props.layoutWeight === 1)) {
      ok(btnKids.length <= 5, `QuickTile row <= 5 buttons (got ${btnKids.length})`);
    }
  }
});
qt.aboutToBeDeleted();

console.log(`NODE_R8R7_PASS checks=${pass}`);
"""


def test_node_ui_and_back_nav() -> int:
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
    assert line.startswith("NODE_R8R7_PASS checks="), line
    return int(line.split("checks=")[1])


def test_settings_patcher_synthetic() -> int:
    mod = load_patcher_module()
    checks = 0

    # Build minimal valid RestoolV2 6.1.0.003 buffer
    total_sz = 0x5B0000
    buf = bytearray(total_sz)
    buf[: len(mod.RESTOOL_MAGIC)] = mod.RESTOOL_MAGIC
    struct.pack_into("<III", buf, 128, total_sz, mod.RESTOOL_EXPECTED_LKC_CNT, mod.RESTOOL_EXPECTED_DATA_OFF)
    buf[mod.RESTOOL_IDSS_OFF : mod.RESTOOL_IDSS_OFF + 4] = b"IDSS"
    buf[mod.RESTOOL_EXPECTED_DATA_OFF : mod.RESTOOL_EXPECTED_DATA_OFF + 4] = b"DATA"
    struct.pack_into(
        "<III", buf, mod.RESTOOL_CAR_RESCUE_REC_OFF,
        mod.RESTOOL_CAR_RESCUE_RID, mod.RESTOOL_CAR_RESCUE_REC_SZ, mod.RESTOOL_CAR_RESCUE_LOCALE_CNT,
    )
    repl_map = {cid: (loff, ob, nb) for _loc, cid, loff, ob, nb in mod.RESOURCES_INDEX_REPLACEMENTS}
    target_cids = sorted(repl_map.keys())
    filler_cids = [c for c in range(1, 64) if c not in repl_map][: mod.RESTOOL_CAR_RESCUE_LOCALE_CNT - len(target_cids)]
    all_cids = sorted(target_cids + filler_cids)
    dummy_off = 0x200000
    for idx, cid in enumerate(all_cids):
        if cid in repl_map:
            loff, ob, _nb = repl_map[cid]
            struct.pack_into("<II", buf, mod.RESTOOL_CAR_RESCUE_REC_OFF + 12 + idx * 8, cid, loff)
            struct.pack_into("<H", buf, loff, len(ob))
            buf[loff + 2 : loff + 2 + len(ob)] = ob
        else:
            struct.pack_into("<II", buf, mod.RESTOOL_CAR_RESCUE_REC_OFF + 12 + idx * 8, cid, dummy_off)
            struct.pack_into("<H", buf, dummy_off, 4)
            buf[dummy_off + 2 : dummy_off + 6] = b"test"
            dummy_off += 16
    assert len(all_cids) == mod.RESTOOL_CAR_RESCUE_LOCALE_CNT

    # Forward patch
    out1, rep1 = mod.patch_resources_index(bytes(buf), allow_idempotent=False)
    assert rep1["replaced_count"] == 5 and rep1["already_patched_count"] == 0
    assert len(out1) == len(buf)
    checks += 2

    # Second run without --allow-idempotent must fail closed
    try:
        mod.patch_resources_index(out1, allow_idempotent=False)
        raise AssertionError("Expected failure without allow_idempotent")
    except ValueError:
        checks += 1

    # Second run with --allow-idempotent is byte-identical
    out2, rep2 = mod.patch_resources_index(out1, allow_idempotent=True)
    assert out2 == out1 and rep2["replaced_count"] == 0 and rep2["already_patched_count"] == 5
    checks += 2

    # Corrupted length prefix must fail closed
    bad = bytearray(buf)
    struct.pack_into("<H", bad, 0x566D54, 13)
    try:
        mod.patch_resources_index(bytes(bad), allow_idempotent=True)
        raise AssertionError("Expected failure on bad u16 length")
    except ValueError:
        checks += 1

    # externalInfo.json forward + idempotent + missing active slot rejection
    ext_in = json.dumps({
        "externalInfos": [
            {"bundleName": "com.huawei.hmos.hwquickaccessmenu", "moduleName": "HwQuickAccessMenu_phone", "entryKey": ["fingerprint_key_shortcuts_settings"]},
            {"bundleName": "com.huawei.hmos.hwquickaccessmenu", "moduleName": "HwQuickAccessMenu_pad", "entryKey": ["fingerprint_key_shortcuts_settings"]},
            {"bundleName": "org.paeoniaos.device.services", "moduleName": "entry", "entryKey": ["car_rescue_assist_entry"]},
        ]
    }).encode("utf-8")
    ext1, er1 = mod.patch_external_info_json(ext_in, allow_idempotent=False)
    assert er1["before_count"] == 3 and er1["after_count"] == 1 and er1["removed_count"] == 2
    ext2, er2 = mod.patch_external_info_json(ext1, allow_idempotent=True)
    assert ext2 == ext1 and er2["removed_count"] == 0
    checks += 2

    # pageInfo.json forward + idempotent
    pg_in = json.dumps({
        "pageInfos": [
            {"entryKey": "fingerprint_key_shortcuts_settings", "parentKey": "quick_gestures", "isVisible": True},
            {"entryKey": "car_rescue_assist_entry", "parentKey": "system_and_updates", "isVisible": True},
        ]
    }).encode("utf-8")
    pg1, pr1 = mod.patch_page_info_json(pg_in, allow_idempotent=False)
    assert pr1["status"] == "hidden" and pr1["after_visible"] is False
    pg2, pr2 = mod.patch_page_info_json(pg1, allow_idempotent=True)
    assert pg2 == pg1 and pr2["status"] == "already_hidden"
    checks += 2
    return checks


def verify_built_artifacts(settings_hap: Path | None, uods_hap: Path | None) -> int:
    mod = load_patcher_module()
    defaults = mod.resolve_default_paths()
    checks = 0

    if uods_hap is not None:
        raw = uods_hap.read_bytes()
        mod.check_bin_home_zero(raw)
        with zipfile.ZipFile(uods_hap, "r") as zf:
            assert zf.testzip() is None
            names = set(zf.namelist())
            assert "resources/rawfile/searchConfig/searchPage.json" in names, "searchPage.json missing from built HAP"
            mj = json.loads(zf.read("module.json").decode("utf-8"))
            assert mj["app"]["versionCode"] == EXPECTED_VERSION_CODE
            assert mj["app"]["versionName"] == EXPECTED_VERSION_NAME
            assert mj["app"]["bundleName"] == "org.paeoniaos.device.services"
            for fn in ("ets/modules.abc", "resources.index"):
                zi = zf.getinfo(fn)
                fl, el = struct.unpack_from("<HH", raw, zi.header_offset + 26)
                assert zi.compress_type == 0 and (zi.header_offset + 30 + fl + el) % 4096 == 0
            for zi in zf.infolist():
                d = zf.read(zi.filename)
                assert OLD_BRAND_ZH.encode("utf-8") not in d, f"Old brand in {zi.filename}"
        vp = subprocess.run(
            [str(defaults["signer"]), "--verify-only", "--require-owner-id", "--in", str(uods_hap), "--cert-dir", str(defaults["cert_dir"])],
            capture_output=True, text=True, check=True,
        )
        vout = vp.stdout + vp.stderr
        assert "VERIFY_OK" in vout and f"owner_id={EXPECTED_UODS_OWNER_ID}" in vout, vout
        checks += 6

    if settings_hap is not None:
        raw = settings_hap.read_bytes()
        mod.check_bin_home_zero(raw)
        with zipfile.ZipFile(settings_hap, "r") as zf:
            assert zf.testzip() is None
            ext = json.loads(zf.read("resources/rawfile/searchConfig/externalInfo.json").decode("utf-8"))
            assert not any(it.get("bundleName") == "com.huawei.hmos.hwquickaccessmenu" for it in ext["externalInfos"])
            assert not any(it.get("bundleName") == "com.huawei.hmos.callaiservice" for it in ext["externalInfos"])
            assert len(ext["externalInfos"]) == 54
            pg = json.loads(zf.read("resources/rawfile/searchConfig/pageInfo.json").decode("utf-8"))
            sk = [it for it in pg["pageInfos"] if it.get("entryKey") == "fingerprint_key_shortcuts_settings"]
            assert len(sk) == 1 and sk[0]["isVisible"] is False
            car = [it for it in pg["pageInfos"] if it.get("entryKey") == "car_rescue_assist_entry"]
            assert len(car) == 1 and car[0]["isVisible"] is False
            for zi in zf.infolist():
                d = zf.read(zi.filename)
                assert OLD_BRAND_ZH.encode("utf-8") not in d, f"Old brand in Settings {zi.filename}"
                assert b"XRING" not in d, f"XRING in Settings {zi.filename}"
                if zi.filename == "ets/modules.abc":
                    fl, el = struct.unpack_from("<HH", raw, zi.header_offset + 26)
                    assert zi.compress_type == 0 and (zi.header_offset + 30 + fl + el) == 4096
                elif zi.filename == "resources.index" or (zi.filename.endswith(".so") and zi.compress_type == 0):
                    fl, el = struct.unpack_from("<HH", raw, zi.header_offset + 26)
                    assert (zi.header_offset + 30 + fl + el) % 4096 == 0
        vp = subprocess.run(
            [str(defaults["signer"]), "--verify-only", "--in", str(settings_hap), "--cert-dir", str(defaults["cert_dir"])],
            capture_output=True, text=True, check=True,
        )
        vout = vp.stdout + vp.stderr
        assert "VERIFY_OK" in vout and "cs_libs=4" in vout and f"owner_id={EXPECTED_SETTINGS_OWNER_ID}" in vout, vout
        checks += 6

    return checks


def main() -> int:
    ap = argparse.ArgumentParser(description="R8-r7 C-1 UI/Settings/SmartKey regression tests")
    ap.add_argument("--settings-hap", type=Path, default=None)
    ap.add_argument("--uods-hap", type=Path, default=None)
    args = ap.parse_args()

    c_static = test_static_contracts()
    c_node = test_node_ui_and_back_nav()
    c_synth = test_settings_patcher_synthetic()
    c_art = verify_built_artifacts(args.settings_hap, args.uods_hap)
    total = c_static + c_node + c_synth + c_art
    print(f"R8R7_UI_SETTINGS_SMARTKEY ALL_PASS total={total} static={c_static} node={c_node} synth={c_synth} artifact={c_art}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
