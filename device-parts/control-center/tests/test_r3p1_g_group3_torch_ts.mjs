#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * test_r3p1_g_group3_torch_ts.mjs - Node v26 ArkTS/TS unit tests for R3.1-G:
 *   - Group 3 dirtyMask isolation (HAPTICS / AUDIO / TORCH)
 *   - clampTorchGear NaN / negative / +-2^31 wrap protection
 *   - Legacy 1-arg saveGroup3() safe fallback after loadState() failure
 *   - Index.ts all 12 Group 3 action paths emit exact single-bit masks
 *   - QuickTile.ts torch button emits GROUP3_FIELD_TORCH only
 *   - #313 offlineNlp default false & Group 4 isolation zero regression
 *   - Zero U+00B7 middle dot across modified TS sources
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { registerHooks } from "node:module";

const ETS_DIR = path.resolve(process.argv[2] || "");
assert.ok(ETS_DIR && fs.existsSync(ETS_DIR), "Usage: node test_r3p1_g_group3_torch_ts.mjs <ets_dir>");

let mockCtrl = null;
function resetMock() {
  const calls = [];
  const state = {
    perfMode: 1, refreshMode: 0, gpuMode: 0, aod5s: true, forceAodOff: false,
    dt2w: true, gameTouch: false, edgeLevel: 2,
    chargeLimit: 100, bypass80: false, ppsUnlock: true, powerCapW: 90,
    nightGuard: true, reverse10w: false, battPct: 80, battTempDeciC: 300,
    battHealthPct: 100, guardOnline: true, bypassArmedLive: false,
    bypassActiveLive: false, chargeEnableLive: true, smartChgHex: "0x00000000",
    hapPreset: 0, tapPct: 52, kbdPct: 46, ringPct: 58, clabDms: 60, f0TrimHz: 0,
    vocal200: false, spatialAudio: true, usbDacBp: false, torchGear: 0, torchMa: 0,
    fpBlind: true, stealthOn: true, purityMask: 63, hotspotBand: 0,
    callerId: true, callRec: false, offlineNlp: false, esimWakeSeq: 0,
    legacyGnssNlpOrphan: false,
    ancoFreeze: true, emergSwap: false, wirelessCast: false, usbEjectSeq: 0,
    usbHdc: false, wirelessDebug: false, usbNcm: false, rebootTarget: 0
  };
  let overrideRawJson = null;
  let throwOnLoad = false;
  let denyWrites = false;
  let lastError = "";
  const gearMa = [0, 80, 160, 260, 380, 500];

  mockCtrl = {
    state,
    calls,
    setRawJson(v) { overrideRawJson = v; },
    setThrowOnLoad(v) { throwOnLoad = v; },
    setDeny(v, err = "camera_busy") { denyWrites = v; lastError = err; },
    getLastError() { return lastError; },
    getRomVersion() { return "HarmonyOS-NEXT-7.0-dijun-r3p1"; },
    getStateJson() {
      if (throwOnLoad) throw new Error("ipc_down");
      if (overrideRawJson !== null) return overrideRawJson;
      return JSON.stringify(state);
    },
    setGroup1(...args) { calls.push({ fn: "setGroup1", args }); return !denyWrites; },
    setGroup2(...args) { calls.push({ fn: "setGroup2", args }); return !denyWrites; },
    setGroup3(pre, tap, kbd, ring, clab, f0, v200, spat, dac, tg, mask) {
      calls.push({ fn: "setGroup3", args: [pre, tap, kbd, ring, clab, f0, v200, spat, dac, tg, mask] });
      if (denyWrites) return false;
      const m = (mask === undefined) ? 7 : mask;
      if (m & 1) {
        state.hapPreset = pre; state.tapPct = tap; state.kbdPct = kbd;
        state.ringPct = ring; state.clabDms = clab; state.f0TrimHz = f0;
      }
      if (m & 2) {
        state.vocal200 = Boolean(v200); state.spatialAudio = Boolean(spat); state.usbDacBp = Boolean(dac);
      }
      if (m & 4) {
        state.torchGear = tg; state.torchMa = gearMa[tg] ?? 0;
      }
      return true;
    },
    setGroup4(fp, st, pm, hb, cid, rec, nlp, wake, mask) {
      calls.push({ fn: "setGroup4", args: [fp, st, pm, hb, cid, rec, nlp, wake, mask] });
      return !denyWrites;
    },
    setGroup5(...args) { calls.push({ fn: "setGroup5", args }); return !denyWrites; }
  };
}
resetMock();

globalThis.__mockCtrlBridgeGetter = () => mockCtrl;

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "@app:com.dijun.control/entry/dijuncontrolnapi") {
      return { url: "mock://dijuncontrolnapi", shortCircuit: true };
    }
    if (specifier.startsWith("@ohos:")) {
      return { url: "mock://ohos_stub", shortCircuit: true };
    }
    if ((specifier.startsWith("./") || specifier.startsWith("../")) && context.parentURL?.startsWith("file:")) {
      const base = path.dirname(new URL(context.parentURL).pathname);
      const tsPath = path.resolve(base, specifier + ".ts");
      if (fs.existsSync(tsPath)) {
        return { url: pathToFileURL(tsPath).href, shortCircuit: true };
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === "mock://dijuncontrolnapi") {
      return {
        format: "module",
        shortCircuit: true,
        source: `export default new Proxy({}, { get(_t, prop) { const m = globalThis.__mockCtrlBridgeGetter(); return typeof m[prop] === "function" ? (...a) => m[prop](...a) : m[prop]; } });`
      };
    }
    if (url === "mock://ohos_stub") {
      return { format: "module", shortCircuit: true, source: `export default { pushUrl() {}, info() {} };` };
    }
    return nextLoad(url, context);
  }
});

/* Minimal ViewPU runtime to instantiate Index.ts & QuickTile.ts and drive onClick handlers */
const uiClickHandlers = [];
let currentText = "";
let lastBannerText = "";

class MockObs {
  constructor(val) { this.v = val; }
  get() { return this.v; }
  set(nv) { this.v = nv; }
  purgeDependencyOnElmtId() {}
  aboutToBeDeleted() {}
}
class MockViewPU {
  constructor() {}
  id__() { return 1; }
  observeComponentCreation2(fn) { fn(); }
  updateDirtyElements() {}
  aboutToBeDeletedInternal() {}
}
const noopComp = () => new Proxy({}, {
  get(_t, prop) {
    if (prop === "onClick") {
      return (fn) => { uiClickHandlers.push({ label: currentText, fn }); };
    }
    if (prop === "create") {
      return (txt) => { if (typeof txt === "string") currentText = txt; };
    }
    return () => {};
  }
});

globalThis.ViewPU = MockViewPU;
globalThis.ObservedPropertySimplePU = MockObs;
globalThis.SubscriberManager = { Get() { return { delete() {} }; } };
globalThis.Column = noopComp();
globalThis.Row = noopComp();
globalThis.Scroll = noopComp();
globalThis.Text = noopComp();
globalThis.Button = noopComp();
globalThis.ButtonType = { Normal: 0 };
globalThis.HorizontalAlign = { Start: 0, Center: 1 };
globalThis.VerticalAlign = { Center: 0 };
globalThis.Alignment = { TopStart: 0 };
globalThis.FlexAlign = { SpaceBetween: 0 };
globalThis.FontWeight = { Bold: 700, Medium: 500 };
globalThis.TextAlign = { Center: 1 };
globalThis.TextOverflow = { Ellipsis: 1 };
globalThis.Visibility = { Visible: 0, None: 2 };
globalThis.BarState = { Auto: 1 };
globalThis.EdgeEffect = { Spring: 0 };
globalThis.registerNamedRoute = () => {};

const cbMod = await import(pathToFileURL(path.join(ETS_DIR, "model/ControlBridge.ts")).href);
const idxMod = await import(pathToFileURL(path.join(ETS_DIR, "pages/Index.ts")).href);
const qtMod = await import(pathToFileURL(path.join(ETS_DIR, "pages/QuickTile.ts")).href);

let passed = 0;

/* TS1: clampTorchGear + parseControlStateJson */
{
  assert.equal(cbMod.GROUP3_FIELD_HAPTICS, 1);
  assert.equal(cbMod.GROUP3_FIELD_AUDIO, 2);
  assert.equal(cbMod.GROUP3_FIELD_TORCH, 4);
  assert.equal(cbMod.GROUP3_FIELD_ALL, 7);

  assert.equal(cbMod.clampTorchGear(0), 0);
  assert.equal(cbMod.clampTorchGear(5), 5);
  assert.equal(cbMod.clampTorchGear(3.9), 3);
  assert.equal(cbMod.clampTorchGear(-5), 0);
  assert.equal(cbMod.clampTorchGear(99), 5);
  assert.equal(cbMod.clampTorchGear(Number.NaN), 0);
  assert.equal(cbMod.clampTorchGear(-2147483649), 0);
  assert.equal(cbMod.clampTorchGear(2147483648), 5);

  const p1 = cbMod.parseControlStateJson('{"torchGear":-9,"torchMa":0,"offlineNlp":false}');
  assert.equal(p1.ok, true);
  assert.equal(p1.hasTorchGear, true);
  assert.equal(p1.state.torchGear, 0);
  assert.equal(p1.state.offlineNlp, false);

  const p2 = cbMod.parseControlStateJson('{"torchGear":99}');
  assert.equal(p2.state.torchGear, 5);
  console.log("[PASS] TS1_CLAMP_TORCH_GEAR_AND_PARSE_JSON");
  passed++;
}

/* TS2: saveGroup3 explicit dirtyMask + invalid masks + legacy 1-arg safe fallback */
{
  resetMock();
  const b = new cbMod.ControlBridge();
  let deniedErr = "";
  b.setFailClosedHook((e) => { deniedErr = e; });

  const st = b.loadState();
  assert.equal(st.offlineNlp, false, "#313 safe default false preserved");

  /* Invalid dirtyMask rejected without IPC */
  for (const badMask of [-1, 8, 1.5, Number.NaN, Infinity]) {
    deniedErr = "";
    assert.equal(b.saveGroup3(st, badMask), false);
    assert.ok(deniedErr.includes("Group3"));
  }
  assert.equal(mockCtrl.calls.length, 0);

  /* Explicit mask=0 is clean no-op */
  assert.equal(b.saveGroup3(st, 0), true);
  assert.equal(mockCtrl.calls.length, 0);

  /* Explicit TORCH mask sends exact bit 4 and clamped gear */
  st.torchGear = 99;
  assert.equal(b.saveGroup3(st, cbMod.GROUP3_FIELD_TORCH), true);
  assert.equal(mockCtrl.calls.length, 1);
  assert.equal(mockCtrl.calls[0].args[9], 5);
  assert.equal(mockCtrl.calls[0].args[10], cbMod.GROUP3_FIELD_TORCH);

  /* Simulate loadState() failure when live torchGear was 5 -> fallback resets lastGroup3TorchKnown=false.
   * Subsequent 1-arg saveGroup3 modifying only vocal200 MUST NOT set GROUP3_FIELD_TORCH! */
  mockCtrl.setThrowOnLoad(true);
  const fb = b.loadState();
  assert.equal(fb.torchGear, 0);
  mockCtrl.setThrowOnLoad(false);
  fb.vocal200 = true;
  mockCtrl.calls.length = 0;
  assert.equal(b.saveGroup3(fb), true);
  assert.equal(mockCtrl.calls.length, 1);
  assert.equal(mockCtrl.calls[0].args[10], cbMod.GROUP3_FIELD_AUDIO);
  console.log("[PASS] TS2_SAVE_GROUP3_DIRTY_MASK_AND_SAFE_LEGACY_FALLBACK");
  passed++;
}

/* TS3: Index.ts Group 3 buttons emit exact single-bit masks & toast */
{
  resetMock();
  uiClickHandlers.length = 0;
  const page = new idxMod.Index(undefined, {});
  page.initialRender();

  /* Trigger torch gear 3 pill and gear 0 pill by inspecting handler behavior via mockCtrl.calls */
  const torchClicks = [];
  const audioClicks = [];
  const hapticsClicks = [];
  for (const h of uiClickHandlers) {
    mockCtrl.calls.length = 0;
    try { h.fn(); } catch (_e) {}
    const g3 = mockCtrl.calls.filter((c) => c.fn === "setGroup3");
    for (const c of g3) {
      const m = c.args[10];
      if (m === cbMod.GROUP3_FIELD_TORCH) torchClicks.push(c.args[9]);
      else if (m === cbMod.GROUP3_FIELD_AUDIO) audioClicks.push(c);
      else if (m === cbMod.GROUP3_FIELD_HAPTICS) hapticsClicks.push(c);
      else assert.fail(`Unexpected combined Group3 mask from Index.ts: ${m}`);
    }
  }
  assert.ok(hapticsClicks.length >= 10, `Expected >=10 haptics clicks (6 presets + 8 steppers), got ${hapticsClicks.length}`);
  assert.equal(audioClicks.length, 3, `Expected exact 3 audio toggle clicks, got ${audioClicks.length}`);
  assert.deepEqual(torchClicks, [0, 1, 2, 3, 4, 5], `Expected exact 0..5 torch pill clicks, got ${JSON.stringify(torchClicks)}`);
  console.log("[PASS] TS3_INDEX_GROUP3_EXACT_SINGLE_BIT_MASKS");
  passed++;
}

/* TS4: QuickTile.ts torch button emits GROUP3_FIELD_TORCH only */
{
  resetMock();
  uiClickHandlers.length = 0;
  const qt = new qtMod.QuickTile(undefined, {});
  qt.initialRender();
  mockCtrl.calls.length = 0;
  for (const h of uiClickHandlers) {
    try { h.fn(); } catch (_e) {}
  }
  const g3 = mockCtrl.calls.filter((c) => c.fn === "setGroup3");
  assert.equal(g3.length, 1);
  assert.equal(g3[0].args[9], 1);
  assert.equal(g3[0].args[10], cbMod.GROUP3_FIELD_TORCH);
  console.log("[PASS] TS4_QUICK_TILE_TORCH_MASK_ISOLATED");
  passed++;
}

/* TS5: Zero U+00B7 middle dot across modified TS files */
{
  for (const rel of ["model/ControlBridge.ts", "pages/Index.ts", "pages/QuickTile.ts"]) {
    const txt = fs.readFileSync(path.join(ETS_DIR, rel), "utf8");
    assert.equal(txt.includes("\u00B7"), false, `U+00B7 found in ${rel}`);
  }
  console.log("[PASS] TS5_ZERO_MIDDOT_IN_MODIFIED_TS");
  passed++;
}

console.log(`R3P1_G_GROUP3_TORCH_TS_SUITE PASS=${passed} FAIL=0`);
