#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""R8-r10 Stage 3C regression suite: REQ-LANEF-010 (zero idle SA 66854 probe)
and remaining 3/4 native Settings slot closure + searchPage deep-link audit.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

APP_DIR = Path(__file__).resolve().parents[1]
ETS_DIR = APP_DIR / "app/hap/entry/src/main/ets"
SLOTS_JSON = APP_DIR / "configs/settings_external_slots_r4p10.json"
SEARCH_JSON = APP_DIR / "app/hap/entry/src/main/resources/rawfile/searchConfig/searchPage.json"
BANNED_OLD_TERM = "\u5353\u6613"

NODE_HARNESS = r'''
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { registerHooks } from "node:module";

const ETS_DIR = path.resolve(process.argv[2]);

const state = {
  params: {
    "persist.dijun.anco_native.enable": "0",
    "persist.dijun.anco_gms_overlay.mode": "off",
    "persist.dijun.anco_mitee_pay.enable": "0",
    "hmos_fusion_mgr.ctl.state": "false",
    "hmos_fusion_mgr.ctl.restart_device": "false",
    "persist.hmos_fusion_mgr.ctl.support_hmos": "true",
    "persist.hmos_fusion_mgr.ctl.privacyprotocol.enable": "false",
    "persist.hmos_fusion_mgr.ctl.privacyprotocol.status": "0",
  },
  fusionCalls: [],
  fusionRunningStatus: 1,
  fusionEnvState: 2,
  fusionGetRunningOverride: null,
  nativeStatusPayload: {
    ok: true,
    source: "direct",
    autoFreeze: true,
    nativeStatusState: "absent",
    freezerStatusState: "absent",
    gmsOverlayStatusState: "absent",
    nativeStatus: null,
    freezerStatus: null,
    gmsOverlayStatus: null,
  },
};

globalThis.__mockSysParam = {
  getSync(key, defVal = "") {
    return Object.prototype.hasOwnProperty.call(state.params, key) ? state.params[key] : defVal;
  },
  setSync(key, val) {
    state.params[key] = String(val);
  },
};

globalThis.__mockFusionNapi = {
  async getRunningStatus(osType) {
    state.fusionCalls.push({ fn: "getRunningStatus", osType });
    if (typeof state.fusionGetRunningOverride === "function") {
      return await state.fusionGetRunningOverride(osType);
    }
    return state.fusionRunningStatus;
  },
  async getEnvState(osType) {
    state.fusionCalls.push({ fn: "getEnvState", osType });
    return state.fusionEnvState;
  },
  async getPrivacyStatusV2(ver, protoType, srcType) {
    state.fusionCalls.push({ fn: "getPrivacyStatusV2", ver, protoType, srcType });
    return { protocolVersion: ver, operation: 0 };
  },
  async setPrivacyStatusV2(rec, srcType) {
    state.fusionCalls.push({ fn: "setPrivacyStatusV2", rec, srcType });
    state.params["persist.hmos_fusion_mgr.ctl.privacyprotocol.enable"] = "true";
    state.params["persist.hmos_fusion_mgr.ctl.privacyprotocol.status"] = "1";
    return 0;
  },
  async prepareEnvAsync(opt, cb) {
    state.fusionCalls.push({ fn: "prepareEnvAsync", opt });
    if (cb && typeof cb.notifyFusionEnvStateChange === "function") {
      cb.notifyFusionEnvStateChange(2);
    }
    return 0;
  },
  async startContainer(osType) {
    state.fusionCalls.push({ fn: "startContainer", osType });
    state.fusionRunningStatus = 0;
    return 0;
  },
  async stopContainer(osType, reason, isForce) {
    state.fusionCalls.push({ fn: "stopContainer", osType, reason, isForce });
    state.fusionRunningStatus = 1;
    return 0;
  },
};

globalThis.__mockNative = {
  getRomVersion() { return "HarmonyOS-NEXT-7.0-dijun-alpha"; },
  getLastError() { return ""; },
  getChargeLimit() { return 80; },
  getNormalBypassEnable() { return false; },
  getGameBypassEnable() { return false; },
  getGameBypassSocMin() { return 80; },
  getPpsUnlock() { return false; },
  getPowerCapW() { return 90; },
  getWirelessRevChg() { return false; },
  getHapticStrength() { return 80; },
  getAudioDax() { return 1; },
  getSpatialAudio() { return false; },
  getHeadTracking() { return false; },
  getUsbDacDirect() { return false; },
  getEdgeMistouch() { return 1; },
  getWetHandTouch() { return false; },
  getGloveMode() { return false; },
  getScreenProtector() { return false; },
  getPurityMask() { return 0; },
  getOfflineNlp() { return false; },
  getTorchLevel() { return 0; },
  getTorchMaxLevel() { return 255; },
  getTorchDualCctSupported() { return false; },
  getTorchCct() { return 50; },
  async ancoGetStatusAsync() {
    return JSON.stringify(state.nativeStatusPayload);
  },
  async ancoListApksAsync() {
    return JSON.stringify({ ok: true, dirAbsent: true, apps: [] });
  },
  async ancoControlAsync(action) {
    return JSON.stringify({ ok: true, code: 0, action, via: "mock_ctl", message: "ok" });
  },
};

globalThis.__mockFilePicker = {};
globalThis.__mockRouter = { pushUrl() {}, replaceUrl() {}, back() {} };
globalThis.__mockPasteboard = {
  MIMETYPE_TEXT_PLAIN: "text/plain",
  createData(mime, text) { return { mime, text }; },
  getSystemPasteboard() { return { async setData() {} }; },
};

/* Minimal ArkUI PU runtime stubs for headless page instantiation */
globalThis.ObservedPropertySimplePU = class {
  constructor(val) { this._v = val; }
  get() { return this._v; }
  set(v) { this._v = v; }
  purgeDependencyOnElmtId() {}
  aboutToBeDeleted() {}
};
globalThis.SubscriberManager = { Get() { return { delete() {} }; } };
globalThis.registerNamedRoute = () => {};
globalThis.ViewPU = class {
  constructor() { this._id = 1; }
  id__() { return this._id; }
  finalizeConstruction() {}
  updateDirtyElements() {}
  aboutToBeDeletedInternal() {}
};

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@ohos:") || specifier.startsWith("@app:")) {
      return { url: "mock://" + encodeURIComponent(specifier), shortCircuit: true };
    }
    if ((specifier.startsWith("./") || specifier.startsWith("../")) && !path.extname(specifier) && context.parentURL?.startsWith("file:")) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      const tsCand = path.resolve(parentDir, specifier + ".ts");
      if (fs.existsSync(tsCand)) {
        return { url: pathToFileURL(tsCand).href, shortCircuit: true };
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, _ctx, nextLoad) {
    if (!url.startsWith("mock://")) return nextLoad(url, _ctx);
    const spec = decodeURIComponent(url.slice("mock://".length));
    if (spec === "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockNative;" };
    }
    if (spec === "@ohos:systemParameterEnhance") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockSysParam;" };
    }
    if (spec === "@ohos:hmos_fusion_manager_napi") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockFusionNapi;" };
    }
    if (spec === "@ohos:file.picker") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockFilePicker;" };
    }
    if (spec === "@ohos:router") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockRouter;" };
    }
    if (spec === "@ohos:pasteboard") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockPasteboard;" };
    }
    return { format: "module", shortCircuit: true, source: "export default {};" };
  },
});

const ancoMod = await import(pathToFileURL(path.join(ETS_DIR, "model/AnCoBridge.ts")).href);
const ctrlMod = await import(pathToFileURL(path.join(ETS_DIR, "model/ControlBridge.ts")).href);
const secMod = await import(pathToFileURL(path.join(ETS_DIR, "model/SectionBus.ts")).href);
const idxMod = await import(pathToFileURL(path.join(ETS_DIR, "pages/Index.ts")).href);
const pageMod = await import(pathToFileURL(path.join(ETS_DIR, "pages/AnCoPlanBPage.ts")).href);

const br = new ancoMod.AnCoBridge();
const cb = new ctrlMod.ControlBridge();

/* Case 1: Disabled & idle -> 0 SA 66854 calls across direct bridge, ControlBridge, Index, and AnCoPlanBPage */
state.fusionCalls.length = 0;
const fsIdle = await br.getFusionRuntimeStateAsync();
assert.equal(state.fusionCalls.length, 0, "REQ-LANEF-010: idle getFusionRuntimeStateAsync MUST make 0 SA 66854 calls");
assert.equal(fsIdle.available, false);
assert.equal(fsIdle.probeSkippedIdle, true);
assert.equal(fsIdle.runningStatus, ancoMod.FUSION_CONTAINER_STOPPED);
assert.equal(fsIdle.containerStarted, false);
assert.equal(fsIdle.error, "");

const cbIdle = await cb.getFusionRuntimeStateAsync();
assert.equal(state.fusionCalls.length, 0, "REQ-LANEF-010: idle ControlBridge.getFusionRuntimeStateAsync MUST make 0 SA 66854 calls");
assert.equal(cbIdle.probeSkippedIdle, true);

const combIdle = await br.loadCombinedStatusAsync();
assert.equal(state.fusionCalls.length, 0, "REQ-LANEF-010: idle loadCombinedStatusAsync MUST make 0 SA 66854 calls");
assert.equal(combIdle.fusionState.probeSkippedIdle, true);
assert.equal(combIdle.containerEnabledParam, false);

/* Open Index page on hub, battery, and android_compat while disabled */
secMod.initSectionEntry("hub");
const idx = new idxMod.Index(undefined, {});
await new Promise((r) => setTimeout(r, 25));
secMod.navigateToSection("battery");
await new Promise((r) => setTimeout(r, 25));
secMod.navigateToSection("android_compat");
await new Promise((r) => setTimeout(r, 25));
assert.equal(state.fusionCalls.length, 0, "REQ-LANEF-010: opening Index & switching tabs while disabled MUST make 0 SA 66854 calls");
idx.aboutToBeDeleted();

/* Open AnCoPlanBPage while disabled and trigger manual refresh */
const ap = new pageMod.AnCoPlanBPage(undefined, {});
await new Promise((r) => setTimeout(r, 25));
ap.refreshStatusAsync();
await new Promise((r) => setTimeout(r, 25));
assert.equal(state.fusionCalls.length, 0, "REQ-LANEF-010: opening AnCoPlanBPage & refreshing while disabled MUST make 0 SA 66854 calls");
const idleHead = String(ap.__fusionHeadline.get() || "");
assert.ok(idleHead.startsWith("官方融合服务:"), `Expected prefix, got: ${idleHead}`);
assert.ok(idleHead.includes("未启用"), `Expected idle wording, got: ${idleHead}`);
assert.ok(!idleHead.includes("NAPI") && !idleHead.includes("SA 66854") && !idleHead.includes("\u00b7"), `Jargon/interpunct leak: ${idleHead}`);
ap.aboutToBeDeleted();

/* Case 2: Stopped nativeStatus JSON present while disabled -> STILL 0 SA 66854 calls */
state.nativeStatusPayload = {
  ok: true,
  source: "direct",
  autoFreeze: true,
  nativeStatusState: "ok",
  freezerStatusState: "ok",
  gmsOverlayStatusState: "absent",
  nativeStatus: {
    ok: true,
    action: "stop",
    err: "",
    running: false,
    container_alive: false,
    boot_completed: false,
    container_status: "stopped",
    isulad_running: false,
    ondemand_sa_quiescing: false,
    fusion_ctl_ret: 0,
    param_state: "false",
  },
  freezerStatus: { state: "DISABLED", container_enabled: false },
  gmsOverlayStatus: null,
};
state.fusionCalls.length = 0;
const combStopped = await br.loadCombinedStatusAsync();
assert.equal(state.fusionCalls.length, 0, "REQ-LANEF-010: stopped nativeStatus while disabled MUST make 0 SA 66854 calls");
assert.equal(combStopped.fusionState.probeSkippedIdle, true);

/* Case 3: Active triggers MUST probe SA 66854 */
/* 3a: persist.dijun.anco_native.enable=1 */
state.params["persist.dijun.anco_native.enable"] = "1";
state.fusionRunningStatus = 0;
state.fusionCalls.length = 0;
const combEn = await br.loadCombinedStatusAsync();
assert.ok(state.fusionCalls.some((c) => c.fn === "getRunningStatus"), "enable=1 MUST probe SA 66854");
assert.equal(combEn.fusionState.available, true);
assert.equal(combEn.fusionState.probeSkippedIdle, false);
assert.equal(combEn.fusionState.containerStarted, true);
state.params["persist.dijun.anco_native.enable"] = "0";

/* 3b: hmos_fusion_mgr.ctl.state=true even when enable=0 */
state.params["hmos_fusion_mgr.ctl.state"] = "true";
state.fusionCalls.length = 0;
const combCtl = await br.loadCombinedStatusAsync();
assert.ok(state.fusionCalls.some((c) => c.fn === "getRunningStatus"), "ctl.state=true MUST probe SA 66854");
assert.equal(combCtl.fusionState.available, true);
state.params["hmos_fusion_mgr.ctl.state"] = "false";

/* 3c: nativeStatus active & transition flags MUST probe SA 66854 */
for (const mut of [
  { running: true },
  { isulad_running: true },
  { broker_running: true },
  { ondemand_sa_quiescing: true },
  { param_prestart: "true" },
  { container_status: "starting" },
  { container_status: "stopping" },
]) {
  const saved = { ...state.nativeStatusPayload.nativeStatus };
  Object.assign(state.nativeStatusPayload.nativeStatus, mut);
  state.fusionCalls.length = 0;
  const stM = await br.loadCombinedStatusAsync();
  assert.ok(state.fusionCalls.some((c) => c.fn === "getRunningStatus"), `Active flag ${JSON.stringify(mut)} MUST probe SA 66854`);
  assert.equal(stM.fusionState.available, true);
  state.nativeStatusPayload.nativeStatus = saved;
}

/* 3d: explicit forceProbeFusionSa=true */
state.fusionCalls.length = 0;
const stForce = await br.loadCombinedStatusAsync({ forceProbeFusionSa: true });
assert.ok(state.fusionCalls.some((c) => c.fn === "getRunningStatus"), "forceProbeFusionSa=true MUST probe SA 66854");
assert.equal(stForce.fusionState.available, true);

/* 3e: confirmContainerStoppedAsync MUST probe SA 66854 and Fail-Closed on bad status */
state.fusionCalls.length = 0;
state.fusionGetRunningOverride = async () => 999;
const badStop = await br.confirmContainerStoppedAsync(1, 0);
assert.ok(state.fusionCalls.some((c) => c.fn === "getRunningStatus"), "confirmContainerStoppedAsync MUST probe SA 66854");
assert.equal(badStop.stopped, false, "confirmContainerStoppedAsync MUST Fail-Closed on invalid status 999");
state.fusionGetRunningOverride = null;

/* 3f (P1-4): Zero-IPC transitional/abnormal system params MUST probe SA 66854 across case variants
 * even when enable=0 AND even on fallback/catch paths when ctrlNative.ancoGetStatusAsync throws! */
const origAncoGetStatus = globalThis.__mockNative.ancoGetStatusAsync;
for (const [pkey, pval] of [
  ["hmos_fusion_mgr.ctl.prestart", "TRUE"],
  ["hmos_fusion_mgr.ctl.prestart", "1"],
  ["dijun.anco_native.active", "1"],
  ["dijun.anco_native.active", "Running"],
  ["dijun.anco_native.stop_failed", "1"],
  ["dijun.anco_native.stop_failed", "true"],
  ["virt_service.rgm_state.rgm_hmos", "running"],
  ["virt_service.rgm_state.rgm_hmos", "STARTING"],
  ["virt_service.rgm_state.rgm_hmos", "stopping"],
  ["hmos_fusion_mgr.ctl.state", "Running"],
]) {
  const prev = state.params[pkey];
  state.params[pkey] = pval;
  state.fusionCalls.length = 0;
  globalThis.__mockNative.ancoGetStatusAsync = async () => { throw new Error("native_status_unavailable"); };
  const stCatch = await br.loadCombinedStatusAsync();
  assert.ok(
    state.fusionCalls.some((c) => c.fn === "getRunningStatus"),
    `Fallback path MUST probe SA 66854 for ${pkey}=${pval}`
  );
  assert.equal(stCatch.fusionState.available, true);
  assert.equal(stCatch.fusionState.probeSkippedIdle, false);
  if (prev === undefined) delete state.params[pkey]; else state.params[pkey] = prev;
}
globalThis.__mockNative.ancoGetStatusAsync = origAncoGetStatus;

/* Idle exited rgm_state MUST keep 0 SA 66854 calls */
state.params["virt_service.rgm_state.rgm_hmos"] = "exited";
state.params["dijun.anco_native.active"] = "0";
state.params["dijun.anco_native.stop_failed"] = "0";
state.params["hmos_fusion_mgr.ctl.prestart"] = "false";
state.fusionCalls.length = 0;
const stExitedIdle = await br.loadCombinedStatusAsync();
assert.equal(state.fusionCalls.length, 0, "Idle exited rgm_state MUST make 0 SA 66854 calls");
assert.equal(stExitedIdle.fusionState.probeSkippedIdle, true);
delete state.params["virt_service.rgm_state.rgm_hmos"];
delete state.params["dijun.anco_native.active"];
delete state.params["dijun.anco_native.stop_failed"];
delete state.params["hmos_fusion_mgr.ctl.prestart"];

/* 3g (P1-4): nativeStatus present with !runningKnown, bootCompleted, frozen, containerPid > 0, or case-variant params */
for (const mut of [
  { running: "not_a_bool" },
  { running: false, container_alive: true },
  { boot_completed: true },
  { frozen: true },
  { container_pid: 8009 },
  { param_prestart: "1" },
  { param_state: "RUNNING" },
  { container_status: "orphan_running" },
]) {
  const saved = { ...state.nativeStatusPayload.nativeStatus };
  Object.assign(state.nativeStatusPayload.nativeStatus, mut);
  state.fusionCalls.length = 0;
  const stN = await br.loadCombinedStatusAsync();
  assert.ok(
    state.fusionCalls.some((c) => c.fn === "getRunningStatus"),
    `nativeStatus ${JSON.stringify(mut)} MUST probe SA 66854`
  );
  assert.equal(stN.fusionState.available, true);
  state.nativeStatusPayload.nativeStatus = saved;
}

/* 3h (P1-4): Unified privacyPersisted between buildIdleFusionRuntimeState() and verifyFusionPrivacyPersistedAsync() */
state.params["persist.hmos_fusion_mgr.ctl.privacyprotocol.enable"] = "true";
state.params["persist.hmos_fusion_mgr.ctl.privacyprotocol.status"] = "2";
state.fusionCalls.length = 0;
const fsPriv2 = await br.getFusionRuntimeStateAsync();
assert.equal(state.fusionCalls.length, 0, "Idle privacyPersisted check MUST make 0 SA 66854 calls");
assert.equal(fsPriv2.privacyPersisted, true, "Idle privacyPersisted MUST match verifyFusionPrivacyPersistedAsync for non-zero status '2'");
state.params["persist.hmos_fusion_mgr.ctl.privacyprotocol.status"] = "0";
const fsPriv0 = await br.getFusionRuntimeStateAsync();
assert.equal(fsPriv0.privacyPersisted, false);
state.params["persist.hmos_fusion_mgr.ctl.privacyprotocol.enable"] = "false";

/* 3i (P1-4): Non-zero restart_phase / paused rgm_state AND all-sysparam-throwing fallback MUST probe SA 66854 */
for (const [pkey, pval] of [
  ["dijun.anco_native.restart_phase", "7"],
  ["dijun.anco_native.restart_phase", "2"],
  ["virt_service.rgm_state.rgm_hmos", "paused"],
  ["virt_service.rgm_state.rgm_hmos", "frozen"],
]) {
  state.params[pkey] = pval;
  state.fusionCalls.length = 0;
  const stExtra = await br.loadCombinedStatusAsync();
  assert.ok(state.fusionCalls.some((c) => c.fn === "getRunningStatus"), `${pkey}=${pval} MUST probe SA 66854`);
  assert.equal(stExtra.fusionState.probeSkippedIdle, false);
  delete state.params[pkey];
}
state.params["dijun.anco_native.restart_phase"] = "0";
state.fusionCalls.length = 0;
const stRp0 = await br.loadCombinedStatusAsync();
assert.equal(state.fusionCalls.length, 0, "restart_phase=0 idle MUST make 0 SA 66854 calls");
assert.equal(stRp0.fusionState.probeSkippedIdle, true);
delete state.params["dijun.anco_native.restart_phase"];

const origGetSync = globalThis.__mockSysParam.getSync;
const origAncoGet2 = globalThis.__mockNative.ancoGetStatusAsync;
globalThis.__mockSysParam.getSync = () => { throw new Error("sysparam_service_down"); };
globalThis.__mockNative.ancoGetStatusAsync = async () => { throw new Error("native_status_unavailable"); };
state.fusionRunningStatus = 0;
state.fusionCalls.length = 0;
const stAllDown = await br.loadCombinedStatusAsync();
globalThis.__mockSysParam.getSync = origGetSync;
globalThis.__mockNative.ancoGetStatusAsync = origAncoGet2;
assert.ok(state.fusionCalls.some((c) => c.fn === "getRunningStatus"), "Unavailable sysparam + unavailable nativeStatus MUST Fail-Closed probe SA 66854");
assert.equal(stAllDown.fusionState.probeSkippedIdle, false);
assert.equal(stAllDown.fusionState.containerStarted, true);
state.fusionRunningStatus = 1;

console.log("REQ_LANEF_010_NODE_MATRIX=PASS");
'''


class TestR8R10Stage3CReqLaneF010AndSlots(unittest.TestCase):
    def test_01_req_lanef010_zero_idle_sa66854_probe_and_active_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="t_r8r10_3c_f010_") as td:
            mjs = Path(td) / "run_req_lanef010.mjs"
            mjs.write_text(NODE_HARNESS, encoding="utf-8")
            r = subprocess.run(
                ["node", str(mjs), str(ETS_DIR)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"Node harness failed:\n{r.stdout}\n{r.stderr}")
            self.assertIn("REQ_LANEF_010_NODE_MATRIX=PASS", r.stdout)

    def test_02_settings_external_slots_schema_1_4_bytecode_audit(self) -> None:
        raw = SLOTS_JSON.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", raw)
        self.assertNotIn("\u30fb", raw)
        self.assertNotIn(BANNED_OLD_TERM, raw)
        doc = json.loads(raw)
        self.assertEqual(doc["schema_version"], "2.0")
        self.assertEqual(doc["bundleName"], "org.paeoniaos.device.services")
        self.assertTrue(doc["car_rescue_assist_entry_hidden"])
        audit = doc["settings_hap_audit"]
        self.assertEqual(audit["total_uiextension_modules_scanned"], 138)
        self.assertEqual(audit["external_info_entries"], 54)
        self.assertEqual(audit["page_info_entries"], 301)
        self.assertEqual(audit["wired_native_slots"], 7)
        self.assertEqual(audit["retained_hub_slots_with_search_deeplink"], 0)
        self.assertTrue(audit["car_rescue_assist_entry_hidden"])
        self.assertTrue(audit["settings_hap_signature_and_4k_align_intact"])
        self.assertFalse(audit["external_menu_manager_dynamic_parent_injection"])

        dec = doc["decoupled_section_abilities"]
        self.assertEqual(set(dec.keys()), {
            "display_color", "battery", "audio_haptics", "touch_assist",
            "privacy_purify", "android_compat", "system_tools",
        })
        by_sec = {s["section"]: s for s in doc["sections"]}
        self.assertEqual(set(by_sec.keys()), {
            "display_color", "battery", "audio_haptics", "touch_assist",
            "privacy_purify", "android_compat", "system_tools",
        })
        expected_keys = {
            "display_color": "forced_landscape",
            "battery": "system_ai_models",
            "audio_haptics": "virtual_touchpad_entry",
            "touch_assist": "accessibility_text_call",
            "privacy_purify": "emergency_rescue_reminder_entry",
            "android_compat": "eid_detail_entry",
            "system_tools": "multi_screen_collaboration_entry",
        }
        for sec_id, exp_ek in expected_keys.items():
            s = by_sec[sec_id]
            self.assertEqual(s["status"], "wired_dedicated_slot")
            self.assertEqual(s["active_entry_key"], exp_ek)
            self.assertTrue(s["search_deeplink_enabled"])

    def test_03_search_page_enriched_aliases_and_hygiene(self) -> None:
        raw = SEARCH_JSON.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", raw)
        self.assertNotIn("\u30fb", raw)
        self.assertNotIn(BANNED_OLD_TERM, raw)
        doc = json.loads(raw)
        by_param = {p["params"]: p for p in doc["searchPages"]}
        self.assertIn("多屏同色", by_param["display_color"]["searchItems"][0]["alias"])
        self.assertIn("CIE 2015", by_param["display_color"]["searchItems"][0]["alias"])
        self.assertIn("电池", by_param["battery"]["searchItems"][0]["alias"])
        self.assertIn("50W", by_param["battery"]["searchItems"][0]["alias"])
        self.assertIn("声音", by_param["audio_haptics"]["searchItems"][0]["alias"])
        self.assertIn("音效", by_param["audio_haptics"]["searchItems"][0]["alias"])
        self.assertIn("零Root", by_param["android_compat"]["searchItems"][0]["alias"])
        self.assertIn("指纹支付", by_param["android_compat"]["searchItems"][0]["alias"])
        self.assertEqual(by_param["touch_assist"]["entryKey"], "accessibility_text_call")


if __name__ == "__main__":
    unittest.main(verbosity=2)
