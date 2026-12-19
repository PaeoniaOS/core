// SPDX-License-Identifier: Apache-2.0
// Cold-runnable Node v26+ unit & adversarial test suite for ControlBridge.ts and Index.ts
// Post-R3 GNSS/NLP nlp_privacy.conf linkage (#290 closure).
//
// Usage: node test_post_r3_nlp_privacy_ts.mjs <path-to-ets-root>

import assert from "node:assert/strict";
import fs from "node:fs";
import module from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

const etsRootArg = process.argv[2];
const etsRoot = path.resolve(
  etsRootArg || path.join(path.dirname(new URL(import.meta.url).pathname), "../app/hap/entry/src/main/ets")
);

/* ==================== Virtual Native Backend (Tracks per-file inode & calls) ==================== */
const vfs = {
  files: new Map(), // name -> { ino, content }
  nextIno: 100,
  calls: [],
  denyWrites: false,
  lastError: "",
  rawStateOverride: null, // string | Error | null
  writeFile(name, content) {
    const prev = this.files.get(name);
    const ino = ++this.nextIno;
    this.files.set(name, { ino, content, prevIno: prev ? prev.ino : 0 });
    return ino;
  },
  reset() {
    this.files.clear();
    this.nextIno = 100;
    this.calls = [];
    this.denyWrites = false;
    this.lastError = "";
    this.rawStateOverride = null;
  }
};

function parseKvU32(text, key, def) {
  if (!text) return def;
  for (const ln of text.split("\n")) {
    const t = ln.trim();
    if (t.startsWith(key + "=")) {
      const n = Number.parseInt(t.slice(key.length + 1), 10);
      if (!Number.isNaN(n)) return n;
    }
  }
  return def;
}

const mockNative = {
  getLastError() { return vfs.lastError; },
  getRomVersion() { return "HarmonyOS-NEXT-7.0-dijun-r3"; },
  getStateJson() {
    if (vfs.rawStateOverride instanceof Error) throw vfs.rawStateOverride;
    if (typeof vfs.rawStateOverride === "string") return vfs.rawStateOverride;
    const fp = vfs.files.get("fp_mode.conf")?.content || "";
    const st = vfs.files.get("stealth_policy.conf")?.content || "";
    const pr = vfs.files.get("privacy_state.conf")?.content || "";
    const hs = vfs.files.get("hotspot_policy.conf")?.content || "";
    const ca = vfs.files.get("call_assist.conf")?.content || "";
    const eu = vfs.files.get("euicc_trigger.conf")?.content || "";
    const nlp = vfs.files.get("nlp_privacy.conf")?.content || "";
    const keys = [
      "hiview_telemetry", "oaid_zero_lock", "security_guard_cloud",
      "install_cloud_scan", "browser_url_check", "ad_bidding_sink"
    ];
    let pm = 0;
    for (let i = 0; i < 6; ++i) {
      if (parseKvU32(pr, keys[i], 1) !== 0) pm |= (1 << i);
    }
    const nlpParsed = globalThis.__tsParseNlp ? globalThis.__tsParseNlp(nlp) : { found: false, offlinePrivacyMode: false };
    return JSON.stringify({
      perfMode: 1, refreshMode: 0, gpuMode: 0,
      aod5s: true, forceAodOff: false, dt2w: true, gameTouch: false, edgeLevel: 2,
      chargeLimit: 100, bypass80: false, ppsUnlock: true, powerCapW: 90,
      nightGuard: true, reverse10w: false, battPct: 80, battTempDeciC: 285,
      battHealthPct: 99, guardOnline: true, bypassArmedLive: false,
      bypassActiveLive: false, chargeEnableLive: true, smartChgHex: "0x00500010",
      hapPreset: 0, tapPct: 52, kbdPct: 46, ringPct: 58, clabDms: 60, f0TrimHz: 0,
      vocal200: false, spatialAudio: true, usbDacBp: false, torchGear: 0, torchMa: 0,
      fpBlind: parseKvU32(fp, "blind_unlock", 1) !== 0,
      stealthOn: parseKvU32(st, "dual_stealth_on", 1) !== 0,
      purityMask: pm,
      hotspotBand: parseKvU32(hs, "hotspot_band", 0),
      callerId: parseKvU32(ca, "offline_caller_id", 1) !== 0,
      callRec: parseKvU32(ca, "silent_call_rec", 0) !== 0,
      offlineNlp: Boolean(nlpParsed.found && nlpParsed.offlinePrivacyMode),
      esimWakeSeq: parseKvU32(eu, "esim_wake_seq", 0),
      legacyGnssNlpOrphan: vfs.files.has("gnss_nlp.conf"),
      ancoFreeze: true, emergSwap: false, wirelessCast: false, usbEjectSeq: 0,
      usbHdc: false, wirelessDebug: false, usbNcm: false, rebootTarget: 0
    });
  },
  setGroup1() { return true; },
  setGroup2() { return true; },
  setGroup3() { return true; },
  setGroup4(fp, st, pm, hb, cid, rec, nlp, wake, dirtyMask) {
    vfs.calls.push({ fp, st, pm, hb, cid, rec, nlp, wake, dirtyMask, argc: arguments.length });
    if (vfs.denyWrites) {
      vfs.lastError = "模拟 Fail-Closed 拒绝 (-13)";
      return false;
    }
    const mask = (dirtyMask === undefined) ? 0x7F : dirtyMask;
    if (typeof mask !== "number" || (mask & ~0x7F) !== 0 || (mask | 0) !== mask) {
      vfs.lastError = "无效的 Group4 字段掩码 (EINVAL)";
      return false;
    }
    if (wake && (mask & (1 << 6)) === 0) {
      vfs.lastError = "wake_esim 缺少 ESIM_WAKE";
      return false;
    }
    if (mask & (1 << 0)) vfs.writeFile("fp_mode.conf", `blind_unlock=${fp ? 1 : 0}\n`);
    if (mask & (1 << 1)) vfs.writeFile("stealth_policy.conf", `dual_stealth_on=${st ? 1 : 0}\n`);
    if (mask & (1 << 2)) {
      const keys = [
        "hiview_telemetry", "oaid_zero_lock", "security_guard_cloud",
        "install_cloud_scan", "browser_url_check", "ad_bidding_sink"
      ];
      vfs.writeFile("privacy_state.conf", keys.map((k, i) => `${k}=${(pm & (1 << i)) ? 1 : 0}`).join("\n") + "\n");
    }
    if (mask & (1 << 3)) vfs.writeFile("hotspot_policy.conf", `hotspot_band=${hb}\n`);
    if (mask & (1 << 4)) vfs.writeFile("call_assist.conf", `offline_caller_id=${cid ? 1 : 0}\nsilent_call_rec=${rec ? 1 : 0}\n`);
    if (mask & (1 << 5)) {
      const v = nlp ? 1 : 0;
      vfs.writeFile("nlp_privacy.conf",
        `# Pure Offline Location Privacy Mode (managed by DijunControl)\noffline_privacy_mode=${v}\npure_offline_mode=${v}\n`);
      // Simulate dijun_ctrl_agent cleaning regular orphan gnss_nlp.conf
      if (vfs.files.has("gnss_nlp.conf")) vfs.files.delete("gnss_nlp.conf");
    }
    if (mask & (1 << 6)) {
      const prev = parseKvU32(vfs.files.get("euicc_trigger.conf")?.content || "", "esim_wake_seq", 0);
      vfs.writeFile("euicc_trigger.conf", `esim_wake_seq=${wake ? prev + 1 : prev}\n`);
    }
    vfs.lastError = "";
    return true;
  },
  setGroup5() { return true; },
  armRebootTarget() { return true; },
  installPackage() { return "OK"; }
};
globalThis.__DIJUN_MOCK_NATIVE = mockNative;

/* Register synchronous loader hooks to stub OHOS virtual imports & resolve extensionless TS */
module.registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "@app:com.dijun.control/entry/dijuncontrolnapi") {
      return { url: "virtual:dijuncontrolnapi", shortCircuit: true };
    }
    if (specifier.startsWith("@ohos:") || specifier.startsWith("@ohos.")) {
      return { url: "virtual:ohos-stub", shortCircuit: true };
    }
    if ((specifier.startsWith("./") || specifier.startsWith("../")) && !path.extname(specifier)) {
      const parentDir = path.dirname(new URL(context.parentURL).pathname);
      const tsPath = path.resolve(parentDir, specifier + ".ts");
      if (fs.existsSync(tsPath)) {
        return { url: pathToFileURL(tsPath).href, shortCircuit: true };
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === "virtual:dijuncontrolnapi") {
      return { format: "module", source: "export default globalThis.__DIJUN_MOCK_NATIVE;", shortCircuit: true };
    }
    if (url === "virtual:ohos-stub") {
      return { format: "module", source: "export default { pushUrl(){}, back(){} };", shortCircuit: true };
    }
    return nextLoad(url, context);
  }
});

/* Minimal reactive ArkUI ViewPU runtime to execute real Index.ts end-to-end */
let currentRenderFn = null;
const allElements = [];
const stack = [];
function pushNode(kind, text = "") {
  const node = { kind, text, onClick: null, children: [], attrs: {} };
  if (stack.length > 0) stack[stack.length - 1].children.push(node);
  allElements.push(node);
  stack.push(node);
  return node;
}
function curNode() { return stack[stack.length - 1]; }
function mkComp(kind) {
  return new Proxy({}, {
    get(_t, prop) {
      if (prop === "create" || prop === "createWithChild" || prop === "createWithLabel") {
        return (arg) => pushNode(kind, typeof arg === "string" ? arg : "");
      }
      if (prop === "pop") return () => stack.pop();
      if (prop === "onClick") return (fn) => { if (curNode()) curNode().onClick = fn; };
      return () => {};
    }
  });
}
globalThis.ObservedPropertySimplePU = class {
  constructor(v) { this.v = v; this.deps = new Set(); }
  get() { if (currentRenderFn) this.deps.add(currentRenderFn); return this.v; }
  set(nv) { this.v = nv; }
  purgeDependencyOnElmtId() {}
  aboutToBeDeleted() { this.deps.clear(); }
};
globalThis.SubscriberManager = { Get: () => ({ delete() {} }) };
globalThis.ViewPU = class {
  id__() { return 1; }
  aboutToBeDeletedInternal() {}
  updateDirtyElements() {}
  observeComponentCreation2(fn) {
    const prev = currentRenderFn;
    currentRenderFn = fn;
    fn();
    currentRenderFn = prev;
  }
};
globalThis.Column = mkComp("Column");
globalThis.Row = mkComp("Row");
globalThis.Scroll = mkComp("Scroll");
globalThis.Text = mkComp("Text");
globalThis.Button = mkComp("Button");
globalThis.ButtonType = { Normal: 1, Capsule: 0 };
globalThis.HorizontalAlign = { Start: 0, Center: 1, End: 2 };
globalThis.VerticalAlign = { Top: 0, Center: 1, Bottom: 2 };
globalThis.Alignment = { TopStart: 0 };
globalThis.FlexAlign = { SpaceBetween: 1, Start: 0, Center: 2 };
globalThis.FontWeight = { Normal: 400, Medium: 500, Bold: 700 };
globalThis.TextAlign = { Start: 0, Center: 1, End: 2 };
globalThis.TextOverflow = { Ellipsis: 1 };
globalThis.Visibility = { Visible: 0, None: 2 };
globalThis.BarState = { Auto: 1, Off: 0 };
globalThis.EdgeEffect = { Spring: 0 };
globalThis.registerNamedRoute = () => {};

const cbMod = await import(pathToFileURL(path.join(etsRoot, "model/ControlBridge.ts")).href);
const {
  ControlBridge,
  defaultControlState,
  parseControlStateJson,
  parseNlpPrivacyConfText,
  computeGroup4DirtyMask,
  GROUP4_FIELD_FP_BLIND,
  GROUP4_FIELD_STEALTH,
  GROUP4_FIELD_PURITY,
  GROUP4_FIELD_HOTSPOT,
  GROUP4_FIELD_CALL_ASSIST,
  GROUP4_FIELD_NLP_PRIVACY,
  GROUP4_FIELD_ESIM_WAKE,
  GROUP4_FIELD_ALL
} = cbMod;
globalThis.__tsParseNlp = parseNlpPrivacyConfText;

let passed = 0;
function runTest(name, fn) {
  vfs.reset();
  allElements.length = 0;
  stack.length = 0;
  fn();
  passed++;
  console.log(`[PASS] ${name}`);
}

/* 1. Safe default 0 (false) */
runTest("TS1_DEFAULT_STATE_SAFE_FALSE", () => {
  const d = defaultControlState();
  assert.equal(d.offlineNlp, false, "defaultControlState().offlineNlp MUST be false");
  assert.equal(d.legacyGnssNlpOrphan, false);
  assert.equal(d.purityMask, 63, "6 telemetry switches remain independent default all-on");
  assert.equal(GROUP4_FIELD_ALL, 0x7F);
});

/* 2. parseControlStateJson malformed/edge inputs */
runTest("TS2_PARSE_STATE_JSON_MALFORMED_SAFE_DEFAULT", () => {
  for (const bad of ["", "not-json", "{bad", "[]", "null", "123", "\"str\"", "true"]) {
    const r = parseControlStateJson(bad);
    assert.equal(r.ok, false, `bad json should set ok=false: ${bad}`);
    assert.equal(r.hasOfflineNlp, false);
    assert.equal(r.state.offlineNlp, false);
  }
  const rEmpty = parseControlStateJson("{}");
  assert.equal(rEmpty.ok, true);
  assert.equal(rEmpty.hasOfflineNlp, false);
  assert.equal(rEmpty.state.offlineNlp, false);

  for (const wrongType of ['{"offlineNlp":1}', '{"offlineNlp":"true"}', '{"offlineNlp":null}', '{"offlineNlp":{}}']) {
    const r = parseControlStateJson(wrongType);
    assert.equal(r.hasOfflineNlp, false);
    assert.equal(r.state.offlineNlp, false);
  }
  const rTrue = parseControlStateJson('{"offlineNlp":true,"legacyGnssNlpOrphan":true,"purityMask":255,"hotspotBand":-5}');
  assert.equal(rTrue.ok, true);
  assert.equal(rTrue.hasOfflineNlp, true);
  assert.equal(rTrue.state.offlineNlp, true);
  assert.equal(rTrue.state.legacyGnssNlpOrphan, true);
  assert.equal(rTrue.state.purityMask, 63);
  assert.equal(rTrue.state.hotspotBand, 0, "negative hotspotBand clamped to 0");
  assert.equal(parseControlStateJson('{"hotspotBand":99}').state.hotspotBand, 2);
  assert.equal(parseControlStateJson('{"hotspotBand":-2147483649}').state.hotspotBand, 0);
  assert.equal(parseControlStateJson('{"hotspotBand":2147483648}').state.hotspotBand, 2);
});

/* 3. parseNlpPrivacyConfText 1:1 parity with C / #265 */
runTest("TS3_PARSE_NLP_PRIVACY_CONF_MATRIX", () => {
  const r2Stock = [
    "# Pure Offline Location Privacy Mode Master Switch",
    "# When offline_privacy_mode=1:",
    "offline_privacy_mode=0",
    "pure_offline_mode=0",
    ""
  ].join("\n");
  assert.deepEqual(parseNlpPrivacyConfText(r2Stock), { found: true, offlinePrivacyMode: false });
  assert.deepEqual(parseNlpPrivacyConfText(""), { found: false, offlinePrivacyMode: false });
  assert.deepEqual(parseNlpPrivacyConfText("# When offline_privacy_mode=1:\n; pure_offline_mode=1\n"),
    { found: false, offlinePrivacyMode: false });
  assert.deepEqual(parseNlpPrivacyConfText("\uFEFFoffline_privacy_mode=1\r\n"),
    { found: true, offlinePrivacyMode: true });
  assert.deepEqual(parseNlpPrivacyConfText("\u00EF\u00BB\u00BFoffline_privacy_mode=1\n"),
    { found: false, offlinePrivacyMode: false }, "R2 mojibake ï»¿ MUST NOT be stripped as BOM");
  assert.deepEqual(parseNlpPrivacyConfText("# h\n\uFEFFoffline_privacy_mode=1\n"),
    { found: false, offlinePrivacyMode: false });
  assert.deepEqual(parseNlpPrivacyConfText("  \toffline_privacy_mode = TrUe # cmt\r\n"),
    { found: true, offlinePrivacyMode: true });
  assert.deepEqual(parseNlpPrivacyConfText("offline_privacy_mode=1\noffline_privacy_mode=false\n"),
    { found: true, offlinePrivacyMode: false });
  assert.deepEqual(parseNlpPrivacyConfText("offline_privacy_mode=1\npure_offline_mode=0\n"),
    { found: true, offlinePrivacyMode: true });
  assert.deepEqual(parseNlpPrivacyConfText("offline_privacy_mode=0\npure_offline_mode=1\n"),
    { found: true, offlinePrivacyMode: true });
  assert.deepEqual(parseNlpPrivacyConfText("offline_privacy_mode=0#tight;semi\n"),
    { found: true, offlinePrivacyMode: false });
  assert.deepEqual(parseNlpPrivacyConfText("offline_privacy_mode=1\0bad\n"),
    { found: false, offlinePrivacyMode: false });
  assert.deepEqual(parseNlpPrivacyConfText("#cmt\0offline_privacy_mode=1\n"),
    { found: false, offlinePrivacyMode: false });

  for (const bad of [
    "offline_nlp_on=1\n", "OFFLINE_PRIVACY_MODE=1\n", "offline_privacy_mode=2\n",
    "offline_privacy_mode=-1\n", "offline_privacy_mode=01\n", "offline_privacy_mode=10\n",
    "offline_privacy_mode=yes\n", "offline_privacy_mode=1x\n", "offline_privacy_mode=\"1\"\n",
    "offline_privacy_mode=1 0\n", "offline_privacy_mode=\n", "=1\n",
    "offline_privacy_mode=1\roffline_privacy_mode=0\n"
  ]) {
    assert.deepEqual(parseNlpPrivacyConfText(bad), { found: false, offlinePrivacyMode: false }, bad);
  }

  // Exact UTF-8 byte line boundary (255 ok, 256 dropped, multibyte CJK crossing 255 dropped)
  const pfx = "offline_privacy_mode=1 #";
  assert.deepEqual(parseNlpPrivacyConfText(pfx + "a".repeat(255 - pfx.length) + "\n"),
    { found: true, offlinePrivacyMode: true });
  assert.deepEqual(parseNlpPrivacyConfText(pfx + "a".repeat(256 - pfx.length) + "\n"),
    { found: false, offlinePrivacyMode: false });
  assert.deepEqual(parseNlpPrivacyConfText(pfx + "中".repeat(80) + "\n"),
    { found: false, offlinePrivacyMode: false }, "UTF-8 264B line MUST be discarded");

  // 64 KiB boundary
  const kv = "offline_privacy_mode=1";
  const line64 = "#" + "a".repeat(62) + "\n";
  const padNeed = 65536 - kv.length;
  const fullLines = Math.floor(padNeed / 64);
  const rem = padNeed - fullLines * 64;
  const remLine = "#" + "b".repeat(rem - 2) + "\n";
  const exact64k = line64.repeat(fullLines) + remLine + kv;
  assert.equal(Buffer.byteLength(exact64k, "utf8"), 65536);
  assert.deepEqual(parseNlpPrivacyConfText(exact64k), { found: true, offlinePrivacyMode: true });
  assert.deepEqual(parseNlpPrivacyConfText(exact64k + "0"), { found: false, offlinePrivacyMode: false });
});

/* 4. computeGroup4DirtyMask & saveGroup4 2-arg / 3-arg non-destructive behavior */
runTest("TS4_SAVE_GROUP4_DIRTY_MASK_AND_LEGACY_2ARG", () => {
  const b = new ControlBridge();
  const denied = [];
  b.setFailClosedHook((m) => denied.push(m));

  // Orphan gnss_nlp.conf=1 present, nlp_privacy.conf absent
  vfs.writeFile("gnss_nlp.conf", "offline_nlp_on=1\nbaro_altitude_assist=1\n");
  const s0 = b.loadState();
  assert.equal(s0.offlineNlp, false, "Orphan gnss_nlp.conf=1 must load as false");
  assert.equal(s0.legacyGnssNlpOrphan, true);

  // External tool enables nlp_privacy.conf=1 behind UI's back
  const extIno = vfs.writeFile("nlp_privacy.conf", "# external\noffline_privacy_mode=1\npure_offline_mode=1\n");

  // Legacy 2-arg save changing only fpBlind MUST NOT touch nlp_privacy.conf or privacy_state.conf
  const s1 = { ...s0, fpBlind: !s0.fpBlind };
  assert.equal(b.saveGroup4(s1, false), true);
  assert.equal(vfs.calls.length, 1);
  assert.equal(vfs.calls[0].dirtyMask, GROUP4_FIELD_FP_BLIND);
  assert.equal(vfs.files.get("nlp_privacy.conf").ino, extIno, "external nlp_privacy.conf untouched");
  assert.equal(vfs.files.has("privacy_state.conf"), false, "privacy_state.conf untouched");

  // Identical state 2-arg save -> NOOP (0 IPC)
  assert.equal(b.saveGroup4(s1, false), true);
  assert.equal(vfs.calls.length, 1);

  // Invalid explicit masks -> Fail-Closed
  for (const badMask of [-1, 0x80, 0x100, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "32", null]) {
    assert.equal(b.saveGroup4(s1, false, badMask), false, `mask=${String(badMask)} must fail`);
  }
  assert.equal(b.saveGroup4(null, false, GROUP4_FIELD_FP_BLIND), false);
  assert.equal(vfs.calls.length, 1, "No IPC emitted for invalid masks");
  assert.ok(denied.length >= 9);

  // Explicit mask=0 with wakeEsim=false -> NOOP
  assert.equal(b.saveGroup4(s1, false, 0), true);
  assert.equal(vfs.calls.length, 1);

  // Explicit mask=0 with wakeEsim=true -> adds ESIM_WAKE only
  assert.equal(b.saveGroup4(s1, true, 0), true);
  assert.equal(vfs.calls.length, 2);
  assert.equal(vfs.calls[1].dirtyMask, GROUP4_FIELD_ESIM_WAKE);
  assert.equal(vfs.files.get("nlp_privacy.conf").ino, extIno);

  // When getStateJson fails / omits offlineNlp, legacy 2-arg save must NEVER set NLP_PRIVACY bit
  const b2 = new ControlBridge();
  vfs.rawStateOverride = "{}";
  const sFail = { ...defaultControlState(), fpBlind: false, offlineNlp: true };
  assert.equal(b2.saveGroup4(sFail, false), true);
  assert.equal(vfs.calls[vfs.calls.length - 1].dirtyMask, GROUP4_FIELD_FP_BLIND);
  assert.equal(vfs.files.get("nlp_privacy.conf").ino, extIno);

  const b3 = new ControlBridge();
  vfs.rawStateOverride = new Error("ipc down");
  assert.equal(b3.saveGroup4({ ...defaultControlState(), stealthOn: false, offlineNlp: true }, false), true);
  assert.equal(vfs.calls[vfs.calls.length - 1].dirtyMask, GROUP4_FIELD_STEALTH);
  assert.equal(vfs.files.get("nlp_privacy.conf").ino, extIno);

  // Regression: prior valid loadState(offlineNlp=true) followed by failed loadState (bad JSON or throw)
  // MUST reset snapshot & clear lastGroup4NlpKnown so 2-arg saveGroup4 NEVER clobbers nlp_privacy.conf=1!
  vfs.rawStateOverride = null;
  const b4 = new ControlBridge();
  const prevOk = b4.loadState();
  assert.equal(prevOk.offlineNlp, true);
  vfs.rawStateOverride = "{corrupt";
  const afterCorrupt = b4.loadState();
  assert.equal(afterCorrupt.offlineNlp, false);
  afterCorrupt.fpBlind = !afterCorrupt.fpBlind;
  assert.equal(b4.saveGroup4(afterCorrupt, false), true);
  assert.equal(vfs.calls[vfs.calls.length - 1].dirtyMask & GROUP4_FIELD_NLP_PRIVACY, 0,
    "corrupt loadState after valid loadState MUST NOT emit NLP_PRIVACY bit");
  assert.equal(vfs.files.get("nlp_privacy.conf").ino, extIno);

  // Same when loadState throws AND IPC transiently recovers before 2-arg saveGroup4
  vfs.rawStateOverride = null;
  const b5 = new ControlBridge();
  assert.equal(b5.loadState().offlineNlp, true);
  vfs.rawStateOverride = new Error("transient read failure");
  const afterThrow = b5.loadState();
  afterThrow.fpBlind = !afterThrow.fpBlind;
  vfs.rawStateOverride = null;
  assert.equal(b5.saveGroup4(afterThrow, false), true);
  assert.equal(vfs.calls[vfs.calls.length - 1].dirtyMask & GROUP4_FIELD_NLP_PRIVACY, 0,
    "throwing loadState + IPC recovery MUST NOT clobber nlp_privacy.conf=1");
  assert.equal(vfs.files.get("nlp_privacy.conf").ino, extIno);

  // Explicit saveGroup4 clamps negative/huge hotspotBand BEFORE passing to N-API (prevents ToUint32(-5) -> 2)
  assert.equal(b5.saveGroup4({ ...afterThrow, hotspotBand: -5 }, false, GROUP4_FIELD_HOTSPOT), true);
  assert.equal(vfs.calls[vfs.calls.length - 1].hb, 0, "negative hotspotBand clamped to 0 before NAPI");
  assert.equal(b5.saveGroup4({ ...afterThrow, hotspotBand: -2147483649 }, false, GROUP4_FIELD_HOTSPOT), true);
  assert.equal(vfs.calls[vfs.calls.length - 1].hb, 0, "int32 underflow hotspotBand clamped to 0");
  assert.equal(b5.saveGroup4({ ...afterThrow, hotspotBand: 2147483648 }, false, GROUP4_FIELD_HOTSPOT), true);
  assert.equal(vfs.calls[vfs.calls.length - 1].hb, 2, "int32 overflow hotspotBand clamped to 2");

  // Recovery loadState restores normal 2-arg toggling
  const recSt = b5.loadState();
  assert.equal(recSt.offlineNlp, true);
  assert.equal(b5.saveGroup4({ ...recSt, offlineNlp: false }, false), true);
  assert.equal(vfs.calls[vfs.calls.length - 1].dirtyMask, GROUP4_FIELD_NLP_PRIVACY);
  assert.equal(vfs.calls[vfs.calls.length - 1].nlp, 0);

  // computeGroup4DirtyMask bit coverage
  const d0 = defaultControlState();
  assert.equal(computeGroup4DirtyMask(d0, { ...d0, purityMask: 0x15 }, false), GROUP4_FIELD_PURITY);
  assert.equal(computeGroup4DirtyMask(d0, { ...d0, hotspotBand: 2 }, false), GROUP4_FIELD_HOTSPOT);
  assert.equal(computeGroup4DirtyMask({ ...d0, hotspotBand: 2 }, { ...d0, hotspotBand: 99 }, false), 0,
    "R2 hotspotBand clamped to [0,2] matches C bridge");
  assert.equal(computeGroup4DirtyMask({ ...d0, hotspotBand: 0 }, { ...d0, hotspotBand: -5 }, false), 0);
  assert.equal(computeGroup4DirtyMask({ ...d0, hotspotBand: 0 }, { ...d0, hotspotBand: -2147483649 }, false), 0);
  assert.equal(computeGroup4DirtyMask({ ...d0, hotspotBand: 2 }, { ...d0, hotspotBand: 2147483648 }, false), 0);
  assert.equal(computeGroup4DirtyMask({ ...d0, hotspotBand: 0 }, { ...d0, hotspotBand: Number.NaN }, false), 0);
  assert.equal(computeGroup4DirtyMask({ ...d0, hotspotBand: 2 }, { ...d0, hotspotBand: Number.POSITIVE_INFINITY }, false), 0);
  assert.equal(computeGroup4DirtyMask({ ...d0, hotspotBand: 0 }, { ...d0, hotspotBand: Number.NEGATIVE_INFINITY }, false), 0);
  assert.equal(computeGroup4DirtyMask(d0, { ...d0, callRec: true }, false), GROUP4_FIELD_CALL_ASSIST);
  assert.equal(computeGroup4DirtyMask(d0, { ...d0, offlineNlp: true }, false), GROUP4_FIELD_NLP_PRIVACY);
  assert.equal(computeGroup4DirtyMask(d0, d0, true), GROUP4_FIELD_ESIM_WAKE);
});

/* 5. Real Index.ts ArkUI Group 4 end-to-end tests */
const { Index } = await import(pathToFileURL(path.join(etsRoot, "pages/Index.ts")).href);

function collectTexts(node) {
  const out = [];
  if (node.kind === "Text" && node.text) out.push(node.text);
  for (const ch of node.children) out.push(...collectTexts(ch));
  return out;
}

function findToggleByTitle(titleSubstr) {
  for (const n of allElements) {
    if (n.kind === "Row" && n.children.length === 2 &&
        n.children[0].kind === "Column" && n.children[1].kind === "Button") {
      const texts = collectTexts(n.children[0]);
      if (texts.some((t) => t.includes(titleSubstr))) {
        return { row: n, texts, btn: n.children[1], btnTexts: collectTexts(n.children[1]) };
      }
    }
  }
  return null;
}

function findButtonByText(substr) {
  for (const n of allElements) {
    if (n.kind === "Button" && typeof n.onClick === "function") {
      const texts = collectTexts(n);
      if (texts.some((t) => t.includes(substr))) return n;
    }
  }
  return null;
}

runTest("TS5_INDEX_UI_ORPHAN_ISOLATION_AND_REACTIVE_TOGGLE", () => {
  // Seed legacy orphan gnss_nlp.conf=1 & custom privacy_state.conf=0x15; NO nlp_privacy.conf yet
  vfs.writeFile("gnss_nlp.conf", "offline_nlp_on=1\nbaro_altitude_assist=1\n");
  const privIno0 = vfs.writeFile("privacy_state.conf",
    "hiview_telemetry=1\noaid_zero_lock=0\nsecurity_guard_cloud=1\ninstall_cloud_scan=0\nbrowser_url_check=1\nad_bidding_sink=0\n");

  const page = new Index(undefined, {});
  page.initialRender();

  const nlpRow = findToggleByTitle("纯离线定位隐私模式");
  assert.ok(nlpRow, "Index.ts must render '纯离线定位隐私模式'");
  assert.equal(nlpRow.btnTexts[0], "已关闭", "MUST show 已关闭 even with legacy gnss_nlp.conf=1");
  assert.ok(nlpRow.texts.some((t) => t.includes("已忽略旧版残留 gnss_nlp.conf")),
    "Subtitle must warn about ignored legacy orphan gnss_nlp.conf");
  assert.ok(page.__legacyGnssNlpOrphan.deps.size > 0,
    "Subtitle observeComponentCreation2 must subscribe reactively to __legacyGnssNlpOrphan");
  assert.equal(vfs.files.has("nlp_privacy.conf"), false);

  // External process writes nlp_privacy.conf=1 while page is open (UI still shows false!)
  const nlpInoExt = vfs.writeFile("nlp_privacy.conf", "# external\noffline_privacy_mode=1\npure_offline_mode=1\n");

  // Click EVERY unrelated Group 4 control (fpBlind, stealth, 6 purity, 3 hotspot, callerId, callRec, eSIM)
  const unrelatedTitles = [
    "3D 超声波息屏极速盲解",
    "金融与政务运行环境无痕加固",
    "系统诊断云上传静默",
    "广告追踪标识归零锁",
    "云端风险扫描静默",
    "应用安装云查验静默",
    "网址与输入法云同步静默",
    "开屏与竞价推荐净化",
    "离线来电归属地与黄页防骚扰识别",
    "硬件级双向无提示音通话内录就绪"
  ];
  for (const title of unrelatedTitles) {
    const r = findToggleByTitle(title);
    assert.ok(r, `Missing toggle ${title}`);
    r.btn.onClick();
  }
  for (const hb of ["5GHz 高兼容", "6GHz 极速频段", "无线桥接中继"]) {
    const btn = findButtonByText(hb);
    assert.ok(btn, `Missing hotspot pill ${hb}`);
    btn.onClick();
  }
  const esimBtn = findButtonByText("按需唤醒数字移动卡写号管理");
  assert.ok(esimBtn, "Missing eSIM wake button");
  esimBtn.onClick();

  assert.equal(vfs.calls.length, 14, "Expected exactly 14 Group4 single-field IPC calls");
  for (const c of vfs.calls) {
    assert.equal(c.dirtyMask & GROUP4_FIELD_NLP_PRIVACY, 0,
      `Unrelated Group4 tap MUST NOT set NLP_PRIVACY bit (got mask=${c.dirtyMask})`);
  }
  assert.equal(vfs.files.get("nlp_privacy.conf").ino, nlpInoExt,
    "External nlp_privacy.conf inode 100% preserved across all 14 unrelated Group4 clicks!");
  // refreshFromNative also synced UI observable to external value true!
  assert.equal(page.__offlineNlp.get(), true);
  // When external nlp_privacy.conf=1 coexists with legacy regular gnss_nlp.conf, subtitle reflects active offline mode
  allElements.length = 0;
  stack.length = 0;
  page.initialRender();
  const nlpRowActiveOrphan = findToggleByTitle("纯离线定位隐私模式");
  assert.ok(nlpRowActiveOrphan.texts.some((t) => t.includes("当前仅本地定位")),
    "Active offlineNlp=true + orphan subtitle must not claim online allowed");

  // Record current privacy_state.conf inode before toggling NLP
  const privInoBeforeNlp = vfs.files.get("privacy_state.conf").ino;
  assert.notEqual(privInoBeforeNlp, privIno0); // was updated by 6 purity taps
  const privContentBeforeNlp = vfs.files.get("privacy_state.conf").content;

  // Now tap NLP toggle (true -> false): writes ONLY nlp_privacy.conf=0/0 and clears orphan!
  nlpRow.btn.onClick();
  const lastCall = vfs.calls[vfs.calls.length - 1];
  assert.equal(lastCall.dirtyMask, GROUP4_FIELD_NLP_PRIVACY);
  assert.equal(lastCall.nlp, 0);
  assert.equal(vfs.files.get("privacy_state.conf").ino, privInoBeforeNlp,
    "NLP toggle MUST NOT touch privacy_state.conf!");
  assert.equal(vfs.files.get("privacy_state.conf").content, privContentBeforeNlp);
  assert.equal(vfs.files.has("gnss_nlp.conf"), false, "Regular orphan cleaned after explicit NLP write");
  assert.equal(page.__offlineNlp.get(), false);
  assert.equal(page.__legacyGnssNlpOrphan.get(), false);
  assert.ok(page.__bannerNote.get().includes("已恢复在线定位与 QEPO"));

  // Re-render verifies subtitle switched cleanly away from orphan warning
  allElements.length = 0;
  stack.length = 0;
  page.initialRender();
  const nlpRow2 = findToggleByTitle("纯离线定位隐私模式");
  assert.equal(nlpRow2.btnTexts[0], "已关闭");
  assert.ok(nlpRow2.texts.some((t) => t.includes("默认关闭以放行在线定位与 QEPO")));
  assert.ok(!nlpRow2.texts.some((t) => t.includes("gnss_nlp.conf")));

  // Tap Fail-Closed denial does not advance state or baseline
  vfs.denyWrites = true;
  nlpRow2.btn.onClick();
  assert.equal(page.__offlineNlp.get(), false);
  assert.ok(page.__bannerNote.get().includes("操作已拒绝 (Fail-Closed)"));

  // Tap again when allowed -> enables pure offline mode (1/1)
  vfs.denyWrites = false;
  nlpRow2.btn.onClick();
  assert.equal(page.__offlineNlp.get(), true);
  assert.ok(vfs.files.get("nlp_privacy.conf").content.includes("offline_privacy_mode=1\npure_offline_mode=1\n"));
  assert.ok(page.__bannerNote.get().includes("已拦截在线定位与 QEPO"));
});

/* 6. Hygiene: zero U+00B7 middle dots in ControlBridge.ts & Index.ts */
runTest("TS6_ZERO_MIDDOT_IN_MODIFIED_TS", () => {
  for (const rel of ["model/ControlBridge.ts", "pages/Index.ts"]) {
    const content = fs.readFileSync(path.join(etsRoot, rel), "utf8");
    assert.equal(content.includes("\u00B7"), false, `${rel} contains forbidden U+00B7`);
  }
});

console.log(`POST_R3_NLP_PRIVACY_TS_SUITE PASS=${passed} FAIL=0`);
