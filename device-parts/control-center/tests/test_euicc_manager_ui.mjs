#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * test_euicc_manager_ui.mjs - Comprehensive offline unit & ViewPU integration tests
 * for Wave O3-B EuiccManagerUIExtension (bsp/dijun-control-app/).
 *
 * Covers:
 *   1. Strict LPA:1$ activation code parser, anti-injection, nickname UTF-8 63B, ICCID, EID mask.
 *   2. Physical eUICC card model hints (9eSIM / ESTKme / 5ber / SGP.23 / generic) & NVM metrics.
 *   3. Exhaustive friendly Chinese error catalog (zero raw numeric codes, zero middots, all C/IPC/
 *      ES9+/ES10c/BPP/POSIX/HTTP/SW1-SW2/ScanKit codes mapped).
 *   4. Mock libeuiccnapi E2E controller flows: empty card, multi-profile dual-slot, ScanKit fallback,
 *      manual paste, confirmation code modal + 4-stage progress, enable/disable/switch with anti-drop
 *      confirmation, rename validation, delete active-block + red confirm modal, download interrupted,
 *      NVM insufficient pre-flight & card reject, IPC disconnect / malformed reply / NAPI absent.
 *   5. ViewPU UI rendering harness: dark/light reactivity, balanced ViewStack, zero leaf .pop(),
 *      zero fake theme hexes, IME-safe TextInput, reactive 16-slot profile list.
 *   6. Static hygiene & manifest parity: zero launcher icon, zero middots/legacy aliases,
 *      euiccnapi.d.ts <-> euicc_napi.c 4-symbol parity, EUICC_SYMBOL <-> id_defined.json.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import module from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const CTRL_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BSP_ROOT = path.resolve(CTRL_ROOT, "../..");
const HAP_ROOT = path.join(CTRL_ROOT, "app/hap");
const ETS_DIR = path.join(HAP_ROOT, "entry/src/main/ets");
const ID_DEFINED_PATH = path.join(process.env.HOME || "", ".cache/cadence-ohos-sdk/command-line-tools/sdk/default/openharmony/toolchains/id_defined.json");

/* ================= Mock OHOS & NAPI Runtime ================= */
const mockRuntime = {
  euiccNative: null,
  scanResult: { throwCode: 1000500001 },
  pasteText: "",
  copiedText: "",
  routerBackCalls: 0,
  namedRoutes: {}
};

module.registerHooks({
  resolve(spec, ctx, next) {
    if (spec === "@app:org.paeoniaos.device.services/entry/euiccnapi") return { shortCircuit: true, url: "mock://euiccnapi" };
    if (spec === "@hms:core.scan.scanBarcode") return { shortCircuit: true, url: "mock://scanBarcode" };
    if (spec.startsWith("@ohos:")) return { shortCircuit: true, url: "mock://" + spec.slice(6) };
    if ((spec.startsWith("./") || spec.startsWith("../")) && !/\.(ts|js|mjs)$/.test(spec) && ctx.parentURL?.startsWith("file://")) {
      const cand = path.resolve(path.dirname(fileURLToPath(ctx.parentURL)), spec + ".ts");
      if (fs.existsSync(cand)) return { shortCircuit: true, url: pathToFileURL(cand).href };
    }
    return next(spec, ctx);
  },
  load(url, _ctx, next) {
    if (url === "mock://euiccnapi") {
      return {
        shortCircuit: true,
        format: "module",
        source: "export default new Proxy({}, { get(_t, k) { const o = globalThis.__mockEuiccRt.euiccNative; return o ? o[k] : undefined; } });"
      };
    }
    if (url === "mock://scanBarcode") {
      return {
        shortCircuit: true,
        format: "module",
        source: `export default {
          async startScanForResult() {
            const sr = globalThis.__mockEuiccRt.scanResult;
            if (sr.throwCode !== undefined) { const e = new Error("scan"); e.code = sr.throwCode; throw e; }
            return sr.result;
          }
        };`
      };
    }
    if (url === "mock://pasteboard") {
      return {
        shortCircuit: true,
        format: "module",
        source: `export default {
          MIMETYPE_TEXT_PLAIN: "text/plain",
          createData(_m, t) { return { text: t }; },
          getSystemPasteboard() {
            return {
              async getData() { return { getPrimaryText: () => globalThis.__mockEuiccRt.pasteText }; },
              async setData(d) { globalThis.__mockEuiccRt.copiedText = d.text; }
            };
          }
        };`
      };
    }
    if (url === "mock://router") {
      return {
        shortCircuit: true,
        format: "module",
        source: "export default { getLength(){ return '2'; }, back(){ globalThis.__mockEuiccRt.routerBackCalls++; } };"
      };
    }
    if (url === "mock://hilog") return { shortCircuit: true, format: "module", source: "export default { info(){}, warn(){}, error(){} };" };
    if (url === "mock://app.ability.UIExtensionAbility") return { shortCircuit: true, format: "module", source: "export default class UIExtensionAbility {};" };
    if (url.startsWith("mock://")) return { shortCircuit: true, format: "module", source: "export default {};" };
    return next(url, _ctx);
  }
});

globalThis.__mockEuiccRt = mockRuntime;

/* Minimal strict ViewPU engine */
let curView = null, curId = -1, nextId = 1, createsInCb = 0;
class ViewPU {
  constructor(_parent, localStorage) {
    this.localStorage_ = localStorage;
    this._dirty = new Set();
    this._fac = new Map();
    this._nodes = new Map();
    this._stack = [];
    this._root = null;
    this._last = null;
    this._re = null;
  }
  id__() { return 1; }
  finalizeConstruction() {}
  aboutToBeDeletedInternal() {}
  observeComponentCreation2(fn) {
    const id = nextId++;
    this._fac.set(id, fn);
    const pv = curView, pi = curId, pc = createsInCb;
    curView = this; curId = id; createsInCb = 0;
    try {
      fn(id, true);
      assert.equal(createsInCb, 1, `observeComponentCreation2 must create 1 component, got ${createsInCb}`);
    } finally {
      curView = pv; curId = pi; createsInCb = pc;
    }
  }
  updateDirtyElements() {
    const ids = Array.from(this._dirty);
    this._dirty.clear();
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
class MockLocalStorage {
  constructor(init = {}) { this._m = new Map(Object.entries(init || {})); }
  get(k) { return this._m.get(k); }
  setOrCreate(k, v) { this._m.set(k, v); return true; }
}
function makeComp(tag, isLeaf = false) {
  const c = {
    create(...args) {
      const v = curView;
      if (v._re) { v._re.arg = args[0]; return; }
      createsInCb++;
      const n = { tag, elmtId: curId, arg: args[0], props: {}, children: [] };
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
    "width", "height", "padding", "margin", "backgroundColor", "backgroundBlurStyle", "borderRadius", "border",
    "justifyContent", "alignItems", "layoutWeight", "flexShrink", "constraintSize",
    "fontSize", "maxFontScale", "fontWeight", "fontColor", "textAlign", "maxLines",
    "textOverflow", "wordBreak", "visibility", "onClick", "onChange", "placeholderColor",
    "align", "clip", "scrollBar", "scrollBarWidth", "onDidScroll", "edgeEffect",
    "strokeWidth", "color", "vertical", "checked", "draggable", "selectedColor",
    "switchPointColor", "enabled", "linearGradient", "shadow", "hitTestBehavior", "opacity", "type"
  ]) {
    c[m] = (val) => {
      const n = curView._re || curView._last || curView._stack[curView._stack.length - 1];
      if (n) n.props[m] = val;
    };
  }
  return c;
}
Object.assign(globalThis, {
  ViewPU, ObservedPropertySimplePU, LocalStorage: MockLocalStorage,
  SubscriberManager: { Get: () => ({ delete() {} }) },
  Stack: makeComp("Stack"), Column: makeComp("Column"), Row: makeComp("Row"),
  Scroll: makeComp("Scroll"), Text: makeComp("Text"), TextInput: makeComp("TextInput", true),
  Button: makeComp("Button"), Toggle: makeComp("Toggle"),
  Divider: makeComp("Divider", true), SymbolGlyph: makeComp("SymbolGlyph", true),
  ButtonType: { Normal: 0 }, ToggleType: { Switch: 1 },
  HorizontalAlign: { Start: 0, Center: 1 }, VerticalAlign: { Center: 1 },
  Alignment: { TopStart: 0, Center: 4 }, FlexAlign: { Start: 0, Center: 1, End: 2, SpaceBetween: 3 },
  GradientDirection: { Bottom: 3 }, HitTestMode: { None: 3 },
  FontWeight: { Normal: 400, Medium: 500, Bold: 700 },
  TextAlign: { Start: 0, Center: 1, End: 2 }, TextOverflow: { Ellipsis: 1 },
  WordBreak: { BREAK_WORD: 2 }, Visibility: { Visible: 0, None: 2 },
  BarState: { Auto: 1 }, EdgeEffect: { Spring: 0 }, InputType: { Normal: 0, Password: 7 },
  registerNamedRoute: (fn, _n, opts) => { if (opts?.pagePath) mockRuntime.namedRoutes[opts.pagePath] = { fn, opts }; }
});

function walk(n, fn) { if (!n) return; fn(n); for (const c of n.children) walk(c, fn); }
function collect(root, tag) { const r = []; walk(root, (n) => { if (n.tag === tag) r.push(n); }); return r; }
function btnLabel(b) { const t = []; walk(b, (n) => { if (n.tag === "Text") t.push(String(n.arg ?? "")); }); return t.join(""); }
function findBtn(root, pat) {
  return collect(root, "Button").find((b) => (typeof pat === "string" ? btnLabel(b).includes(pat) : pat.test(btnLabel(b))));
}
function allTexts(root) { return collect(root, "Text").map((t) => String(t.arg ?? "")); }
function render(v) {
  curView = v; curId = -1;
  try { v.initialRender(); } finally { curView = null; curId = -1; }
  assert.equal(v._stack.length, 0, "ViewStack unbalanced after initialRender");
}

/* ================= Stateful Mock libeuiccnapi Factory ================= */
function createMockEuiccNative(initialState) {
  const st = JSON.parse(JSON.stringify(initialState));
  const calls = [];
  const api = {
    calls,
    state: st,
    parseActivationCode(ac) {
      calls.push({ fn: "parseActivationCode", ac });
      if (!ac.startsWith("LPA:1$")) return JSON.stringify({ ok: false, err: "prefix_must_be_LPA:1$" });
      const parts = ac.slice(6).split("$");
      if (parts.length < 2 || !parts[0] || !parts[1]) return JSON.stringify({ ok: false, err: "missing_smdp_or_matching_id" });
      return JSON.stringify({
        ok: true,
        smdp: parts[0],
        host: parts[0].split(":")[0],
        port: parts[0].includes(":") ? Number(parts[0].split(":")[1]) : 443,
        matching_id: parts[1],
        oid: parts[2] || "",
        confirm_required: parts[3] === "1"
      });
    },
    hashConfirmationCode(cc, tx) {
      calls.push({ fn: "hashConfirmationCode", cc, tx });
      if (!cc || !tx) return "";
      return "A".repeat(64);
    },
    getDualSimStatus() {
      calls.push({ fn: "getDualSimStatus" });
      if (st.offline) return JSON.stringify({ ok: false, live: false, err: "bridge_offline" });
      return JSON.stringify({
        ok: true,
        modem: "MTK T800",
        telemetry_source: "euicc_only",
        slots: st.slots.map((s) => ({
          slot: s.slot,
          present: s.present,
          is_euicc: s.is_euicc,
          active_profiles: s.profiles.filter((p) => p.enabled).length,
          total_profiles: s.profiles.length,
          rat: "unknown",
          volte: false,
          signal: 0,
          refresh_seq: s.refresh_seq || 0
        }))
      });
    },
    rpc(reqStr) {
      const req = JSON.parse(reqStr);
      calls.push({ fn: "rpc", req });
      if (st.throwOnRpc) throw new Error("ipc crash");
      if (st.rawReply !== undefined) return st.rawReply;
      if (st.offline) return JSON.stringify({ ok: false, live: false, err: "bridge_offline" });
      const slot = st.slots[req.slot === 1 ? 1 : 0];
      if (req.cmd === "probe_slots" || req.cmd === "status") {
        return JSON.stringify({
          ok: true,
          build: "mock-o3b",
          slots: st.slots.map((s) => ({
            slot: s.slot,
            present: s.present,
            is_euicc: s.is_euicc,
            eid: s.eid,
            free_nvram: s.free_nvram,
            total_nvram: s.total_nvram,
            atr: s.atr,
            active_profiles: s.profiles.filter((p) => p.enabled).length,
            total_profiles: s.profiles.length,
            backend: s.present && s.is_euicc ? "mock" : "none",
            refresh_seq: s.refresh_seq || 0
          }))
        });
      }
      if (req.cmd === "list") {
        if (!slot.present || !slot.is_euicc) return JSON.stringify({ ok: false, slot: slot.slot, rc: -19, err: "no_euicc" });
        return JSON.stringify({
          ok: true,
          slot: slot.slot,
          eid: slot.eid,
          free_nvram: slot.free_nvram,
          total_nvram: slot.total_nvram,
          atr: slot.atr,
          svn: "2.2.1",
          fw: "4.9.1",
          default_dp: "smdp.example.com",
          profiles: slot.profiles
        });
      }
      if (req.cmd === "enable") {
        const target = slot.profiles.find((p) => p.iccid === req.iccid);
        if (!target) return JSON.stringify({ ok: false, cmd: "enable", slot: slot.slot, rc: 0, es10_rc: 1 });
        if (target.enabled) return JSON.stringify({ ok: false, cmd: "enable", slot: slot.slot, rc: 0, es10_rc: 2 });
        for (const p of slot.profiles) p.enabled = false;
        target.enabled = true;
        slot.refresh_seq = (slot.refresh_seq || 0) + 1;
        return JSON.stringify({ ok: true, cmd: "enable", slot: slot.slot, rc: 0, es10_rc: 0, refreshed: Boolean(req.refresh), refresh_seq: slot.refresh_seq, nr_reattached: true, volte_ready: true });
      }
      if (req.cmd === "disable") {
        const target = slot.profiles.find((p) => p.iccid === req.iccid);
        if (!target) return JSON.stringify({ ok: false, cmd: "disable", slot: slot.slot, rc: 0, es10_rc: 1 });
        if (!target.enabled) return JSON.stringify({ ok: false, cmd: "disable", slot: slot.slot, rc: 0, es10_rc: 2 });
        target.enabled = false;
        slot.refresh_seq = (slot.refresh_seq || 0) + 1;
        return JSON.stringify({ ok: true, cmd: "disable", slot: slot.slot, rc: 0, es10_rc: 0, refreshed: Boolean(req.refresh), refresh_seq: slot.refresh_seq });
      }
      if (req.cmd === "delete") {
        const idx = slot.profiles.findIndex((p) => p.iccid === req.iccid);
        if (idx < 0) return JSON.stringify({ ok: false, cmd: "delete", slot: slot.slot, rc: 0, es10_rc: 1 });
        if (slot.profiles[idx].enabled) return JSON.stringify({ ok: false, cmd: "delete", slot: slot.slot, rc: 0, es10_rc: 2 });
        slot.profiles.splice(idx, 1);
        slot.free_nvram += 32768;
        return JSON.stringify({ ok: true, cmd: "delete", slot: slot.slot, rc: 0, es10_rc: 0 });
      }
      if (req.cmd === "set_nickname") {
        const target = slot.profiles.find((p) => p.iccid === req.iccid);
        if (!target) return JSON.stringify({ ok: false, rc: 0, es10_rc: 1 });
        target.nickname = req.nickname;
        return JSON.stringify({ ok: true, rc: 0, es10_rc: 0 });
      }
      if (req.cmd === "download") {
        if (st.downloadFault) return JSON.stringify(st.downloadFault);
        if (st.expectedCc && req.cc !== st.expectedCc) {
          return JSON.stringify({ ok: false, rc: -13, step: 2, pct: 45, stage: "双向认证", err: "确认码校验被芯片拒绝 (PrepareDownload error)" });
        }
        if (slot.free_nvram < 32768) {
          return JSON.stringify({ ok: false, rc: -5, step: 3, pct: 75, stage: "写入芯片", err: "写入芯片失败 (cmd=4 reason=3)" });
        }
        const newIccid = "8900010000000000099";
        const autoEn = Boolean(req.auto_enable);
        if (autoEn) {
          for (const p of slot.profiles) p.enabled = false;
        }
        slot.profiles.push({
          iccid: newIccid,
          iccid_masked: "****0099",
          aid: "A0".repeat(16),
          spn: "DemoCarrier",
          name: "Demo-5G",
          nickname: "",
          enabled: autoEn,
          pclass: 2
        });
        slot.free_nvram = Math.max(0, slot.free_nvram - 32768);
        return JSON.stringify({
          ok: true, rc: 0, step: 4, pct: 100, stage: "激活就绪",
          tx_id: "TX9988", iccid: newIccid, spn: "DemoCarrier",
          auto_enabled: autoEn, notification_sent: true, refresh_seq: autoEn ? 2 : 0, err: ""
        });
      }
      return JSON.stringify({ ok: false, err: "unknown_cmd" });
    }
  };
  return api;
}

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  [PASS] ${name}`);
}

const parser = await import(pathToFileURL(path.join(ETS_DIR, "euicc/EuiccLpaParser.ts")).href);
const cardTypes = await import(pathToFileURL(path.join(ETS_DIR, "euicc/EuiccCardTypes.ts")).href);
const errors = await import(pathToFileURL(path.join(ETS_DIR, "euicc/EuiccErrors.ts")).href);
const bridgeMod = await import(pathToFileURL(path.join(ETS_DIR, "euicc/EuiccBridge.ts")).href);
const pageMod = await import(pathToFileURL(path.join(ETS_DIR, "euicc/EuiccManagerPage.ts")).href);
const extMod = await import(pathToFileURL(path.join(ETS_DIR, "extension/EuiccManagerUIExtension.ts")).href);
const safeBus = await import(pathToFileURL(path.join(ETS_DIR, "model/SafeAreaBus.ts")).href);

async function main() {
  /* 1. LPA URI Parser & Validators */
  await test("1_LPA_PARSER_AND_VALIDATORS", () => {
    const ok1 = parser.parseLpaActivationCode("LPA:1$smdp.carrier.com$MATCH-123$1.2.840.1$1");
    assert.equal(ok1.ok, true);
    assert.equal(ok1.host, "smdp.carrier.com");
    assert.equal(ok1.port, 443);
    assert.equal(ok1.matchingId, "MATCH-123");
    assert.equal(ok1.oid, "1.2.840.1");
    assert.equal(ok1.confirmCodeRequired, true);

    const ok2 = parser.parseLpaActivationCode("  LPA:1$https://rsp.test.net:8443$ABC_01$$0  ");
    assert.equal(ok2.ok, true);
    assert.equal(ok2.host, "rsp.test.net");
    assert.equal(ok2.port, 8443);
    assert.equal(ok2.oid, "");
    assert.equal(ok2.confirmCodeRequired, false);

    /* P0-3: Bracketed IPv6 literals MUST be rejected honestly to match euicc_es9plus.c strrchr(':') */
    const badV6 = parser.parseLpaActivationCode("LPA:1$[2001:db8::1]:9443$IPV6-MATCH");
    assert.equal(badV6.ok, false);
    assert.equal(badV6.errorKey, "invalid_smdp_ipv6");
    assert.equal(parser.parseLpaActivationCode("LPA:1$[2001:db8::1]$IPV6-MATCH").errorKey, "invalid_smdp_ipv6");
    assert.equal(parser.parseLpaActivationCode("LPA:1$[::1]:8443$IPV6-MATCH").errorKey, "invalid_smdp_ipv6");

    /* P0-3: Full activation code UTF-8 byte cap <= 383B (matches dijun_euicc_bridge.c char ac[384]) */
    const exactBase2 = "LPA:1$" + ("a".repeat(60) + ".").repeat(3) + "a".repeat(42) + ".com$" + "M".repeat(120) + "$" + "1".repeat(24) + "$1";
    assert.equal(parser.utf8ByteLen(exactBase2), 383);
    assert.equal(parser.parseLpaActivationCode(exactBase2).ok, true, "Exact 383B AC must pass");
    const acExact384 = exactBase2.replace("1".repeat(24), "1".repeat(25));
    assert.equal(parser.utf8ByteLen(acExact384), 384);
    assert.equal(parser.parseLpaActivationCode(acExact384).ok, false, "384B AC must fail");
    assert.equal(parser.parseLpaActivationCode(acExact384).errorKey, "length_invalid");

    /* P0-3: Confirmation code UTF-8 byte cap <= 63B (matches dijun_euicc_bridge.c char cc[64]) */
    assert.equal(parser.validateConfirmationCode("A".repeat(63), true).ok, true);
    assert.equal(parser.validateConfirmationCode("A".repeat(64), true).ok, false);
    assert.equal(parser.validateConfirmationCode("码".repeat(21), true).ok, true);
    assert.equal(parser.validateConfirmationCode("码".repeat(22), true).ok, false);

    for (const bad of [
      "",
      "HTTPS://smdp.com$M",
      "LPA:1$",
      "LPA:1$smdp.com",
      "LPA:1$$MATCH",
      "LPA:1$smdp.com$",
      "LPA:1$smdp.com$M$1.2$1$extra",
      "LPA:1$smdp.com;id$M",
      "LPA:1$smdp.com$M<script>",
      "LPA:1$smdp.com\n$M",
      "LPA:1$smdp.com:0$M",
      "LPA:1$smdp.com:70000$M",
      "LPA:1$smdp.com:abc$M",
      "LPA:1$smdp.com$M$bad-oid",
      "LPA:1$smdp.com$M$$2",
      "LPA:1$smdp.com$M" + "X".repeat(520)
    ]) {
      assert.equal(parser.parseLpaActivationCode(bad).ok, false, `Must reject: ${bad}`);
    }

    /* Nickname UTF-8 63-byte cap (21 CJK chars = 63B OK, 22 CJK chars = 66B rejected) */
    assert.equal(parser.validateNickname("测".repeat(21)).ok, true);
    assert.equal(parser.validateNickname("测".repeat(22)).ok, false);
    assert.equal(parser.validateNickname("bad\nname").ok, false);
    assert.equal(parser.validateNickname("   ").ok, false);
    assert.equal(parser.validateIccid("8900010000000000001").ok, true);
    assert.equal(parser.validateIccid("8900;drop").ok, false);
    assert.equal(parser.maskIdentifier("89049032000001000000000000000001", 6, 4).includes("****"), true);
    assert.equal(parser.formatEidDisplay("89049032000001000000000000000001", true), "8904 9032 0000 0100 0000 0000 0000 0001");
  });

  /* 2. Card Types & NVM Metrics */
  await test("2_CARD_TYPES_AND_NVRAM", () => {
    assert.equal(cardTypes.detectPhysicalEuiccCard("", "3B9F9680396553494D01").family, "9eSIM");
    assert.equal(cardTypes.detectPhysicalEuiccCard("", "3B9F96804553544B01").family, "ESTKme");
    assert.equal(cardTypes.detectPhysicalEuiccCard("", "3B9F96803562657201").family, "5ber");
    assert.equal(cardTypes.detectPhysicalEuiccCard("89049032000001000000000000000001", "").family, "sgp23_test");
    assert.equal(cardTypes.detectPhysicalEuiccCard("89044045000000000000000000000001", "").confidence, "eid_prefix");
    assert.equal(cardTypes.detectPhysicalEuiccCard("89999900000000000000000000000001", "").family, "generic");
    assert.equal(cardTypes.detectPhysicalEuiccCard("", "").displayName, "未识别卡型");

    const exact = cardTypes.computeNvramSummary(262144, 524288, true);
    assert.equal(exact.freePercent, 50);
    assert.equal(exact.totalIsEstimated, false);
    assert.equal(exact.level, "healthy");

    const warn = cardTypes.computeNvramSummary(49152, undefined, true);
    assert.equal(warn.totalIsEstimated, true);
    assert.equal(warn.level, "warning");
    assert.ok(warn.totalLabel.includes("估算参考"));

    const crit = cardTypes.computeNvramSummary(16384, 524288, true);
    assert.equal(crit.level, "critical");
    assert.ok(crit.warningText.includes("严重不足"));

    const empty = cardTypes.computeNvramSummary(0, undefined, false);
    assert.equal(empty.level, "unknown");
  });

  /* 3. Exhaustive Friendly Chinese Error Catalog */
  await test("3_EXHAUSTIVE_FRIENDLY_ERRORS", () => {
    const rawLeakRe = /\b(?:rc|cmd|reason|errno|ENOENT|EACCES|EPERM|EINVAL|ENODEV|ENOSPC|EBUSY|ETIMEDOUT|ECONNREFUSED|EPROTO|EIO)\b|HTTP\s+\d{3}|\/dev\/unix|Fail-Closed/i;
    for (const key of errors.getEuiccErrorCatalogKeys()) {
      const e = errors.getEuiccErrorByKey(key);
      assert.ok(e.title && e.message && e.suggestion, `Incomplete entry: ${key}`);
      for (const s of [e.title, e.message, e.suggestion]) {
        assert.equal(s.includes("\u00b7"), false, `U+00B7 in error ${key}`);
        assert.equal(s.includes("\u30fb"), false, `U+30FB in error ${key}`);
        assert.equal(rawLeakRe.test(s), false, `Raw leak in error ${key}: ${s}`);
      }
    }
    assert.equal(errors.mapEuiccError({ errText: "打开 ISD-R 逻辑通道失败 (rc=-19)", op: "download" }).key, "no_euicc");
    assert.equal(errors.mapEuiccError({ errText: "SM-DP+ InitiateAuthentication 失败 (HTTP 503)", op: "download" }).key, "http_server_error");
    assert.equal(errors.mapEuiccError({ errText: "确认码校验被芯片拒绝 (PrepareDownload error)", op: "download" }).key, "confirm_code_rejected");
    assert.equal(errors.mapEuiccError({ errText: "写入芯片失败 (cmd=4 reason=3)", op: "download" }).key, "profile_slots_full");
    /* P1-1: cmd=0 reason=0 / reason<=0 must NOT be hijacked as bpp_pe_error */
    assert.equal(errors.mapEuiccError({ errText: "写入芯片失败 (cmd=0 reason=0)", op: "download" }).key, "download_interrupted");
    assert.equal(errors.mapEuiccError({ errText: "写入芯片失败 (cmd=0 reason=0)", rc: -110, op: "download" }).key, "timeout");
    assert.equal(errors.mapEuiccError({ errText: "写入芯片失败 (cmd=0 reason=0)", rc: -28, op: "download" }).key, "insufficient_nvram");
    assert.equal(errors.mapEuiccError({ errText: "写入芯片失败 (cmd=0 reason=-1)", op: "download" }).key, "download_interrupted");
    assert.equal(errors.mapEuiccError({ errText: "写入芯片失败 (cmd=2 reason=10)", op: "download" }).key, "insufficient_nvram");
    assert.equal(errors.mapEuiccError({ bppReason: 10, op: "download" }).key, "insufficient_nvram");
    assert.equal(errors.mapEuiccError({ es10Rc: 2, op: "delete" }).key, "delete_enabled_forbidden");
    assert.equal(errors.mapEuiccError({ es10Rc: 2, op: "enable" }).key, "es10_wrong_state_enable");
    assert.equal(errors.mapEuiccError({ es10Rc: 5, op: "enable" }).key, "es10_cat_busy");
    assert.equal(errors.mapEuiccError({ swHex: "6A84" }).key, "sw_not_enough_memory");
    assert.equal(errors.mapEuiccError({ swHex: "6A82" }).key, "sw_app_not_found");
    assert.equal(errors.mapEuiccError({ scanCode: 1000500002, op: "scan" }).key, "scan_cancelled");
    assert.equal(errors.mapEuiccError({ rc: -110, op: "download" }).key, "timeout");
    assert.equal(errors.mapEuiccError({ errText: "bridge_offline" }).key, "bridge_offline");
    assert.equal(errors.mapEuiccError({ errText: "prefix_must_be_LPA:1$" }).key, "prefix_must_be_LPA");
  });

  /* 4. Mock libeuiccnapi E2E: Empty Card, Multi-Card, Download+CC, Interrupt, NVM Full, IPC Offline */
  await test("4_BRIDGE_E2E_SCENARIOS", () => {
    /* 4a. Empty card */
    const emptyApi = createMockEuiccNative({
      slots: [
        { slot: 0, present: true, is_euicc: true, eid: "89049032000001000000000000000001", free_nvram: 524288, total_nvram: 524288, atr: "3B9F9680396553494D01", profiles: [] },
        { slot: 1, present: false, is_euicc: false, eid: "", free_nvram: 0, atr: "", profiles: [] }
      ]
    });
    const emptyBr = new bridgeMod.EuiccBridge({ native: emptyApi });
    const d0 = emptyBr.getSlotDetail(0);
    assert.equal(d0.ok, true);
    assert.equal(d0.profiles.length, 0);
    assert.equal(d0.cardHint.family, "9eSIM");
    assert.ok(d0.activeSummary.includes("空卡"));
    assert.equal(emptyBr.getSlotDetail(1).ok, false);
    assert.equal(emptyBr.getSlotDetail(1).error.key, "no_euicc");

    /* 4b. Multi-card + confirmation code flow + 4-stage progress */
    const multiApi = createMockEuiccNative({
      expectedCc: "998877",
      slots: [
        {
          slot: 0, present: true, is_euicc: true, eid: "89049032000001000000000000000001", free_nvram: 393216, total_nvram: 524288, atr: "3B9F96804553544B01",
          profiles: [
            { iccid: "8900010000000000001", iccid_masked: "****0001", aid: "A0", spn: "CarrierA", name: "PlanA", nickname: "主力卡", enabled: true, pclass: 2 },
            { iccid: "8900010000000000002", iccid_masked: "****0002", aid: "A1", spn: "CarrierB", name: "PlanB", nickname: "备用卡", enabled: false, pclass: 0 }
          ]
        },
        { slot: 1, present: true, is_euicc: true, eid: "89049032000001000000000000000002", free_nvram: 16384, total_nvram: 524288, atr: "", profiles: [] }
      ]
    });
    const br = new bridgeMod.EuiccBridge({ native: multiApi });
    const stages = [];
    const needCc = br.downloadProfile(0, "LPA:1$smdp.example.com$CODE1$$1", "", true, (e) => stages.push(e.phase), 393216);
    assert.equal(needCc.needConfirmCode, true);
    assert.equal(needCc.phase, "awaiting_confirm_code");

    const badCc = br.downloadProfile(0, "LPA:1$smdp.example.com$CODE1$$1", "000000", true, () => {}, 393216);
    assert.equal(badCc.ok, false);
    assert.equal(badCc.error.key, "confirm_code_rejected");

    stages.length = 0;
    const goodDl = br.downloadProfile(0, "LPA:1$smdp.example.com$CODE1$$1", "998877", true, (e) => stages.push(e.phase), 393216);
    assert.equal(goodDl.ok, true);
    assert.deepEqual(stages, ["parsing", "authenticating", "downloading", "writing", "completed"]);
    assert.equal(goodDl.autoEnabled, true);
    assert.equal(goodDl.notificationSent, true);

    /* 4c. NVM insufficient pre-flight block on slot 1 */
    const lowNvm = br.downloadProfile(1, "LPA:1$smdp.example.com$CODE2", "", false, () => {}, 16384);
    assert.equal(lowNvm.ok, false);
    assert.equal(lowNvm.error.key, "insufficient_nvram");

    /* 4d. Mid-download interruption fault */
    multiApi.state.downloadFault = { ok: false, rc: -110, step: 3, pct: 75, stage: "写入芯片", err: "获取 BPP 失败 (HTTP 504)" };
    const intr = br.downloadProfile(0, "LPA:1$smdp.example.com$CODE3", "", false, () => {}, 393216);
    assert.equal(intr.ok, false);
    assert.equal(intr.failedStep, 3);
    assert.equal(intr.error.key, "http_server_error");
    multiApi.state.downloadFault = null;

    /* 4e. Delete active forbidden, rename, switch, delete disabled */
    const det = br.getSlotDetail(0);
    const activeP = det.profiles.find((p) => p.enabled);
    assert.equal(br.deleteProfile(0, activeP.iccid, det.profiles).error.key, "delete_enabled_forbidden");
    assert.equal(br.setNickname(0, "8900010000000000002", "香港漫游").ok, true);
    assert.equal(br.setNickname(0, "8900010000000000002", "长".repeat(25)).error.key, "nick_too_long");
    assert.equal(br.enableProfile(0, "8900010000000000002", true).ok, true);
    assert.equal(br.disableProfile(0, "8900010000000000002", true).ok, true);
    assert.equal(br.deleteProfile(0, "8900010000000000002", br.getSlotDetail(0).profiles).ok, true);

    /* 4f. IPC disconnect / bad JSON / thrown NAPI / missing module */
    multiApi.state.offline = true;
    assert.equal(br.probeSlots().error.key, "bridge_offline");
    assert.equal(br.getDualSimStatus().error.key, "bridge_offline");
    multiApi.state.offline = false;
    multiApi.state.rawReply = "{truncated";
    assert.equal(br.probeSlots().error.key, "bad_reply_json");
    multiApi.state.rawReply = undefined;
    multiApi.state.throwOnRpc = true;
    assert.equal(br.probeSlots().error.key, "bridge_offline");
    const nullBr = new bridgeMod.EuiccBridge({ native: null });
    assert.equal(nullBr.probeSlots().error.key, "napi_unavailable");
  });

  /* 5. ViewPU Interactive UI & Extension Lifecycle */
  await test("5_VIEWPU_UI_INTERACTIVE_AND_THEME", async () => {
    const api = createMockEuiccNative({
      expectedCc: "1234",
      slots: [
        {
          slot: 0, present: true, is_euicc: true, eid: "89049032000001000000000000000001", free_nvram: 393216, total_nvram: 524288, atr: "3B9F9680396553494D01",
          profiles: [
            { iccid: "8900010000000000001", iccid_masked: "****0001", aid: "A0", spn: "CarrierA", name: "PlanA", nickname: "主力号", enabled: true, pclass: 2 },
            { iccid: "8900010000000000002", iccid_masked: "****0002", aid: "A1", spn: "CarrierB", name: "PlanB", nickname: "备用号", enabled: false, pclass: 2 }
          ]
        },
        { slot: 1, present: true, is_euicc: true, eid: "89049032000001000000000000000002", free_nvram: 524288, total_nvram: 524288, atr: "", profiles: [] }
      ]
    });
    mockRuntime.euiccNative = api;
    mockRuntime.scanResult = { throwCode: 1000500001 };
    mockRuntime.pasteText = "LPA:1$smdp.example.com$M99$$1";
    safeBus.setDarkMode(false);

    const page = new pageMod.EuiccManagerPage(undefined, {}, undefined, { native: api });
    render(page);
    assert.equal(page._root.props.backgroundColor, "#F1F3F5");
    safeBus.setDarkMode(true);
    assert.ok(page.updateDirtyElements() > 0, "Dark mode reactivity");
    assert.equal(page._root.props.backgroundColor, "#000000");

    /* Verify IME-safe TextInput: typing does NOT dirty TextInput itself */
    const inputs = collect(page._root, "TextInput");
    assert.equal(inputs.length, 2);
    inputs[0].props.onChange("LPA:1$smdp.example.com$TYPED");
    assert.equal(page._dirty.has(inputs[0].elmtId), false, "AC TextInput must not self-subscribe");

    /* Verify EID reveal toggle updates both display text and button label */
    const eidBtn = findBtn(page._root, "显示完整");
    assert.ok(eidBtn, "EID reveal button missing");
    eidBtn.props.onClick();
    page.updateDirtyElements();
    assert.ok(allTexts(page._root).some((t) => t.includes("8904 9032 0000 0100 0000 0000 0000 0001")));
    assert.ok(findBtn(page._root, "脱敏显示"), "EID button label must update reactively");

    /* Copy EID */
    await page.copyEid();
    assert.equal(mockRuntime.copiedText, "89049032000001000000000000000001");

    /* Scan fallback + Paste + Confirmation Code wrong retry (clears ccDraft & reopens modal) + Download */
    await page.scanActivationCode();
    page.updateDirtyElements();
    assert.ok(allTexts(page._root).some((t) => t.includes("扫码识别失败") || t.includes("暂无法调起系统扫码")));
    await page.pasteActivationCode();
    page.updateDirtyElements();
    page.startDownload();
    page.updateDirtyElements();
    assert.equal(page.__modalKind.get(), "confirm_code");
    /* P0-2: Wrong confirmation code clears ccDraft and reopens confirm_code modal cleanly */
    const revBeforeWrong = page.__modalRev.get();
    page.ccDraft = "WRONG-CC";
    page.confirmModalAction();
    page.updateDirtyElements();
    assert.equal(page.ccDraft, "", "Wrong confirmation code must clear ccDraft");
    assert.equal(page.__modalKind.get(), "confirm_code", "confirm_code modal must reopen on rejection");
    assert.ok(page.__modalRev.get() > revBeforeWrong, "modalRev must bump to reset native TextInput");
    /* P0-2: Invalid confirmation code clears ccDraft and reopens confirm_code modal cleanly */
    page.ccDraft = "BAD;CC";
    page.confirmModalAction();
    page.updateDirtyElements();
    assert.equal(page.ccDraft, "", "Invalid confirmation code must clear ccDraft");
    assert.equal(page.__modalKind.get(), "confirm_code", "confirm_code modal must reopen on invalid format");
    /* P0-2: Changing activation code via typing/paste/scan clears ccDraft to prevent cross-reuse */
    page.ccDraft = "STALE-CC-1";
    page.updateAcDraft("LPA:1$smdp.example.com$OTHER$$1");
    assert.equal(page.ccDraft, "", "Changing AC via updateAcDraft must clear ccDraft");
    page.ccDraft = "STALE-CC-2";
    mockRuntime.pasteText = "LPA:1$smdp.example.com$M99$$1";
    await page.pasteActivationCode();
    assert.equal(page.ccDraft, "", "Changing AC via paste must clear ccDraft");
    page.ccDraft = "STALE-CC-3";
    mockRuntime.scanResult = { result: { originalValue: "LPA:1$smdp.example.com$SCANNED99$$1" } };
    await page.scanActivationCode();
    assert.equal(page.ccDraft, "", "Changing AC via scan must clear ccDraft");
    mockRuntime.scanResult = { throwCode: 1000500001 };
    /* Correct confirmation code succeeds and adds 3rd profile */
    page.ccDraft = "1234";
    page.confirmModalAction();
    page.updateDirtyElements();
    assert.equal(page.getProfiles().length, 3);

    /* Switch profile triggers explicit anti-drop confirmation modal */
    const inactive = page.getProfiles().find((p) => !p.enabled);
    page.requestEnableOrSwitch(inactive);
    page.updateDirtyElements();
    assert.equal(page.__modalKind.get(), "switch");
    page.dismissModal();

    /* Delete enabled forbidden; delete disabled opens high-risk delete modal */
    const active = page.getProfiles().find((p) => p.enabled);
    page.requestDelete(active);
    assert.equal(page.__modalKind.get(), "none");
    page.requestDelete(inactive);
    assert.equal(page.__modalKind.get(), "delete");
    page.confirmModalAction();
    assert.equal(page.getProfiles().length, 2);

    /* Slot switch to empty Slot 1 */
    page.selectSlot(1);
    page.updateDirtyElements();
    assert.equal(page.getProfiles().length, 0);
    page.aboutToBeDeleted();

    /* ExtensionAbility lifecycle */
    const ext = new extMod.default();
    let loadedPath = "";
    ext.onCreate();
    ext.onSessionCreate({ parameters: { slot: 1, statusBarHeight: 120 } }, {
      getUIExtensionHostWindowProxy: () => ({ getWindowAvoidArea: () => ({ topRect: { height: 120 }, bottomRect: { height: 0 } }), on() {}, off() {} }),
      loadContent: (p) => { loadedPath = p; },
      setWindowBackgroundColor() {},
      setWindowSystemBarProperties() {}
    });
    assert.equal(loadedPath, "euicc/EuiccManagerPage");
    ext.onConfigurationUpdate({ colorMode: 0 });
    ext.onSessionDestroy(null);
    ext.onDestroy();

    /* P1-2: registerNamedRoute falls back to LocalStorage.getShared() when localStorage arg is omitted */
    const prevGetShared = globalThis.LocalStorage.getShared;
    globalThis.LocalStorage.getShared = () => new MockLocalStorage({ euiccInitialSlot: "1" });
    try {
      const routePage = mockRuntime.namedRoutes["euicc/EuiccManagerPage"].fn(undefined);
      assert.equal(routePage.getCurrentSlot(), 1, "registerNamedRoute must honor shared LocalStorage euiccInitialSlot");
      routePage.aboutToBeDeleted();
    } finally {
      globalThis.LocalStorage.getShared = prevGetShared;
    }
  });

  /* 6. Static Hygiene, Zero Launcher Icon, NAPI Symbol Parity & Symbol IDs */
  await test("6_STATIC_HYGIENE_MANIFEST_AND_PARITY", () => {
    const modJ = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "entry/src/main/module.json5"), "utf8"));
    const packJ = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "pack.info"), "utf8"));
    const mainPages = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "entry/src/main/resources/base/profile/main_pages.json"), "utf8"));
    const ext = modJ.module.extensionAbilities.find((e) => e.name === "EuiccManagerUIExtension");
    assert.ok(ext, "EuiccManagerUIExtension missing in module.json5");
    assert.equal(ext.type, "sys/commonUI");
    assert.equal(ext.srcEntry, "./ets/extension/EuiccManagerUIExtension.ets");
    assert.equal(modJ.module.abilities.some((a) => /euicc/i.test(a.name)), false, "No UIAbility/launcher icon for eUICC");
    assert.equal(JSON.stringify(modJ).includes("entity.system.home"), false);
    assert.equal(JSON.stringify(modJ).includes("ohos.want.action.home"), false);
    assert.ok(packJ.summary.modules[0].extensionAbilities.some((e) => e.name === "EuiccManagerUIExtension"));
    assert.ok(mainPages.src.includes("euicc/EuiccManagerPage"));
    assert.ok(mockRuntime.namedRoutes["euicc/EuiccManagerPage"]);

    /* Verify euiccnapi.d.ts exports match euicc_napi.c exactly + P1-2 reserved field honesty comments */
    const napiC = fs.readFileSync(path.join(BSP_ROOT, "bsp/euicc-lpa/euiccnapi/euicc_napi.c"), "utf8");
    const napiDts = fs.readFileSync(path.join(HAP_ROOT, "entry/src/main/types/euiccnapi.d.ts"), "utf8");
    assert.ok(napiDts.includes("远期预留可选字段：当前 dijun_euicc_bridge.c 暂未输出该字段"), "Must mark reserved fields honestly");
    assert.ok(napiDts.includes("download.ac <= 383 UTF-8 bytes") && napiDts.includes("download.cc <= 63 UTF-8 bytes"));
    const cExports = Array.from(napiC.matchAll(/\{\s*"([^"]+)",\s*NULL,\s*napi_/g)).map((m) => m[1]);
    assert.deepEqual(cExports.sort(), ["getDualSimStatus", "hashConfirmationCode", "parseActivationCode", "rpc"]);
    for (const sym of cExports) {
      assert.ok(new RegExp(`\\b${sym}\\s*\\(`).test(napiDts), `euiccnapi.d.ts missing ${sym}`);
    }

    /* Check middots, leaf .pop(), hardcoded hexes, WordBreak.BREAK_ALL across new files */
    const newFiles = [
      path.join(HAP_ROOT, "entry/src/main/types/euiccnapi.d.ts"),
      path.join(ETS_DIR, "extension/EuiccManagerUIExtension.ts"),
      ...fs.readdirSync(path.join(ETS_DIR, "euicc")).map((f) => path.join(ETS_DIR, "euicc", f))
    ];
    for (const f of newFiles) {
      const raw = fs.readFileSync(f, "utf8");
      const code = raw.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(?<!:)\/\/[^\n]*/g, " ");
      assert.equal(raw.includes("\u00b7"), false, `U+00B7 in ${f}`);
      assert.equal(raw.includes("\u30fb"), false, `U+30FB in ${f}`);
      assert.equal(code.includes("createWithLabel"), false, `createWithLabel in ${f}`);
      assert.equal(code.includes("WordBreak.BREAK_ALL"), false, `BREAK_ALL in ${f}`);
      assert.equal(raw.includes("com.dijun.control"), false, `legacy bundle in ${f}`);
      if (f.endsWith("EuiccManagerPage.ts")) {
        for (const leaf of ["Slider", "Radio", "Divider", "SymbolGlyph", "TextInput", "Image"]) {
          assert.equal(code.includes(`${leaf}.pop(`), false, `Forbidden ${leaf}.pop() in page`);
        }
        const hexes = new Set((code.match(/#[0-9A-Fa-f]{6,8}\b/g) || []).map((h) => h.toUpperCase()));
        hexes.delete("#FFFFFF");
        hexes.delete("#00000000");
        assert.equal(hexes.size, 0, `Hardcoded theme hexes in EuiccManagerPage.ts: ${[...hexes].join(",")}`);
      }
    }

    /* Verify EUICC_SYMBOL IDs against OHOS SDK id_defined.json if present */
    if (fs.existsSync(ID_DEFINED_PATH)) {
      const idd = JSON.parse(fs.readFileSync(ID_DEFINED_PATH, "utf8"));
      const symMap = new Map(
        idd.record.filter((r) => r.type === "symbol").map((r) => [r.name, 0x07800000 + Number(r.order)])
      );
      for (const [k, v] of Object.entries(pageMod.EUICC_SYMBOL)) {
        assert.equal(symMap.get(k), v, `EUICC_SYMBOL.${k} mismatch: ${v} != ${symMap.get(k)}`);
      }
    }
  });

  console.log(`EUICC_MANAGER_UI_SUITE ALL_PASS tests=${passed}`);
}

main().catch((err) => {
  console.error("EUICC_MANAGER_UI_SUITE FAIL:", err);
  process.exit(1);
});
