#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * test_software_update_ui.mjs - Comprehensive offline unit & E2E regression tests
 * for Wave O2-C SoftwareUpdateUIExtension (all R1 + R2 blind-audit fixes + full 12a4bb3b baseline).
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import module from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const CTRL_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HAP_ROOT = path.join(CTRL_ROOT, "app/hap");
const ETS_DIR = path.join(HAP_ROOT, "entry/src/main/ets");
const ID_DEFINED_PATH = path.join(
  os.homedir(),
  ".cache/cadence-ohos-sdk/command-line-tools/sdk/default/openharmony/toolchains/id_defined.json"
);

/* ================= Mock OHOS Runtime ================= */
const mockRt = {
  routerBackCalls: 0,
  namedRoutes: {},
  fsImpl: null,
  httpImpl: null,
  socketImpl: null,
  pickerImpl: null
};

module.registerHooks({
  resolve(spec, ctx, next) {
    if (spec.startsWith("@ohos:")) return { shortCircuit: true, url: "mock://" + spec.slice(6) };
    if ((spec.startsWith("./") || spec.startsWith("../")) && !/\.(ts|js|mjs)$/.test(spec) && ctx.parentURL?.startsWith("file://")) {
      const cand = path.resolve(path.dirname(fileURLToPath(ctx.parentURL)), spec + ".ts");
      if (fs.existsSync(cand)) return { shortCircuit: true, url: pathToFileURL(cand).href };
    }
    return next(spec, ctx);
  },
  load(url, _ctx, next) {
    if (url === "mock://router") {
      return {
        shortCircuit: true,
        format: "module",
        source: "export default { getLength(){ return '2'; }, back(){ globalThis.__mockOtaRt.routerBackCalls++; } };"
      };
    }
    if (url === "mock://hilog") {
      return { shortCircuit: true, format: "module", source: "export default { info(){}, warn(){}, error(){} };" };
    }
    if (url === "mock://file.fs") {
      return {
        shortCircuit: true,
        format: "module",
        source: "export default new Proxy({}, { get(_t, k) { const o = globalThis.__mockOtaRt.fsImpl; return o ? o[k] : undefined; } });"
      };
    }
    if (url === "mock://file.picker") {
      return {
        shortCircuit: true,
        format: "module",
        source: "export default new Proxy({}, { get(_t, k) { const o = globalThis.__mockOtaRt.pickerImpl; return o ? o[k] : undefined; } });"
      };
    }
    if (url === "mock://net.http") {
      return {
        shortCircuit: true,
        format: "module",
        source: "export default new Proxy({}, { get(_t, k) { const o = globalThis.__mockOtaRt.httpImpl; return o ? o[k] : undefined; } });"
      };
    }
    if (url === "mock://net.socket") {
      return {
        shortCircuit: true,
        format: "module",
        source: "export default new Proxy({}, { get(_t, k) { const o = globalThis.__mockOtaRt.socketImpl; return o ? o[k] : undefined; } });"
      };
    }
    if (url === "mock://app.ability.UIExtensionAbility") {
      return { shortCircuit: true, format: "module", source: "export default class UIExtensionAbility {};" };
    }
    if (url.startsWith("mock://")) {
      return { shortCircuit: true, format: "module", source: "export default {};" };
    }
    return next(url, _ctx);
  }
});

globalThis.__mockOtaRt = mockRt;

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
  BarState: { Auto: 1 }, EdgeEffect: { Spring: 0 },
  registerNamedRoute: (fn, _n, opts) => { if (opts?.pagePath) mockRt.namedRoutes[opts.pagePath] = { fn, opts }; }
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

/* ================= Real Node HTTP (with onHeaders pre-gate & no auto redirect) ================= */
function createNodeHttpTransport() {
  return {
    get(req) {
      return new Promise((resolve, reject) => {
        const u = new URL(req.url);
        const hreq = http.request(
          {
            hostname: u.hostname,
            port: u.port,
            path: u.pathname + u.search,
            method: "GET",
            headers: req.headers,
            timeout: req.timeoutMs
          },
          (res) => {
            const headers = {};
            for (const [k, v] of Object.entries(res.headers)) {
              headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v ?? "");
            }
            const status = res.statusCode || 0;
            if (req.onHeaders) {
              const action = req.onHeaders(status, headers);
              if (action === "abort") {
                res.destroy();
                reject(new Error("aborted_by_headers"));
                return;
              }
              if (action === "ignore_body") {
                res.resume();
                res.on("end", () => resolve({ status, headers }));
                return;
              }
            }
            if (req.onData && (status === 200 || status === 206)) {
              let cancelled = false;
              let bodyBytes = 0;
              const bodyCap = req.maxBytes ?? (16 * 1024 * 1024 * 1024);
              res.on("data", (chunk) => {
                if (cancelled) return;
                if (req.shouldCancel && req.shouldCancel()) {
                  cancelled = true;
                  res.destroy();
                  reject(new Error("cancelled"));
                  return;
                }
                bodyBytes += chunk.length;
                if (bodyBytes > bodyCap) {
                  cancelled = true;
                  res.destroy();
                  reject(new Error("checksum_mismatch"));
                  return;
                }
                req.onData(new Uint8Array(chunk));
              });
              res.on("end", () => { if (!cancelled) resolve({ status, headers }); });
              res.on("error", (err) => { if (!cancelled) reject(err); });
            } else {
              const chunks = [];
              let total = 0;
              const cap = req.maxBytes ?? (2 * 1024 * 1024);
              res.on("data", (c) => {
                total += c.length;
                if (total > cap) {
                  res.destroy();
                  reject(new Error("invalid_manifest"));
                  return;
                }
                chunks.push(c);
              });
              res.on("end", () => resolve({ status, headers, bodyText: Buffer.concat(chunks).toString("utf8") }));
              res.on("error", reject);
            }
          }
        );
        hreq.on("timeout", () => { hreq.destroy(); reject(new Error("timeout")); });
        hreq.on("error", reject);
        hreq.end();
      });
    }
  };
}

function createNodeFileStore() {
  return {
    async exists(p) { return fs.existsSync(p); },
    async getSize(p) { return fs.statSync(p).size; },
    async readText(p) { return fs.existsSync(p) ? fs.readFileSync(p, "utf8") : null; },
    async writeText(p, content) { fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, content, "utf8"); },
    async openWrite(p, append) {
      fs.mkdirSync(path.dirname(p), { recursive: true });
      const fd = fs.openSync(p, append ? "a" : "w");
      let closed = false;
      return {
        async write(chunk) { fs.writeSync(fd, chunk); },
        async close() { if (!closed) { closed = true; fs.closeSync(fd); } },
        async abort() { if (!closed) { closed = true; fs.closeSync(fd); } }
      };
    },
    async rename(src, dst) { fs.mkdirSync(path.dirname(dst), { recursive: true }); fs.renameSync(src, dst); },
    async remove(p) { if (fs.existsSync(p)) fs.unlinkSync(p); },
    async sha256File(p) {
      const h = crypto.createHash("sha256");
      h.update(fs.readFileSync(p));
      return h.digest("hex");
    }
  };
}

/* ================= Import Modules Under Test ================= */
const verMod = await import(pathToFileURL(path.join(ETS_DIR, "ota/OtaVersion.ts")).href);
const errMod = await import(pathToFileURL(path.join(ETS_DIR, "ota/OtaErrors.ts")).href);
const brMod = await import(pathToFileURL(path.join(ETS_DIR, "ota/OtaBridge.ts")).href);
const onlineMod = await import(pathToFileURL(path.join(ETS_DIR, "ota/OtaOnlineClient.ts")).href);
const ctrlMod = await import(pathToFileURL(path.join(ETS_DIR, "ota/OtaController.ts")).href);
const pageMod = await import(pathToFileURL(path.join(ETS_DIR, "ota/SoftwareUpdatePage.ts")).href);
const extMod = await import(pathToFileURL(path.join(ETS_DIR, "extension/SoftwareUpdateUIExtension.ts")).href);
const safeBus = await import(pathToFileURL(path.join(ETS_DIR, "model/SafeAreaBus.ts")).href);

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  [PASS] ${name}`);
}

function makeManifest(overrides = {}) {
  return {
    schema: "paeoniaos-ota-manifest/v1",
    generated_at_utc: "2026-12-25T11:00:00Z",
    device: "dijun",
    donor: "hmos",
    dsot_version: 22,
    package_mode: "samekey_delta",
    is_cross_key: false,
    requires_atomic_multi: false,
    version: "7.0.0.130.sp10-alpha.2",
    version_tuple: [7, 0, 0, 130, 10, 1, 0, 2],
    version_code: 700130102,
    anti_rollback_seq: 10,
    min_version: "7.0.0.130.sp2-alpha.1",
    min_version_tuple: [7, 0, 0, 130, 2, 1, 0, 1],
    min_version_code: 700130021,
    signing_key_fp: "525F1DFB",
    source_key_fp: "525F1DFB",
    target_slot: "auto",
    default_chunk_size: 262144,
    package_filename: "dijun-hmos-7.0.0.130.sp10-alpha.2.sota",
    download_url: "dijun-hmos-7.0.0.130.sp10-alpha.2.sota",
    package_size_bytes: 1024,
    package_sha256: "a".repeat(64),
    total_raw_bytes: 4096,
    total_comp_bytes: 1024,
    targets: [],
    ...overrides
  };
}

async function main() {
  /* 1. 8-tuple non-lexical + dual-key version_code comparison (12a4bb3b + R1 + R2 P1-2) */
  await test("1_VERSION_8TUPLE_NON_LEXICAL_AND_DUAL_KEY", () => {
    const sp2 = verMod.parseVersionTuple("7.0.0.130.sp2");
    const sp10 = verMod.parseVersionTuple("7.0.0.130.sp10");
    assert.ok(sp2 && sp10);
    assert.equal(verMod.compareVersionTuples(sp10, sp2), 1, "sp10 > sp2 numerically");
    assert.equal(verMod.compareVersionTuples(sp2, sp10), -1, "sp2 < sp10");

    const a1 = verMod.parseVersionTuple("7.0.0.130.sp10-alpha.1");
    const a2 = verMod.parseVersionTuple("7.0.0.130.sp10-alpha.2");
    const a10 = verMod.parseVersionTuple("7.0.0.130.sp10-alpha.10");
    const b1 = verMod.parseVersionTuple("7.0.0.130.sp10-beta.1");
    const r1 = verMod.parseVersionTuple("7.0.0.130.sp10-rc.1");
    const rel = verMod.parseVersionTuple("7.0.0.130.sp10");
    assert.equal(verMod.compareVersionTuples(a2, a1), 1, "alpha.2 > alpha.1");
    assert.equal(verMod.compareVersionTuples(a10, a2), 1, "alpha.10 > alpha.2");
    assert.equal(verMod.compareVersionTuples(b1, a10), 1, "beta.1 > alpha.10");
    assert.equal(verMod.compareVersionTuples(r1, b1), 1, "rc.1 > beta.1");
    assert.equal(verMod.compareVersionTuples(rel, r1), 1, "release > rc.1");

    const rev2 = verMod.parseVersionTuple("7.0.0.130.sp10.r2");
    const rev10 = verMod.parseVersionTuple("7.0.0.130.sp10.r10");
    assert.equal(verMod.compareVersionTuples(rev10, rev2), 1, "r10 > r2");
    assert.equal(verMod.compareVersionTuples(rev2, rel), 1, "r2 > default r1");

    assert.ok(
      verMod.parseBuildSequenceNumber("dijun-hmos-7.0.0.130.sp10-20261225-b000045") >
      verMod.parseBuildSequenceNumber("dijun-hmos-7.0.0.130.sp10-20261225-b000044")
    );

    /* Dual-key (version_tuple, version_code) parity with build_sota_package.py:1464-1474 */
    assert.equal(verMod.compareVersionWithCode(a2, 45, a2, 44), 1, "Same 8-tuple + higher version_code => upgrade");
    assert.equal(verMod.compareVersionWithCode(a2, 44, a2, 44), 0, "Same 8-tuple + equal version_code => equal");
    assert.equal(verMod.compareVersionWithCode(a2, 43, a2, 44), -1, "Same 8-tuple + lower version_code => downgrade");
    assert.equal(verMod.compareVersionWithCode(a10, 40, a2, 44), -1, "Higher tuple but lower version_code => downgrade");
    assert.equal(verMod.compareVersionWithCode(sp10, 44, sp2, 44), -1, "R2 P1-2: Higher tuple + equal version_code MUST block");
    assert.equal(verMod.compareVersionWithCode(sp2, 45, sp10, 44), -1, "Higher version_code + lower tuple MUST block");
    assert.equal(verMod.compareVersionWithCode(sp10, 0, sp2, 44), -1, "Missing target version_code when current > 0 MUST block");
    assert.equal(verMod.compareVersionWithCode(sp10, 45, sp2, 44), 1, "Higher tuple + higher code => upgrade");
    assert.equal(verMod.compareVersionWithCode(sp10, 45, sp2, 0), 1, "No current version_code falls back to tuple");

    for (const bad of ["", "7.0.0.130.sp0", "7.0.0.130.r1", "07.0.0.130", "7.0.0.130-alpha.0", "7.0.0.130-foo.1", " 7.0.0.130"]) {
      assert.equal(verMod.parseVersionTuple(bad), null, `Must reject invalid version: ${bad}`);
    }
    assert.equal(verMod.validateVersionTuple([7, 0, 0, 130, 10, 0, 3, 0]), false, "rev=0 invalid");
    assert.equal(verMod.validateVersionTuple([7, 0, 0, 130, 10, 1, 3, 1]), false, "release with seq>0 invalid");
    assert.equal(verMod.validateVersionTuple([7, 0, 0, 130, 10, 1, 0, 0]), false, "alpha with seq=0 invalid");

    assert.equal(verMod.formatVersionTuple(a10), "7.0.0.130.sp10-alpha.10");
    assert.equal(verMod.keyFpEqual("525f1dfb", "525F1DFB" + "0".repeat(32)), true);
    assert.equal(verMod.keyFpEqual("525F1DFB", "AABBCCDD"), false);
  });

  /* 2. URL Security Validator, Manifest Parser & Redirect Firewall (12a4bb3b + R1 P0-2) */
  await test("2_URL_SECURITY_MANIFEST_PARSER_AND_REDIRECT_WALL", async () => {
    for (const okUrl of [
      "https://ota.example.com/dijun/manifest.json",
      "http://127.0.0.1:18080/manifest.json",
      "http://localhost:8080/ota/manifest.json",
      "http://192.168.1.201:8080/ota/manifest.json",
      "http://10.0.0.5/manifest.json",
      "http://172.16.8.9:9000/manifest.json",
      "http://fnos.local:8080/manifest.json",
      "http://nas.lan/manifest.json",
      "http://[::1]:8080/manifest.json"
    ]) {
      assert.equal(onlineMod.validateOtaUrl(okUrl).ok, true, `Should allow: ${okUrl}`);
    }

    assert.equal(onlineMod.isPrivateIpv6Literal("fc::1"), false, "fc::1 is 00fc, NOT fc00::/7");
    assert.equal(onlineMod.isPrivateIpv6Literal("fd1::1"), false, "fd1::1 is 0fd1, NOT fc00::/7");
    assert.equal(onlineMod.isPrivateIpv6Literal("fe00::1"), false);
    assert.equal(onlineMod.isPrivateIpv6Literal("2001:db8::1"), false);
    assert.equal(onlineMod.isPrivateIpv6Literal("fc00::1"), true);
    assert.equal(onlineMod.isPrivateIpv6Literal("fd12:3456::1"), true);
    assert.equal(onlineMod.isPrivateIpv6Literal("fe80::1"), true);
    assert.equal(onlineMod.isPrivateIpv6Literal("::1"), true);
    assert.equal(onlineMod.isPrivateIpv6Literal("::ffff:127.0.0.1"), true);
    assert.equal(onlineMod.isPrivateIpv6Literal("::ffff:8.8.8.8"), false);

    for (const badUrl of [
      "",
      "http://ota.example.com/manifest.json",
      "http://8.8.8.8/manifest.json",
      "http://0.0.0.0/manifest.json",
      "http://[::]/manifest.json",
      "http://[fc::1]/manifest.json",
      "http://[fd1::1]/manifest.json",
      "https://user:pass@ota.example.com/manifest.json",
      "http://admin@192.168.1.10/manifest.json",
      "file:///data/ota/manifest.json",
      "ftp://192.168.1.10/manifest.json",
      "javascript:alert(1)",
      "https://ota.example.com/a;id.json",
      "https://ota.example.com/$(whoami).json",
      "https://ota.example.com/`id`.json",
      "https://ota.example.com/m.json|cat",
      "https://ota.example.com/m.json\nX-Inject: 1",
      "https://ota.example.com/../etc/passwd",
      "https://ota.example.com/m.json#frag",
      "http://0x7f000001/manifest.json",
      "http://0177.0.0.1/manifest.json",
      "http://2130706433/manifest.json",
      "http://127.1/manifest.json",
      "https://ota.example.com:99999/manifest.json"
    ]) {
      assert.equal(onlineMod.validateOtaUrl(badUrl).ok, false, `Should reject: ${badUrl}`);
    }

    /* Full 12a4bb3b manifest negative cases */
    const baseManifestUrl = "http://192.168.1.201:8080/ota/manifest.json";
    const mOk = onlineMod.parseOnlineManifest(JSON.stringify(makeManifest()), baseManifestUrl);
    assert.equal(mOk.ok, true);
    assert.equal(mOk.manifest.download_url, "http://192.168.1.201:8080/ota/dijun-hmos-7.0.0.130.sp10-alpha.2.sota");

    const spoofVer = onlineMod.parseOnlineManifest(
      JSON.stringify(makeManifest({ version: "7.0.0.130.sp2", version_tuple: [7, 0, 0, 130, 10, 1, 3, 0] })),
      baseManifestUrl
    );
    assert.equal(spoofVer.ok, false, "Mismatched version vs version_tuple must fail");
    assert.equal(spoofVer.errorCode, "invalid_manifest");
    assert.equal(onlineMod.parseOnlineManifest(JSON.stringify(makeManifest({ schema: "bad/v0" })), baseManifestUrl).ok, false);
    assert.equal(onlineMod.parseOnlineManifest(JSON.stringify(makeManifest({ dsot_version: 21 })), baseManifestUrl).ok, false);
    assert.equal(onlineMod.parseOnlineManifest(JSON.stringify(makeManifest({ package_filename: "../evil.sota" })), baseManifestUrl).ok, false);
    assert.equal(onlineMod.parseOnlineManifest(JSON.stringify(makeManifest({ package_sha256: "xyz" })), baseManifestUrl).ok, false);
    assert.equal(
      onlineMod.parseOnlineManifest(
        JSON.stringify(makeManifest({ is_cross_key: true, requires_atomic_multi: false, package_mode: "full_generic" })),
        baseManifestUrl
      ).errorCode,
      "cross_key_missing_atomic"
    );
    assert.equal(
      onlineMod.parseOnlineManifest(JSON.stringify(makeManifest({ download_url: "http://evil.example.com/pkg.sota" })), baseManifestUrl).ok,
      false,
      "Off-LAN plaintext download_url must be rejected"
    );

    const pubManifestUrl = "https://ota.example.com/dijun/manifest.json";
    for (const badDl of [
      "http://ota.example.com/pkg.sota",
      "http://127.0.0.1/pkg.sota",
      "https://127.0.0.1/pkg.sota",
      "http://169.254.169.254/latest/meta-data/pkg.sota",
      "https://169.254.169.254/pkg.sota",
      "https://[::1]/pkg.sota",
      "https://[fe80::1]/pkg.sota",
      "https://192.168.1.201/pkg.sota",
      "https://10.0.0.1/pkg.sota"
    ]) {
      const r = onlineMod.parseOnlineManifest(JSON.stringify(makeManifest({ download_url: badDl })), pubManifestUrl);
      assert.equal(r.ok, false, `Public HTTPS manifest must reject SSRF/downgrade download_url: ${badDl}`);
    }
    assert.equal(
      onlineMod.parseOnlineManifest(
        JSON.stringify(makeManifest({ package_size_bytes: onlineMod.OTA_MAX_PACKAGE_BYTES + 1 })),
        pubManifestUrl
      ).ok,
      false
    );

    const runRedirectCase = async (map) => {
      const cli = new onlineMod.OtaOnlineClient({
        fileStore: createNodeFileStore(),
        http: {
          async get(req) {
            const ent = map[req.url];
            if (!ent) return { status: 404, headers: {} };
            if (req.onHeaders) req.onHeaders(ent.status, ent.headers || {});
            return { status: ent.status, headers: ent.headers || {}, bodyText: ent.bodyText || "" };
          }
        }
      });
      return await cli.checkForUpdate("https://ota.example.com/m.json", [7, 0, 0, 130, 2, 1, 0, 1], "525F1DFB");
    };
    const okMf = JSON.stringify(makeManifest());
    assert.equal((await runRedirectCase({
      "https://ota.example.com/m.json": { status: 302, headers: { location: "https://cdn1.example.com/m.json" } },
      "https://cdn1.example.com/m.json": { status: 301, headers: { location: "https://cdn2.example.com/m.json" } },
      "https://cdn2.example.com/m.json": { status: 307, headers: { location: "https://cdn3.example.com/m.json" } },
      "https://cdn3.example.com/m.json": { status: 200, bodyText: okMf }
    })).ok, true);
    assert.equal((await runRedirectCase({
      "https://ota.example.com/m.json": { status: 302, headers: { location: "https://cdn1.example.com/m.json" } },
      "https://cdn1.example.com/m.json": { status: 302, headers: { location: "https://cdn2.example.com/m.json" } },
      "https://cdn2.example.com/m.json": { status: 302, headers: { location: "https://cdn3.example.com/m.json" } },
      "https://cdn3.example.com/m.json": { status: 302, headers: { location: "https://cdn4.example.com/m.json" } },
      "https://cdn4.example.com/m.json": { status: 200, bodyText: okMf }
    })).ok, false);
    for (const badLoc of [
      "http://cdn.example.com/m.json", "http://127.0.0.1/m.json", "https://127.0.0.1/m.json",
      "https://169.254.169.254/m.json", "https://[::1]/m.json", "https://[fe80::1]/m.json"
    ]) {
      assert.equal((await runRedirectCase({
        "https://ota.example.com/m.json": { status: 302, headers: { location: badLoc } }
      })).ok, false, `Must reject manifest redirect to ${badLoc}`);
    }
  });

  /* 3. Default OhosFileStore, StreamingSha256 FIPS parity & requestInStream adapter (R1 P0-1) */
  await test("3_DEFAULT_FILESTORE_SHA256_AND_STREAM_HTTP", async () => {
    for (const sample of [
      Buffer.alloc(0),
      Buffer.from("abc"),
      Buffer.alloc(55, 0x41),
      Buffer.alloc(56, 0x42),
      Buffer.alloc(64, 0x43),
      Buffer.alloc(65, 0x44),
      Buffer.from("鸿蒙原生系统更新流式校验🧪", "utf8"),
      crypto.randomBytes(1500000)
    ]) {
      const h = new onlineMod.StreamingSha256();
      for (let off = 0; off < sample.length; off += 65536) {
        const slice = sample.subarray(off, Math.min(sample.length, off + 65536));
        h.update(new Uint8Array(slice.buffer, slice.byteOffset, slice.byteLength));
      }
      assert.equal(h.digestHex(), crypto.createHash("sha256").update(sample).digest("hex"));
    }

    const memFiles = new Map();
    let nextFd = 10;
    const fds = new Map();
    mockRt.fsImpl = {
      OpenMode: { READ_ONLY: 0, READ_WRITE: 2, CREATE: 0x40, TRUNC: 0x200, APPEND: 0x400 },
      accessSync(p) { return memFiles.has(p); },
      mkdirSync() {},
      statSync(p) { return { size: (memFiles.get(p) || Buffer.alloc(0)).length }; },
      openSync(p, flags) {
        if (flags & 0x200) memFiles.set(p, Buffer.alloc(0));
        else if (!memFiles.has(p) && (flags & 0x40)) memFiles.set(p, Buffer.alloc(0));
        const fd = nextFd++;
        fds.set(fd, { p, append: Boolean(flags & 0x400) });
        return { fd };
      },
      writeSync(fd, data) {
        const ent = fds.get(fd);
        const chunk = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(new Uint8Array(data));
        const cur = memFiles.get(ent.p) || Buffer.alloc(0);
        memFiles.set(ent.p, Buffer.concat([cur, chunk]));
        return chunk.length;
      },
      readSync(fd, ab, opts) {
        const ent = fds.get(fd);
        const cur = memFiles.get(ent.p) || Buffer.alloc(0);
        const off = opts?.offset || 0;
        const len = Math.min(opts?.length || cur.length, Math.max(0, cur.length - off));
        if (len <= 0) return 0;
        new Uint8Array(ab).set(cur.subarray(off, off + len), 0);
        return len;
      },
      readTextSync(p) { return memFiles.get(p).toString("utf8"); },
      fsyncSync() {},
      closeSync(f) { fds.delete(f.fd); },
      renameSync(a, b) { memFiles.set(b, memFiles.get(a)); memFiles.delete(a); },
      unlinkSync(p) { memFiles.delete(p); }
    };
    const store = new onlineMod.OhosFileStore();
    const bigBuf = crypto.randomBytes(200000);
    const w = await store.openWrite("/data/ota/test.part", false);
    await w.write(new Uint8Array(bigBuf.subarray(0, 100000)));
    await w.write(new Uint8Array(bigBuf.subarray(100000)));
    await w.close();
    assert.equal(await store.sha256File("/data/ota/test.part"), crypto.createHash("sha256").update(bigBuf).digest("hex"));

    let usedRequest = false, usedStream = false;
    mockRt.httpImpl = {
      createHttp() {
        const listeners = new Map();
        return {
          on(ev, cb) { listeners.set(ev, cb); },
          off(ev) { listeners.delete(ev); },
          destroy() {},
          async request() { usedRequest = true; throw new Error("must not call request()"); },
          async requestInStream() {
            usedStream = true;
            listeners.get("headersReceive")?.({ statusCode: 200, "content-type": "application/json" });
            listeners.get("dataReceive")?.(new TextEncoder().encode('{"ok":true}').buffer);
            return 200;
          }
        };
      }
    };
    const tr = new onlineMod.OhosHttpTransport();
    const res = await tr.get({ url: "http://127.0.0.1/m.json", headers: {}, timeoutMs: 2000, maxBytes: 1024 });
    assert.equal(usedRequest, false);
    assert.equal(usedStream, true);
    assert.equal(res.bodyText, '{"ok":true}');

    mockRt.httpImpl = {
      createHttp() {
        const listeners = new Map();
        return {
          on(ev, cb) { listeners.set(ev, cb); },
          off(ev) { listeners.delete(ev); },
          destroy() {},
          async requestInStream() {
            listeners.get("headersReceive")?.({ statusCode: 200 });
            listeners.get("dataReceive")?.(new Uint8Array(2048).buffer);
            return 200;
          }
        };
      }
    };
    await assert.rejects(
      () => tr.get({ url: "http://127.0.0.1/big.json", headers: {}, timeoutMs: 2000, maxBytes: 1024 }),
      /invalid_manifest/
    );
    mockRt.fsImpl = null;
    mockRt.httpImpl = null;
  });

  /* 4. Real Loopback HTTP: 12a4bb3b 3a-3f + R1 first-cancel resume + 200 ignore Range + dual-key */
  await test("4_LOOPBACK_HTTP_RANGE_RESUME_ONHEADERS_AND_DUAL_KEY", async () => {
    const tmpBase = path.join(os.homedir(), ".cache/paeonia-tmp");
    fs.mkdirSync(tmpBase, { recursive: true });
    const tmpDir = fs.mkdtempSync(path.join(tmpBase, "ota_ui_r2_"));
    const payload = crypto.randomBytes(65536);
    const payloadSha = crypto.createHash("sha256").update(payload).digest("hex");
    const pkgName = "dijun-hmos-7.0.0.130.sp10-alpha.2.sota";

    let etag = '"etag-v1"';
    let serveTampered = false;
    let corruptContentRange = false;
    let force200OnRange = false;
    let force416Once = false;
    let manifestVCode = 700130102;
    let manifestMinVCode = 700130021;
    let lastRangeHeader = "";
    let lastIfRangeHeader = "";
    let requestCount = 0;

    const server = http.createServer((req, res) => {
      requestCount++;
      if (req.url === "/manifest.json") {
        const body = JSON.stringify(makeManifest({
          version_code: manifestVCode,
          min_version_code: manifestMinVCode,
          package_filename: pkgName,
          download_url: pkgName,
          package_size_bytes: payload.length,
          package_sha256: payloadSha
        }));
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
        res.end(body);
        return;
      }
      if (req.url === "/" + pkgName) {
        const data = serveTampered ? Buffer.from(payload) : payload;
        if (serveTampered) data[123] ^= 0xff;
        const range = req.headers.range;
        lastRangeHeader = String(range || "");
        lastIfRangeHeader = String(req.headers["if-range"] || "");

        if (range && force200OnRange) {
          force200OnRange = false;
          res.writeHead(200, { "Content-Length": data.length, ETag: etag });
          res.end(data);
          return;
        }
        if (range && force416Once) {
          force416Once = false;
          res.writeHead(416, { "Content-Range": `bytes */${data.length}` });
          res.end();
          return;
        }
        if (range) {
          const ifRange = req.headers["if-range"];
          if (ifRange && ifRange !== etag) {
            res.writeHead(200, { "Content-Length": data.length, ETag: etag });
            res.end(data);
            return;
          }
          const m = /^bytes=(\d+)-$/.exec(String(range));
          const start = m ? Number(m[1]) : 0;
          const crStart = corruptContentRange ? Math.max(0, start - 10) : start;
          corruptContentRange = false;
          const slice = data.subarray(start);
          res.writeHead(206, {
            "Content-Type": "application/octet-stream",
            "Content-Range": `bytes ${crStart}-${data.length - 1}/${data.length}`,
            "Content-Length": slice.length,
            ETag: etag
          });
          res.end(slice);
          return;
        }
        res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": data.length, ETag: etag });
        res.write(data.subarray(0, 16384));
        setTimeout(() => { res.end(data.subarray(16384)); }, 25);
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    const manifestUrl = `http://127.0.0.1:${port}/manifest.json`;
    const fileStore = createNodeFileStore();
    const client = new onlineMod.OtaOnlineClient({ http: createNodeHttpTransport(), fileStore });

    try {
      /* 3a. Newer / same / downgrade / below min_version_tuple (12a4bb3b) */
      const chkNew = await client.checkForUpdate(manifestUrl, [7, 0, 0, 130, 2, 1, 0, 1], "525F1DFB");
      assert.equal(chkNew.ok, true);
      assert.equal(chkNew.hasUpdate, true);
      assert.equal(chkNew.isCrossKey, false);
      assert.equal((await client.checkForUpdate(manifestUrl, [7, 0, 0, 130, 10, 1, 0, 2], "525F1DFB")).hasUpdate, false);
      const chkDown = await client.checkForUpdate(manifestUrl, [7, 0, 0, 130, 10, 1, 3, 0], "525F1DFB");
      assert.equal(chkDown.ok, false);
      assert.equal(chkDown.errorCode, "rollback_blocked");
      const chkTooOld = await client.checkForUpdate(manifestUrl, [7, 0, 0, 130, 1, 1, 0, 1], "525F1DFB");
      assert.equal(chkTooOld.ok, false);
      assert.equal(chkTooOld.errorCode, "rollback_blocked");

      /* Dual-key version_code checks incl. R2 P1-2 equal version_code with higher tuple */
      manifestMinVCode = 0;
      manifestVCode = 45;
      assert.equal((await client.checkForUpdate(manifestUrl, [7, 0, 0, 130, 10, 1, 0, 2], "525F1DFB", 44)).hasUpdate, true);
      manifestVCode = 44;
      assert.equal((await client.checkForUpdate(manifestUrl, [7, 0, 0, 130, 10, 1, 0, 2], "525F1DFB", 44)).hasUpdate, false);
      const eqCodeHigherTuple = await client.checkForUpdate(manifestUrl, [7, 0, 0, 130, 2, 1, 0, 1], "525F1DFB", 44);
      assert.equal(eqCodeHigherTuple.ok, false, "Higher tuple with equal version_code MUST be blocked");
      assert.equal(eqCodeHigherTuple.errorCode, "rollback_blocked");
      manifestVCode = 43;
      assert.equal((await client.checkForUpdate(manifestUrl, [7, 0, 0, 130, 10, 1, 0, 2], "525F1DFB", 44)).errorCode, "rollback_blocked");

      manifestVCode = 700130102;
      manifestMinVCode = 700130021;
      const mf = chkNew.manifest;
      const dlDir = path.join(tmpDir, "dl");
      const finalFile = path.join(dlDir, pkgName);
      const partFile = finalFile + ".part";
      const metaFile = finalFile + ".part.meta";

      /* First-run cancel persists .part.meta and resumes cleanly */
      let cancelNow = false;
      const firstCancel = await client.downloadPackage(mf, dlDir, {
        shouldCancel: () => cancelNow,
        onProgress: (p) => { if (p.downloadedBytes >= 16384) cancelNow = true; }
      });
      assert.equal(firstCancel.ok, false);
      assert.equal(firstCancel.errorCode, "cancelled");
      assert.equal(fs.existsSync(metaFile), true);
      assert.equal(fs.existsSync(partFile), true);
      const firstPartLen = fs.statSync(partFile).size;
      assert.ok(firstPartLen > 0 && firstPartLen < payload.length);
      const firstResumed = await client.downloadPackage(mf, dlDir);
      assert.equal(firstResumed.ok, true);
      assert.equal(firstResumed.resumedFromBytes, firstPartLen);
      assert.equal(firstResumed.sha256, payloadSha);
      assert.deepEqual(fs.readFileSync(finalFile), payload);

      /* 3b. Real Range resume from 20000 bytes with matching ETag & If-Range (12a4bb3b) */
      fs.unlinkSync(finalFile);
      fs.mkdirSync(dlDir, { recursive: true });
      fs.writeFileSync(partFile, payload.subarray(0, 20000));
      fs.writeFileSync(metaFile, JSON.stringify({
        url: mf.download_url, sha256: payloadSha, totalSize: payload.length, etag: '"etag-v1"', lastModified: ""
      }));
      const resumed = await client.downloadPackage(mf, dlDir);
      assert.equal(resumed.ok, true);
      assert.equal(resumed.resumedFromBytes, 20000);
      assert.equal(lastRangeHeader, "bytes=20000-");
      assert.equal(lastIfRangeHeader, '"etag-v1"');
      assert.equal(resumed.sha256, payloadSha);
      assert.deepEqual(fs.readFileSync(finalFile), payload);
      assert.equal(fs.existsSync(partFile), false);
      assert.equal(fs.existsSync(metaFile), false);

      /* Server ignores Range and replies 200 -> truncates cleanly */
      fs.unlinkSync(finalFile);
      fs.writeFileSync(partFile, Buffer.alloc(12000, 0xAA));
      fs.writeFileSync(metaFile, JSON.stringify({
        url: mf.download_url, sha256: payloadSha, totalSize: payload.length, etag: '"etag-v1"', lastModified: ""
      }));
      force200OnRange = true;
      const from200 = await client.downloadPackage(mf, dlDir);
      assert.equal(from200.ok, true);
      assert.equal(from200.resumedFromBytes, 0);
      assert.deepEqual(fs.readFileSync(finalFile), payload);

      /* 3c. ETag mismatch triggers clean restart from 0 (12a4bb3b) */
      fs.unlinkSync(finalFile);
      etag = '"etag-v2"';
      fs.writeFileSync(partFile, Buffer.alloc(10000, 0x55));
      fs.writeFileSync(metaFile, JSON.stringify({
        url: mf.download_url, sha256: payloadSha, totalSize: payload.length, etag: '"etag-v1"', lastModified: ""
      }));
      const restarted = await client.downloadPackage(mf, dlDir);
      assert.equal(restarted.ok, true);
      assert.equal(restarted.resumedFromBytes, 0);
      assert.deepEqual(fs.readFileSync(finalFile), payload);

      /* 3d. Corrupt Content-Range offset discards & restarts cleanly */
      fs.unlinkSync(finalFile);
      corruptContentRange = true;
      fs.writeFileSync(partFile, payload.subarray(0, 10000));
      fs.writeFileSync(metaFile, JSON.stringify({
        url: mf.download_url, sha256: payloadSha, totalSize: payload.length, etag: '"etag-v2"', lastModified: ""
      }));
      assert.equal((await client.downloadPackage(mf, dlDir)).ok, true);
      assert.deepEqual(fs.readFileSync(finalFile), payload);

      /* 3e. 416 Range Not Satisfiable recovers cleanly */
      fs.unlinkSync(finalFile);
      force416Once = true;
      fs.writeFileSync(partFile, payload.subarray(0, 5000));
      fs.writeFileSync(metaFile, JSON.stringify({
        url: mf.download_url, sha256: payloadSha, totalSize: payload.length, etag: '"etag-v2"', lastModified: ""
      }));
      assert.equal((await client.downloadPackage(mf, dlDir)).ok, true);
      assert.deepEqual(fs.readFileSync(finalFile), payload);

      /* 3f. Tampered payload triggers checksum_mismatch & removes .part/.part.meta/final */
      fs.unlinkSync(finalFile);
      serveTampered = true;
      const bad = await client.downloadPackage(mf, dlDir);
      assert.equal(bad.ok, false);
      assert.equal(bad.errorCode, "checksum_mismatch");
      assert.equal(fs.existsSync(partFile), false);
      assert.equal(fs.existsSync(metaFile), false);
      assert.equal(fs.existsSync(finalFile), false);
      assert.ok(requestCount >= 6);
    } finally {
      server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  /* 5. Local .sota Path Validation - full 12a4bb3b 2 positive + 13 negative boundaries */
  await test("5_LOCAL_SOTA_PATH_VALIDATION", () => {
    assert.equal(verMod.validateLocalSotaPath("/data/ota_package/update-sp10.sota").ok, true);
    assert.equal(verMod.validateLocalSotaPath("/storage/media/100/local/files/Download/pkg.sota").ok, true);
    for (const bad of [
      "",
      "relative/update.sota",
      "/data/ota_package/../evil.sota",
      "/data/ota_package//double.sota",
      "/data/ota_package/bad\\name.sota",
      "/data/ota_package/update.zip",
      "/data/ota_package/update.SOTA",
      "/data/ota_package/.sota",
      "/data/ota_package/.hidden.sota",
      "/data/ota_package/a;id.sota",
      "/data/ota_package/a\nb.sota",
      "/dev/block/by-name/super.sota",
      "/data/" + "a".repeat(520) + ".sota"
    ]) {
      assert.equal(verMod.validateLocalSotaPath(bad).ok, false, `Must reject path: ${bad}`);
    }
  });

  /* 6. All 24 Error Codes, UTF-8 Roundtrip & IPC Framing (12a4bb3b + R1 P0-4) */
  await test("6_ERRORS_24_UTF8_AND_IPC_FRAMING", async () => {
    const expected24 = [
      "none", "busy", "unauthorized", "invalid_request", "invalid_path", "pkg_not_found",
      "sig_verify_failed", "merkle_mismatch", "rollback_blocked", "cross_key_missing_atomic",
      "blacklist_blocked", "super_extent_overlap", "super_space_insufficient", "thermal_overheat",
      "low_battery", "boot_ctrl_failed", "io_error", "cancelled", "not_ready_for_reboot",
      "daemon_offline", "timeout", "checksum_mismatch", "download_failed", "invalid_manifest"
    ];
    assert.deepEqual([...errMod.OTA_ERROR_CODES], expected24);
    assert.equal(errMod.getAllOtaErrors().length, 24);
    const rawLeakRe = /\b(?:rc|errno|code)\s*=|\berrno\b|HTTP\s+\d{3}|\/dev\/unix|Fail-Closed|\bJSON\b/i;
    for (const c of expected24) {
      const e = errMod.getOtaError(c);
      assert.ok(e.title.length > 0 && e.message.length > 0);
      for (const s of [e.title, e.message, e.suggestion]) {
        assert.equal(s.includes("\u00b7"), false);
        assert.equal(s.includes("\u30fb"), false);
        assert.equal(rawLeakRe.test(s), false, `Raw leak in ${c}: ${s}`);
      }
    }

    assert.equal(brMod.OTA_IPC_SOCKET_PATH, "/dev/unix/socket/dijun/ota.v1");
    assert.equal(brMod.OTA_IPC_MAX_LINE_BYTES, 4096);
    assert.deepEqual([...brMod.OTA_COMMANDS], ["get_status", "inspect_package", "start_update", "cancel_update", "request_reboot"]);
    assert.deepEqual([...brMod.OTA_STATES], ["idle", "checking", "verifying", "flashing_small", "flashing_super", "staging_recovery", "pending_reboot", "failed", "cancelled"]);
    assert.deepEqual([...brMod.OTA_MODES], ["none", "live_ab", "recovery_handoff"]);

    const sample = "系统更新预检通过✅中文路径/升级包.sota";
    const encBytes = brMod.encodeUtf8(sample);
    assert.equal(brMod.decodeUtf8Fallback(encBytes), sample);
    assert.equal(brMod.decodeUtf8(encBytes), sample);
    assert.throws(() => brMod.decodeUtf8Fallback(new Uint8Array([0xFF, 0xFE])));

    const baseReq = { cmd: "inspect_package", path: "/data/.sota" };
    const overhead = brMod.encodeUtf8(JSON.stringify(baseReq)).byteLength;
    const exactOkPath = "/data/" + "a".repeat(4095 - overhead) + ".sota";
    assert.equal(brMod.encodeUtf8(JSON.stringify({ cmd: "inspect_package", path: exactOkPath })).byteLength, 4095);
    assert.equal(brMod.encodeOtaRequestLine({ cmd: "inspect_package", path: exactOkPath }).ok, true);
    const overPath = "/data/" + "a".repeat(4096 - overhead) + ".sota";
    assert.equal(brMod.encodeOtaRequestLine({ cmd: "inspect_package", path: overPath }).ok, false);
    assert.equal(brMod.encodeOtaRequestLine({ cmd: "inspect_package", path: "/data/a\nb.sota" }).ok, false);
    assert.equal(brMod.decodeOtaResponseLine("x".repeat(4097)).ok, false);
    assert.equal(brMod.decodeOtaResponseLine('{"ok":true}\n{"ok":false}').ok, false);

    let sent = 0;
    const br = new brMod.OtaBridge({
      transport: { async sendLine() { sent++; return JSON.stringify({ ok: true, state: "idle", mode: "none" }); } }
    });
    const denied = await br.requestReboot(false);
    assert.equal(denied.ok, false);
    assert.equal(denied.errorCode, "not_ready_for_reboot");
    assert.equal(sent, 0, "requestReboot(false) must never send IPC frame");

    let sentFrameLen = 0;
    mockRt.socketImpl = {
      constructLocalSocketInstance() {
        const listeners = new Map();
        return {
          on(ev, cb) { listeners.set(ev, cb); },
          async connect() {},
          async send(opts) {
            const buf = new Uint8Array(opts.data);
            sentFrameLen = buf.byteLength;
            assert.equal(buf[buf.byteLength - 1], 0x0A);
            const replyBuf = new TextEncoder().encode(JSON.stringify({ ok: true, state: "idle", mode: "none", stage_label: "中文回显就绪" }) + "\n");
            listeners.get("message")?.({ message: replyBuf.buffer });
          },
          async close() {}
        };
      }
    };
    const st = await new brMod.OtaBridge().getStatus();
    assert.equal(st.ok, true);
    assert.equal(st.data.stage_label, "中文回显就绪");
    assert.ok(sentFrameLen <= 4096);
    mockRt.socketImpl = null;
  });

  /* 7. Full Controller State Machine E2E (12a4bb3b 6a-6e + R1 P0-5/P0-6/P1-1) */
  await test("7_CONTROLLER_STATE_MACHINE_E2E", async () => {
    function makeMockDaemon(initial) {
      const st = {
        state: "idle", mode: "none", progress: 0, error_code: "none",
        current_version: "7.0.0.130.sp2-alpha.1", current_version_tuple: [7, 0, 0, 130, 2, 1, 0, 1],
        current_version_code: 700130021, current_key_fp: "525F1DFB", active_slot: "_b", target_slot: "_a",
        battery_pct: 85, temp_deci_c: 340, throttled: false, can_reboot: false, ...initial
      };
      const cmds = [];
      let nextInspect = null, startFault = null, throwNext = false, rejectCancel = false;
      let slowGetStatusResolve = null, slowInspectResolve = null;

      const transport = {
        async sendLine(line) {
          const req = JSON.parse(line);
          cmds.push(req);
          if (throwNext) { throwNext = false; throw new Error("boom"); }
          if (req.cmd === "get_status") {
            if (slowGetStatusResolve) return new Promise((r) => { slowGetStatusResolve = r; });
            return JSON.stringify({ ok: true, ...st });
          }
          if (req.cmd === "inspect_package") {
            if (slowInspectResolve) {
              return new Promise((r) => { slowInspectResolve = () => r(JSON.stringify({ ok: true, ...st, package: nextInspect })); });
            }
            if (nextInspect && nextInspect.error_code) {
              return JSON.stringify({ ok: false, state: "failed", mode: "none", error_code: nextInspect.error_code });
            }
            return JSON.stringify({ ok: true, ...st, package: nextInspect });
          }
          if (req.cmd === "start_update") {
            if (startFault) {
              st.state = "failed"; st.error_code = startFault;
              return JSON.stringify({ ok: false, ...st });
            }
            st.state = nextInspect?.is_cross_key ? "staging_recovery" : "flashing_small";
            st.mode = nextInspect?.is_cross_key ? "recovery_handoff" : "live_ab";
            st.progress = 20; st.error_code = "none";
            return JSON.stringify({ ok: true, ...st });
          }
          if (req.cmd === "cancel_update") {
            if (rejectCancel) return JSON.stringify({ ok: false, ...st, error_code: "busy" });
            st.state = "cancelled"; st.error_code = "cancelled";
            return JSON.stringify({ ok: true, ...st });
          }
          if (req.cmd === "request_reboot") {
            if (st.state !== "pending_reboot" || req.confirm !== true) {
              return JSON.stringify({ ok: false, ...st, error_code: "not_ready_for_reboot" });
            }
            return JSON.stringify({ ok: true, ...st, reboot_accepted: true });
          }
          return JSON.stringify({ ok: false, error_code: "invalid_request" });
        }
      };
      return {
        st, cmds, bridge: new brMod.OtaBridge({ transport }),
        setNextInspect(v) { nextInspect = v; },
        setStartFault(v) { startFault = v; },
        setRejectCancel(v) { rejectCancel = v; },
        armThrow() { throwNext = true; },
        armSlowStatus() { slowGetStatusResolve = () => {}; },
        resolveSlowStatus(payload) { if (slowGetStatusResolve) { const fn = slowGetStatusResolve; slowGetStatusResolve = null; fn(payload); } },
        armSlowInspect() { slowInspectResolve = () => {}; },
        resolveSlowInspect() { if (slowInspectResolve) { const fn = slowInspectResolve; slowInspectResolve = null; fn(); } }
      };
    }

    /* 6a. Same-key live_ab -> throttled -> pending_reboot -> confirm gate */
    const d1 = makeMockDaemon({});
    const c1 = new ctrlMod.OtaController({ bridge: d1.bridge });
    await c1.refreshStatus();
    assert.equal(c1.getState().daemonOnline, true);
    assert.equal(c1.openRebootConfirm(), false);
    const validDelta = {
      version: "7.0.0.130.sp10-alpha.2", version_tuple: [7, 0, 0, 130, 10, 1, 0, 2], version_code: 700130102,
      package_mode: "samekey_delta", is_cross_key: false, requires_atomic_multi: false,
      signing_key_fp: "525F1DFB", source_key_fp: "525F1DFB", package_size_bytes: 120 * 1024 * 1024
    };
    d1.setNextInspect(validDelta);
    await c1.inspectLocalPackage("/data/ota_package/delta.sota");
    assert.equal(c1.getState().isCrossKey, false);
    assert.equal(c1.getState().planHint, ctrlMod.SAME_KEY_HINT_TEXT);
    await c1.startUpdate();
    assert.equal(c1.getState().state, "flashing_small");
    assert.equal(c1.getState().mode, "live_ab");
    d1.st.state = "flashing_super"; d1.st.progress = 72; d1.st.throttled = true; d1.st.temp_deci_c = 455;
    await c1.pollStatus();
    assert.equal(c1.getState().throttled, true);
    assert.equal(c1.getState().progress, 72);

    /* P1-1 cancel rejection respected */
    d1.setRejectCancel(true);
    await c1.cancelUpdate();
    assert.equal(c1.getState().state, "flashing_super");
    assert.equal(c1.getState().error.code, "busy");
    d1.setRejectCancel(false);

    /* P1-1 pending_reboot with can_reboot=false blocked */
    d1.st.state = "pending_reboot"; d1.st.progress = 100; d1.st.can_reboot = false;
    await c1.pollStatus();
    assert.equal(c1.getState().canReboot, false);
    assert.equal(c1.openRebootConfirm(), false);
    assert.equal(await c1.confirmReboot(), false);
    d1.st.can_reboot = true;
    await c1.pollStatus();
    assert.equal(c1.getState().canReboot, true);
    assert.equal(c1.openRebootConfirm(), true);
    assert.equal(await c1.confirmReboot(), true);
    assert.equal(d1.cmds.filter((x) => x.cmd === "request_reboot").length, 1);

    /* 6b. Cross-key recovery_handoff highlight */
    const d2 = makeMockDaemon({});
    const c2 = new ctrlMod.OtaController({ bridge: d2.bridge });
    await c2.refreshStatus();
    d2.setNextInspect({
      version: "7.0.0.130.sp10-alpha.3", version_tuple: [7, 0, 0, 130, 10, 1, 0, 3], version_code: 700130103,
      package_mode: "crosskey_full5", is_cross_key: true, requires_atomic_multi: true,
      signing_key_fp: "ABCD1234", source_key_fp: "525F1DFB", package_size_bytes: 2 * 1024 * 1024 * 1024
    });
    await c2.inspectLocalPackage("/data/ota_package/full-crosskey.sota");
    assert.equal(c2.getState().isCrossKey, true);
    assert.equal(c2.getState().mode, "recovery_handoff");
    assert.equal(c2.getState().planHint, ctrlMod.CROSS_KEY_HINT_TEXT);
    await c2.startUpdate();
    assert.equal(c2.getState().state, "staging_recovery");

    /* 6c. Guarded startFaults + rollback_blocked (12a4bb3b) */
    for (const fault of ["thermal_overheat", "low_battery", "blacklist_blocked", "cross_key_missing_atomic", "super_extent_overlap", "super_space_insufficient"]) {
      d1.st.state = "idle"; d1.setStartFault(fault); d1.setNextInspect(validDelta);
      await c1.inspectLocalPackage("/data/ota_package/delta.sota");
      await c1.startUpdate();
      assert.equal(c1.getState().state, "failed", `Expected failed for ${fault}`);
      assert.equal(c1.getState().error.code, fault);
      assert.equal(c1.getState().isBusy, false);
    }
    d1.st.state = "idle"; d1.setStartFault(null);
    d1.setNextInspect({ version: "7.0.0.130.sp1-alpha.1", version_tuple: [7, 0, 0, 130, 1, 1, 0, 1], signing_key_fp: "525F1DFB" });
    await c1.inspectLocalPackage("/data/ota_package/old.sota");
    assert.equal(c1.getState().error.code, "rollback_blocked");

    /* P0-5 stale preview clear + onLocalPathChanged */
    d1.setNextInspect(validDelta);
    await c1.inspectLocalPackage("/data/ota_package/good.sota");
    assert.equal(c1.getState().canStartUpdate, true);
    await c1.inspectLocalPackage("relative/bad.zip");
    assert.equal(c1.getState().inspectedPackage, null);
    assert.equal(c1.getState().canStartUpdate, false);
    assert.equal(c1.getState().targetVersionDisplay, "");
    await c1.inspectLocalPackage("/data/ota_package/good.sota");
    c1.onLocalPathChanged();
    assert.equal(c1.getState().inspectedPackage, null);

    /* P0-6 refreshStatus() during busy inspect MUST NOT bump opGen */
    d1.armSlowInspect();
    const inspP = c1.inspectLocalPackage("/data/ota_package/slow.sota");
    const genDuring = c1.getState().opGen;
    const statusHitsBefore = d1.cmds.filter((x) => x.cmd === "get_status").length;
    await c1.refreshStatus();
    assert.equal(c1.getState().opGen, genDuring);
    assert.equal(d1.cmds.filter((x) => x.cmd === "get_status").length, statusHitsBefore);
    d1.resolveSlowInspect();
    await inspP;
    assert.ok(c1.getState().inspectedPackage !== null);

    /* 6d. Async exception never deadlocks isBusy */
    d1.st.state = "idle"; d1.armThrow();
    await c1.refreshStatus();
    assert.equal(c1.getState().isBusy, false);

    /* 6e. opGen cancel race ignores delayed stale response */
    const d3 = makeMockDaemon({});
    const c3 = new ctrlMod.OtaController({ bridge: d3.bridge });
    d3.armSlowStatus();
    const slowP = c3.refreshStatus();
    await c3.cancelUpdate();
    assert.equal(c3.getState().state, "cancelled");
    assert.equal(c3.getState().isBusy, false);
    d3.resolveSlowStatus(JSON.stringify({ ok: true, state: "pending_reboot", mode: "live_ab", progress: 100, can_reboot: true }));
    await slowP;
    assert.equal(c3.getState().state, "cancelled");
    assert.equal(c3.getState().canReboot, false);

    /* Default OhosFilePickerAdapter with file:// URI */
    mockRt.pickerImpl = { DocumentViewPicker: class { async select() { return ["file://docs/data/ota_package/picked%20v2.sota"]; } } };
    const pr = await new ctrlMod.OhosFilePickerAdapter().pickLocalSota(undefined);
    assert.equal(pr.ok, true);
    assert.equal(pr.path, "/data/ota_package/picked v2.sota");
    mockRt.pickerImpl = null;
  });

  /* 8. ViewPU Render/Lifecycle/Polling/Hygiene (12a4bb3b + R1) + ALL R2 P0x3/P1x2 Regressions */
  await test("8_VIEWPU_HYGIENE_AND_R2_HARDENING", async () => {
    /* R2-P0-1a: OhosHttpTransport without statusCode fails closed with zero RAM buffering */
    for (const emitHeader of [false, true]) {
      let destroyed = false, onDataCalls = 0;
      mockRt.httpImpl = {
        createHttp() {
          const listeners = new Map();
          return {
            on(ev, cb) { listeners.set(ev, cb); },
            off(ev) { listeners.delete(ev); },
            destroy() { destroyed = true; },
            async requestInStream() {
              if (emitHeader) listeners.get("headersReceive")?.({ "content-type": "application/octet-stream" });
              listeners.get("dataReceive")?.(new Uint8Array(4096).buffer);
              return 200;
            }
          };
        }
      };
      await assert.rejects(
        () => new onlineMod.OhosHttpTransport().get({
          url: "http://127.0.0.1/pkg.sota", headers: {}, timeoutMs: 2000, maxBytes: 8192,
          onHeaders: () => "proceed",
          onData: () => { onDataCalls++; }
        }),
        /download_failed/
      );
      assert.equal(destroyed, true, "Missing statusCode stream MUST call destroy()");
      assert.equal(onDataCalls, 0, "Missing statusCode stream MUST NOT forward or buffer chunks");
    }

    /* R2-P0-1b: OhosHttpTransport enforces req.maxBytes on streaming body (200 & 206) and kills */
    for (const caseCfg of [
      { status: 200, cr: "", cap: 1024, chunkLen: 1500 },
      { status: 206, cr: "bytes 100-599/1000", cap: 1000, chunkLen: 600 }
    ]) {
      let destroyed = false;
      mockRt.httpImpl = {
        createHttp() {
          const listeners = new Map();
          return {
            on(ev, cb) { listeners.set(ev, cb); },
            off(ev) { listeners.delete(ev); },
            destroy() { destroyed = true; },
            async requestInStream() {
              const hdr = { statusCode: caseCfg.status };
              if (caseCfg.cr) hdr["content-range"] = caseCfg.cr;
              listeners.get("headersReceive")?.(hdr);
              listeners.get("dataReceive")?.(new Uint8Array(caseCfg.chunkLen).buffer);
              return caseCfg.status;
            }
          };
        }
      };
      await assert.rejects(
        () => new onlineMod.OhosHttpTransport().get({
          url: "http://127.0.0.1/pkg.sota", headers: {}, timeoutMs: 2000, maxBytes: caseCfg.cap,
          onHeaders: () => "proceed",
          onData: () => {}
        }),
        /checksum_mismatch/
      );
      assert.equal(destroyed, true, "Oversize streaming body MUST call destroy()");
    }

    /* R2-P0-2a: OhosHttpTransport intercepts 301/302/307 and statusless Location without following */
    for (const hdrObj of [
      { statusCode: 301, location: "http://127.0.0.1/evil.sota" },
      { statusCode: 302, location: "http://169.254.169.254/latest" },
      { statusCode: 307, location: "https://cdn2.example.com/pkg.sota" },
      { location: "http://127.0.0.1/auto-redir.sota" }
    ]) {
      let destroyed = false;
      mockRt.httpImpl = {
        createHttp() {
          const listeners = new Map();
          return {
            on(ev, cb) { listeners.set(ev, cb); },
            off(ev) { listeners.delete(ev); },
            destroy() { destroyed = true; },
            async requestInStream() {
              listeners.get("headersReceive")?.(hdrObj);
              throw new Error("aborted_after_kill");
            }
          };
        }
      };
      const r = await new onlineMod.OhosHttpTransport().get({
        url: "https://ota.example.com/pkg.sota", headers: {}, timeoutMs: 2000, maxBytes: 4096,
        disableRedirects: true,
        onHeaders: () => "ignore_body",
        onData: () => { throw new Error("must not receive redirect body"); }
      });
      assert.equal(destroyed, true);
      assert.ok(r.status >= 300 && r.status < 400);
      assert.equal(r.headers.location, hdrObj.location);
    }
    mockRt.httpImpl = null;

    /* R2-P0-1c/1d + R2-P0-2b + R2-P1-2a: downloadPackage oversize cleanup, drop preservation, 302 SSRF & 200 cleanup order */
    const tmpBase = path.join(os.homedir(), ".cache/paeonia-tmp");
    fs.mkdirSync(tmpBase, { recursive: true });
    const tmpDir = fs.mkdtempSync(path.join(tmpBase, "ota_r2_dl_"));
    const pkgBytes = crypto.randomBytes(8192);
    const pkgSha = crypto.createHash("sha256").update(pkgBytes).digest("hex");
    const r2Server = http.createServer((req, res) => {
      if (req.url === "/over200.sota") {
        res.writeHead(200, { "Content-Length": pkgBytes.length + 1024, ETag: '"e1"' });
        res.end(Buffer.concat([pkgBytes, Buffer.alloc(1024, 0x42)]));
        return;
      }
      if (req.url === "/over206.sota") {
        res.writeHead(206, { "Content-Range": `bytes 1000-${pkgBytes.length + 99}/${pkgBytes.length}`, ETag: '"e1"' });
        res.end(Buffer.concat([pkgBytes.subarray(1000), Buffer.alloc(100, 0x55)]));
        return;
      }
      if (req.url === "/drop.sota") {
        res.writeHead(200, { "Content-Length": pkgBytes.length, ETag: '"edrop"' });
        res.write(pkgBytes.subarray(0, 2048));
        setTimeout(() => { res.destroy(); }, 15);
        return;
      }
      if (req.url === "/err500.sota") {
        res.writeHead(500);
        res.end("boom");
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => r2Server.listen(0, "127.0.0.1", r));
    const r2Port = r2Server.address().port;
    const nodeCli = new onlineMod.OtaOnlineClient({ http: createNodeHttpTransport(), fileStore: createNodeFileStore() });

    try {
      const mkMf = (file) => makeManifest({
        package_filename: "r2.sota",
        download_url: `http://127.0.0.1:${r2Port}/${file}`,
        package_size_bytes: pkgBytes.length,
        package_sha256: pkgSha
      });
      const dlDir = path.join(tmpDir, "dl");
      const pf = path.join(dlDir, "r2.sota.part");
      const mtf = path.join(dlDir, "r2.sota.part.meta");

      /* 200 oversize (!resetNeeded) MUST abort & clean .part/.part.meta */
      const over200 = await nodeCli.downloadPackage(mkMf("over200.sota"), dlDir);
      assert.equal(over200.ok, false);
      assert.equal(over200.errorCode, "checksum_mismatch");
      assert.equal(fs.existsSync(pf), false);
      assert.equal(fs.existsSync(mtf), false);

      /* 206 oversize MUST abort & clean .part/.part.meta */
      fs.mkdirSync(dlDir, { recursive: true });
      fs.writeFileSync(pf, pkgBytes.subarray(0, 1000));
      fs.writeFileSync(mtf, JSON.stringify({ url: `http://127.0.0.1:${r2Port}/over206.sota`, sha256: pkgSha, totalSize: pkgBytes.length, etag: '"e1"', lastModified: "" }));
      const over206 = await nodeCli.downloadPackage(mkMf("over206.sota"), dlDir);
      assert.equal(over206.ok, false);
      assert.equal(over206.errorCode, "checksum_mismatch");
      assert.equal(fs.existsSync(pf), false);
      assert.equal(fs.existsSync(mtf), false);

      /* Clean mid-stream drop after validated 200 keeps valid .part/.part.meta for resume */
      const dropRes = await nodeCli.downloadPackage(mkMf("drop.sota"), dlDir);
      assert.equal(dropRes.ok, false);
      assert.equal(dropRes.errorCode, "download_failed");
      assert.equal(fs.existsSync(pf), true);
      assert.equal(fs.existsSync(mtf), true);

      /* 500 error header cleans dirty .part/.part.meta */
      const err500 = await nodeCli.downloadPackage(mkMf("err500.sota"), dlDir);
      assert.equal(err500.ok, false);
      assert.equal(fs.existsSync(pf), false);
      assert.equal(fs.existsSync(mtf), false);

      /* R2-P0-2b: downloadPackage + OhosHttpTransport blocks 302 downgrade & SSRF */
      mockRt.httpImpl = {
        createHttp() {
          const listeners = new Map();
          return {
            on(ev, cb) { listeners.set(ev, cb); },
            off(ev) { listeners.delete(ev); },
            destroy() {},
            async requestInStream() {
              listeners.get("headersReceive")?.({ statusCode: 302, location: "http://127.0.0.1/evil.sota" });
              throw new Error("killed");
            }
          };
        }
      };
      const dlSsrf = await new onlineMod.OtaOnlineClient({ http: new onlineMod.OhosHttpTransport(), fileStore: createNodeFileStore() })
        .downloadPackage(makeManifest({ download_url: "https://ota.example.com/pkg.sota", package_size_bytes: pkgBytes.length, package_sha256: pkgSha }), dlDir);
      assert.equal(dlSsrf.ok, false);
      mockRt.httpImpl = null;

      /* R2-P1-2a: Spy verifies 200 deletes stale .part BEFORE writing new .part.meta (even on zero-byte cancel) */
      const ops = [];
      const baseStore = createNodeFileStore();
      const spyStore = {
        exists: (p) => baseStore.exists(p),
        getSize: (p) => baseStore.getSize(p),
        readText: (p) => baseStore.readText(p),
        writeText: async (p, c) => { ops.push("writeText:" + path.basename(p)); return baseStore.writeText(p, c); },
        openWrite: async (p, a) => { ops.push("openWrite:" + path.basename(p) + ":" + a); return baseStore.openWrite(p, a); },
        rename: (a, b) => baseStore.rename(a, b),
        remove: async (p) => { ops.push("remove:" + path.basename(p)); return baseStore.remove(p); },
        sha256File: (p) => baseStore.sha256File(p)
      };
      fs.mkdirSync(dlDir, { recursive: true });
      fs.writeFileSync(pf, Buffer.alloc(500, 0x77));
      fs.writeFileSync(mtf, JSON.stringify({ url: "https://ota.example.com/pkg.sota", sha256: pkgSha, totalSize: pkgBytes.length, etag: '"old"', lastModified: "" }));
      const spyCli = new onlineMod.OtaOnlineClient({
        fileStore: spyStore,
        http: {
          async get(req) {
            req.onHeaders?.(200, { etag: '"new-etag"' });
            throw new Error("cancelled");
          }
        }
      });
      const zCancel = await spyCli.downloadPackage(
        makeManifest({ download_url: "https://ota.example.com/pkg.sota", package_size_bytes: pkgBytes.length, package_sha256: pkgSha }),
        dlDir,
        { shouldCancel: () => true }
      );
      assert.equal(zCancel.errorCode, "cancelled");
      const rmIdx = ops.indexOf("remove:dijun-hmos-7.0.0.130.sp10-alpha.2.sota.part");
      const wrIdx = ops.indexOf("writeText:dijun-hmos-7.0.0.130.sp10-alpha.2.sota.part.meta");
      assert.ok(rmIdx >= 0 && wrIdx >= 0 && rmIdx < wrIdx, `Expected remove .part before writeText .part.meta, got: ${ops.join(",")}`);
    } finally {
      r2Server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    /* R2-P1-2b: Controller local inspect enforces equal version_code & higher tuple block */
    const eqSt = {
      state: "idle", mode: "none", progress: 0, error_code: "none",
      current_version: "7.0.0.130.sp2", current_version_tuple: [7, 0, 0, 130, 2, 1, 3, 0],
      current_version_code: 44, current_key_fp: "525F1DFB", active_slot: "_b", target_slot: "_a",
      battery_pct: 90, temp_deci_c: 320, throttled: false, can_reboot: false
    };
    const eqCtrl = new ctrlMod.OtaController({
      bridge: new brMod.OtaBridge({
        transport: {
          async sendLine(line) {
            const req = JSON.parse(line);
            if (req.cmd === "get_status") return JSON.stringify({ ok: true, ...eqSt });
            return JSON.stringify({
              ok: true, ...eqSt,
              package: { version: "7.0.0.130.sp10", version_tuple: [7, 0, 0, 130, 10, 1, 3, 0], version_code: 44, signing_key_fp: "525F1DFB" }
            });
          }
        }
      })
    });
    await eqCtrl.refreshStatus();
    await eqCtrl.inspectLocalPackage("/data/ota_package/eq-code.sota");
    assert.equal(eqCtrl.getState().error.code, "rollback_blocked");
    assert.equal(eqCtrl.getState().inspectedPackage, null);

    /* R2-P1-1: During active flashing states (isBusy=false!), ALL mutating entries & 4 page buttons are blocked */
    let curState = "flashing_super";
    let statusCalls = 0;
    safeBus.setDarkMode(false);
    const page = new pageMod.SoftwareUpdatePage(undefined, {}, undefined, {
      bridge: new brMod.OtaBridge({
        transport: {
          async sendLine(line) {
            const req = JSON.parse(line);
            if (req.cmd === "get_status") {
              statusCalls++;
              return JSON.stringify({
                ok: true, state: curState, mode: "recovery_handoff", progress: curState === "pending_reboot" ? 100 : 40,
                current_version: "7.0.0.130.sp2", current_version_tuple: [7, 0, 0, 130, 2, 1, 3, 0],
                current_key_fp: "525F1DFB", active_slot: "_b", target_slot: "_a",
                is_cross_key: true, battery_pct: 88, temp_deci_c: 445, throttled: true,
                can_reboot: curState === "pending_reboot"
              });
            }
            return JSON.stringify({ ok: true, state: curState });
          }
        }
      })
    });
    render(page);
    assert.equal(page._root.props.backgroundColor, "#F1F3F5");
    safeBus.setDarkMode(true);
    assert.ok(page.updateDirtyElements() > 0);
    assert.equal(page._root.props.backgroundColor, "#000000");

    /* IME-safe TextInputs must not self-subscribe (12a4bb3b) */
    const inputs = collect(page._root, "TextInput");
    assert.equal(inputs.length, 2);
    inputs[0].props.onChange("http://192.168.1.201:8080/manifest.json");
    assert.equal(page._dirty.has(inputs[0].elmtId), false);
    inputs[1].props.onChange("/data/ota_package/test.sota");
    assert.equal(page._dirty.has(inputs[1].elmtId), false);

    page.aboutToAppear();
    await new Promise((r) => setTimeout(r, 30));
    page.updateDirtyElements();
    assert.ok(statusCalls >= 1);
    assert.ok(page.pollTimer !== undefined);
    assert.equal(page.controller.getState().isBusy, false);
    assert.equal(page.controller.isActive(), true);

    const flashGen = page.controller.getState().opGen;
    for (const label of ["检查更新", "下载并校验", "选择本地包", "校验安装包"]) {
      const btn = findBtn(page._root, label);
      assert.ok(btn, `Button ${label} must exist`);
      assert.equal(btn.props.enabled, false, `Button ${label} MUST be disabled while flashing`);
      btn.props.onClick();
    }
    await page.controller.checkOnlineUpdate("http://127.0.0.1/m.json");
    await page.controller.downloadAndInspectOnline();
    assert.equal(await page.controller.pickLocalPackagePath(undefined), "");
    await page.controller.inspectLocalPackage("/data/ota_package/other.sota");
    await page.controller.startUpdate();
    await page.controller.refreshStatus();
    assert.equal(page.controller.getState().opGen, flashGen, "Flashing guards MUST NOT bump opGen");
    assert.equal(page.controller.getState().state, "flashing_super");
    assert.ok(page.pollTimer !== undefined, "Polling timer MUST remain armed during flashing");

    /* Switch to pending_reboot -> pollTimer clears, buttons & modal work */
    curState = "pending_reboot";
    await page.controller.pollStatus();
    page.updateDirtyElements();
    assert.equal(page.pollTimer, undefined);
    const texts = allTexts(page._root);
    assert.ok(texts.some((t) => t.includes(ctrlMod.CROSS_KEY_HINT_TEXT)));
    assert.ok(texts.some((t) => t.includes(ctrlMod.THERMAL_THROTTLE_HINT_TEXT)));
    assert.ok(texts.some((t) => t.includes(ctrlMod.AUTO_ROLLBACK_HINT_TEXT)));

    const rebootBtn = findBtn(page._root, "立即重启切换新系统");
    assert.ok(rebootBtn && rebootBtn.props.enabled === true);
    rebootBtn.props.onClick();
    page.updateDirtyElements();
    assert.equal(page.controller.getState().rebootModalOpen, true);
    assert.ok(findBtn(page._root, "稍后重启"), "Modal cancel button present");
    page.aboutToDisappear();
    assert.equal(page.pollTimer, undefined);
    page.aboutToBeDeleted();

    /* ExtensionAbility lifecycle + onConfigurationUpdate + shared LocalStorage fallback (12a4bb3b) */
    const ext = new extMod.default();
    let loadedPath = "";
    ext.onCreate();
    ext.onSessionCreate({ parameters: { statusBarHeight: 120, manifestUrl: "http://192.168.1.201:8080/m.json" } }, {
      getUIExtensionHostWindowProxy: () => ({ getWindowAvoidArea: () => ({ topRect: { height: 120 }, bottomRect: { height: 0 } }), on() {}, off() {} }),
      loadContent: (p) => { loadedPath = p; },
      setWindowBackgroundColor() {},
      setWindowSystemBarProperties() {}
    });
    assert.equal(loadedPath, "ota/SoftwareUpdatePage");
    ext.onConfigurationUpdate({ colorMode: 0 });
    ext.onSessionDestroy(null);
    ext.onDestroy();

    const prevGetShared = globalThis.LocalStorage.getShared;
    globalThis.LocalStorage.getShared = () => new MockLocalStorage({
      otaManifestUrl: "http://192.168.1.201:8080/shared.json",
      otaLocalPath: "/data/ota_package/shared.sota"
    });
    try {
      const rp = mockRt.namedRoutes["ota/SoftwareUpdatePage"].fn(undefined);
      assert.equal(rp.manifestUrlDraft, "http://192.168.1.201:8080/shared.json");
      assert.equal(rp.localPathDraft, "/data/ota_package/shared.sota");
      rp.aboutToBeDeleted();
    } finally {
      globalThis.LocalStorage.getShared = prevGetShared;
    }

    /* Manifest, INTERNET permission, pack.info, main_pages & zero launcher icon (12a4bb3b + R1) */
    const modJ = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "entry/src/main/module.json5"), "utf8"));
    const packJ = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "pack.info"), "utf8"));
    const mainPages = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "entry/src/main/resources/base/profile/main_pages.json"), "utf8"));
    const otaExt = modJ.module.extensionAbilities.find((e) => e.name === "SoftwareUpdateUIExtension");
    assert.ok(otaExt);
    assert.equal(otaExt.type, "sys/commonUI");
    assert.equal(otaExt.srcEntry, "./ets/extension/SoftwareUpdateUIExtension.ets");
    assert.equal(modJ.module.abilities.some((a) => /softwareupdate|ota/i.test(a.name)), false);
    assert.equal(JSON.stringify(modJ).includes("entity.system.home"), false);
    assert.equal(JSON.stringify(modJ).includes("ohos.want.action.home"), false);
    assert.equal(modJ.module.requestPermissions[0].name, "ohos.permission.ACCESS_SYSTEM_SETTINGS");
    assert.ok(modJ.module.requestPermissions[0].usedScene.abilities.includes("SoftwareUpdateUIExtension"));
    const netPerm = modJ.module.requestPermissions.find((p) => p.name === "ohos.permission.INTERNET");
    assert.ok(netPerm && netPerm.usedScene.abilities.includes("SoftwareUpdateUIExtension"));
    assert.ok(packJ.summary.modules[0].extensionAbilities.some((e) => e.name === "SoftwareUpdateUIExtension"));
    assert.ok(mainPages.src.includes("ota/SoftwareUpdatePage"));

    /* Static hygiene scan across all OTA files */
    const home = os.homedir();
    const user = os.userInfo().username;
    const files = [
      path.join(HAP_ROOT, "entry/src/main/types/ota_ipc.d.ts"),
      path.join(ETS_DIR, "extension/SoftwareUpdateUIExtension.ts"),
      ...fs.readdirSync(path.join(ETS_DIR, "ota")).map((f) => path.join(ETS_DIR, "ota", f))
    ];
    for (const f of files) {
      const raw = fs.readFileSync(f, "utf8");
      const code = raw.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(?<!:)\/\/[^\n]*/g, " ");
      assert.equal(raw.includes("\u00b7"), false, `U+00B7 in ${f}`);
      assert.equal(raw.includes("\u30fb"), false, `U+30FB in ${f}`);
      assert.equal(raw.includes(home), false, `home leaked in ${f}`);
      if (user && user.length >= 3) assert.equal(raw.includes(user), false, `user leaked in ${f}`);
      assert.equal(code.includes("createWithLabel"), false, `createWithLabel in ${f}`);
      assert.equal(code.includes("WordBreak.BREAK_ALL"), false, `BREAK_ALL in ${f}`);
      if (f.endsWith("SoftwareUpdatePage.ts")) {
        for (const leaf of ["Slider", "Radio", "Divider", "SymbolGlyph", "TextInput", "Image"]) {
          assert.equal(code.includes(`${leaf}.pop(`), false);
        }
        const hexes = new Set((code.match(/#[0-9A-Fa-f]{6,8}\b/g) || []).map((h) => h.toUpperCase()));
        hexes.delete("#FFFFFF");
        hexes.delete("#00000000");
        assert.equal(hexes.size, 0, `Hardcoded hexes: ${[...hexes].join(",")}`);
      }
    }

    if (fs.existsSync(ID_DEFINED_PATH)) {
      const idd = JSON.parse(fs.readFileSync(ID_DEFINED_PATH, "utf8"));
      const symMap = new Map(idd.record.filter((r) => r.type === "symbol").map((r) => [r.name, 0x07800000 + Number(r.order)]));
      for (const [k, v] of Object.entries(pageMod.OTA_SYMBOL)) {
        assert.equal(symMap.get(k), v);
      }
    }
  });

  console.log(`SOFTWARE_UPDATE_UI_SUITE ALL_PASS tests=${passed}`);
}

main().catch((err) => {
  console.error("SOFTWARE_UPDATE_UI_SUITE FAIL:", err);
  process.exit(1);
});
