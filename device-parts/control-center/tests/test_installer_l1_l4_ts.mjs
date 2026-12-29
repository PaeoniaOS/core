#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * test_installer_l1_l4_ts.mjs - Regression tests for org.paeoniaos.device.services
 * installer L1 (loadContent err=0 BusinessError, onBackPressed, LocalStorage &
 * getSharedLocalStorage binding, unbound disabled button) and L4 (module.json5
 * paeonia-install://direct skill & DeviceInstallAdapter Want parity).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { registerHooks } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CTRL_ROOT = path.resolve(__dirname, "..");
const HAP_ROOT = path.join(CTRL_ROOT, "app/hap");
const ETS_DIR = path.join(HAP_ROOT, "entry/src/main/ets");
const MODULE_JSON5 = path.join(HAP_ROOT, "entry/src/main/module.json5");

const hilogCalls = [];
const namedRouteFactories = new Map();
const nativeCalls = [];
const fsOpened = [];
const fsClosed = [];
let mockFsFailAtUri = "";
let mockFsNextFd = 100;
let mockCtxLocalStorage = undefined;
let curView = null;
let curId = -1;
let nextElmtId = 1;

globalThis.__mockFileFs = {
  OpenMode: { READ_ONLY: 0 },
  openSync(uri, mode) {
    if (mockFsFailAtUri && uri === mockFsFailAtUri) {
      throw Object.assign(new Error("EACCES"), { code: 13900012 });
    }
    const fd = mockFsNextFd++;
    const fileObj = { fd, uri, mode };
    fsOpened.push(fileObj);
    return fileObj;
  },
  closeSync(fileObj) {
    fsClosed.push(fileObj && typeof fileObj.fd === "number" ? fileObj.fd : fileObj);
  }
};

globalThis.__mockNative = {
  installPackage: () => "ok",
  installPackageAsync: async (uri) => {
    nativeCalls.push({ fn: "installPackageAsync", uri });
    return JSON.stringify({ ok: true, code: 0, message: "安装完成" });
  },
  installStagedFdsAsync: async (fds, filenames) => {
    nativeCalls.push({ fn: "installStagedFdsAsync", fds: fds.slice(), filenames: filenames.slice() });
    return JSON.stringify({ ok: true, code: 0, message: "安装完成" });
  },
  ancoInstallApkAsync: async (uri) => {
    nativeCalls.push({ fn: "ancoInstallApkAsync", uri });
    return JSON.stringify({
      ok: true,
      code: 0,
      via: "dijun_anco_opt1_pkg_ctl",
      message: "安装完成",
      installDetail: {
        freezerUnfrozen: true,
        freezerLeaseAcquired: true,
        containerRunning: true,
        pmsInstalled: true,
        installedRecordWritten: true,
        stagingCleaned: true,
        bmsSyncState: "verified_synced",
        sa66816Synced: true,
        hasWarnings: false,
        cleanupError: ""
      }
    });
  }
};

registerHooks({
  resolve(spec, ctx, next) {
    if (spec === "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi") {
      return { shortCircuit: true, url: "mock://native" };
    }
    if (spec.startsWith("@ohos:")) {
      return { shortCircuit: true, url: "mock://" + spec.slice(6) };
    }
    if ((spec.startsWith("./") || spec.startsWith("../")) && !/\.(ts|js|mjs)$/.test(spec) &&
        ctx.parentURL && ctx.parentURL.startsWith("file://")) {
      const cand = path.resolve(path.dirname(fileURLToPath(ctx.parentURL)), spec + ".ts");
      if (fs.existsSync(cand)) return { shortCircuit: true, url: pathToFileURL(cand).href };
    }
    return next(spec, ctx);
  },
  load(url, _ctx, next) {
    if (url === "mock://native") {
      return { shortCircuit: true, format: "module", source: "export default globalThis.__mockNative;" };
    }
    if (url === "mock://hilog") {
      return {
        shortCircuit: true,
        format: "module",
        source: `
          export default {
            info(d, t, f, ...a) { globalThis.__hilog.push({ lvl: "info", d, t, f, a }); },
            warn(d, t, f, ...a) { globalThis.__hilog.push({ lvl: "warn", d, t, f, a }); },
            error(d, t, f, ...a) { globalThis.__hilog.push({ lvl: "error", d, t, f, a }); }
          };
        `
      };
    }
    if (url === "mock://app.ability.UIAbility") {
      return { shortCircuit: true, format: "module", source: "export default class UIAbility {};" };
    }
    if (url === "mock://file.fs") {
      return { shortCircuit: true, format: "module", source: "export default globalThis.__mockFileFs;" };
    }
    if (url.startsWith("mock://")) {
      return { shortCircuit: true, format: "module", source: "export default {};" };
    }
    return next(url, _ctx);
  }
});

globalThis.__hilog = hilogCalls;

class MockLocalStorage {
  constructor(init = {}) {
    this.m = new Map(Object.entries(init));
  }
  get(k) { return this.m.get(k); }
  setOrCreate(k, v) { this.m.set(k, v); return true; }
  has(k) { return this.m.has(k); }
}
globalThis.LocalStorage = MockLocalStorage;

class ViewPU {
  constructor(parent, localStorage) {
    this.localStorage_ = localStorage;
    this._root = { tag: "ROOT", props: {}, children: [] };
    this._stack = [this._root];
    this._dirty = new Set();
  }
  finalizeConstruction() {}
  id__() { return 1; }
  aboutToBeDeletedInternal() {}
  getUIContext() {
    if (mockCtxLocalStorage === undefined) return undefined;
    return { getSharedLocalStorage: () => mockCtxLocalStorage };
  }
  observeComponentCreation2(cb) {
    const prev = curView;
    curView = this;
    curId = nextElmtId++;
    cb(curId, true);
    curView = prev;
  }
  updateDirtyElements() {}
}
globalThis.ViewPU = ViewPU;

globalThis.ObservedPropertySimplePU = class {
  constructor(v) { this.v = v; }
  get() { return this.v; }
  set(v) { this.v = v; }
  purgeDependencyOnElmtId() {}
  aboutToBeDeleted() {}
};
globalThis.SubscriberManager = { Get: () => ({ delete() {} }) };

function makeWidget(tag, leaf = false) {
  const base = {
    create(arg) {
      const node = { tag, arg, props: {}, children: [] };
      const top = curView._stack[curView._stack.length - 1];
      top.children.push(node);
      curView._lastNode = node;
      if (!leaf) curView._stack.push(node);
    },
    createWithChild(arg) { this.create(arg); },
    pop() {
      if (leaf) throw new Error("Leaf .pop() forbidden: " + tag);
      curView._stack.pop();
      curView._lastNode = curView._stack[curView._stack.length - 1];
    }
  };
  return new Proxy(base, {
    get(target, prop) {
      if (prop in target) return target[prop];
      return (val) => {
        const targetNode = leaf ? curView._lastNode : curView._stack[curView._stack.length - 1];
        if (targetNode) targetNode.props[prop] = val;
      };
    }
  });
}

for (const w of ["Stack", "Column", "Row", "Scroll", "Text", "Button"]) {
  globalThis[w] = makeWidget(w, false);
}
for (const w of ["Divider", "SymbolGlyph", "Image"]) {
  globalThis[w] = makeWidget(w, true);
}
globalThis.ButtonType = { Normal: 0 };
globalThis.HorizontalAlign = { Start: 0, Center: 1 };
globalThis.VerticalAlign = { Center: 1 };
globalThis.Alignment = { TopStart: 0, Center: 4 };
globalThis.FlexAlign = { Center: 1 };
globalThis.FontWeight = { Medium: 500, Bold: 700 };
globalThis.TextAlign = { Center: 1 };
globalThis.TextOverflow = { Ellipsis: 1 };
globalThis.ImageFit = { Contain: 0, Cover: 1, Auto: 2, Fill: 3 };
globalThis.Visibility = { Visible: 0, Hidden: 1, None: 2 };
globalThis.BarState = { Auto: 1 };
globalThis.EdgeEffect = { Spring: 0 };
globalThis.WordBreak = { BREAK_WORD: 1, NORMAL: 0 };
globalThis.registerNamedRoute = (factory, _name, opts) => {
  namedRouteFactories.set(opts.pagePath, factory);
};

function findNodes(node, pred, out = []) {
  if (!node) return out;
  if (pred(node)) out.push(node);
  for (const ch of (node.children || [])) findNodes(ch, pred, out);
  return out;
}

function nodeText(node) {
  let s = "";
  if (node.tag === "Text" && typeof node.arg === "string") s += node.arg;
  for (const ch of (node.children || [])) s += nodeText(ch);
  return s;
}

function renderSheet(sheet) {
  const prev = curView;
  curView = sheet;
  try {
    sheet.initialRender();
  } finally {
    curView = prev;
  }
}

let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log("[PASS]", name);
}

const busMod = await import(pathToFileURL(path.join(ETS_DIR, "model/InstallUriBus.ts")).href);
const abMod = await import(pathToFileURL(path.join(ETS_DIR, "entryability/PackageDirectInstallAbility.ts")).href);
const sheetMod = await import(pathToFileURL(path.join(ETS_DIR, "pages/InstallSheet.ts")).href);
const sheetFactory = namedRouteFactories.get("pages/InstallSheet");
assert.equal(typeof sheetFactory, "function");

await test("L1_isLoadContentError_matrix", () => {
  const bizZeroErr = Object.assign(new Error("ok"), { code: 0 });
  assert.deepEqual(abMod.isLoadContentError(bizZeroErr), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError(Object.assign(new Error("ok"), { code: "0" })), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError(Object.assign(new Error("ok"), { code: " 0 " })), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError(undefined), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError(null), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError(0), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError(false), { failed: false, code: 0 });

  assert.deepEqual(abMod.isLoadContentError(Object.assign(new Error("fail"), { code: 401 })), { failed: true, code: 401 });
  assert.deepEqual(abMod.isLoadContentError({ code: 100001 }), { failed: true, code: 100001 });
  assert.deepEqual(abMod.isLoadContentError({ code: "401" }), { failed: true, code: 401 });
  assert.deepEqual(abMod.isLoadContentError(new Error("plain error")), { failed: true, code: -1 });
  assert.deepEqual(abMod.isLoadContentError(Object.assign(new Error("empty code"), { code: "" })), { failed: true, code: -1 });
  assert.deepEqual(abMod.isLoadContentError(Number.NaN), { failed: true, code: -1 });
  assert.deepEqual(abMod.isLoadContentError(-7), { failed: true, code: -7 });
  /* P1-1 additional failure & success edge cases */
  assert.deepEqual(abMod.isLoadContentError(true), { failed: true, code: -1 });
  assert.deepEqual(abMod.isLoadContentError("load failed"), { failed: true, code: -1 });
  assert.deepEqual(abMod.isLoadContentError("401"), { failed: true, code: 401 });
  assert.deepEqual(abMod.isLoadContentError({ message: "boom" }), { failed: true, code: -1 });
  assert.deepEqual(abMod.isLoadContentError({ code: "", message: "boom" }), { failed: true, code: -1 });
  assert.deepEqual(abMod.isLoadContentError({ code: true }), { failed: true, code: -1 });
  assert.deepEqual(abMod.isLoadContentError(""), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError("0"), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError(" 0 "), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError({ code: 0, message: "ok" }), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError({ code: "0", message: "ok" }), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError(Object.assign(new Error("ok"), { code: 0 })), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError({}), { failed: false, code: 0 });
  assert.deepEqual(abMod.isLoadContentError({ code: undefined }), { failed: false, code: 0 });
});

await test("L1_loadContent_code0_Error_preserves_request_and_binds_sheet", async () => {
  busMod.resetInstallRequestsForTest();
  hilogCalls.length = 0;
  nativeCalls.length = 0;
  mockCtxLocalStorage = undefined;

  const ab = new abMod.default();
  assert.equal(typeof ab.onBackPressed, "function", "onBackPressed must exist to avoid JUA2231");
  assert.equal(ab.onBackPressed(), false, "onBackPressed returns false for standard back");

  const hapUri = "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/cn.hsa.app.hos/188/cn.hsa.app.hos_1.3.50.3100.hap";
  ab.onCreate({
    uri: hapUri,
    parameters: {
      "ohos.aafwk.param.callerBundleName": "org.paeoniaos.store",
      source: "org.paeoniaos.store",
      versionName: "1.3.50.3100",
      versionCode: 188,
      installMode: "paeonia_direct_resign",
      orderedFiles: ["cn.hsa.app.hos_1.3.50.3100.hap"],
      sharedHspFirst: false,
      uri: hapUri
    }
  }, {});
  const reqId = ab.getBoundRequestId();
  assert.ok(reqId.length > 0);

  let detached = false;
  let capturedStorage = null;
  ab.onWindowStageCreate({
    getMainWindow(cb) {
      cb(null, {
        off() { detached = true; },
        on() {},
        getWindowAvoidArea() { return { topRect: { height: 0 }, bottomRect: { height: 0 }, leftRect: { width: 0 }, rightRect: { width: 0 } }; }
      });
    },
    loadContent(_page, storage, cb) {
      capturedStorage = storage;
      /* Exact b000042 hilog.192:28349 bug repro: BusinessError { code: 0 } instanceof Error */
      cb(Object.assign(new Error("success"), { code: 0 }));
    }
  });

  assert.equal(ab.getBoundRequestId(), reqId, "code===0 Error must NOT clear activeRequestId");
  assert.ok(busMod.getInstallRequest(reqId), "code===0 Error must NOT revoke pending request");
  assert.equal(hilogCalls.filter((x) => x.lvl === "error").length, 0, "code===0 must NOT log error");

  const sheet = sheetFactory(capturedStorage);
  renderSheet(sheet);
  assert.equal(sheet.getBoundRequestId(), reqId);
  assert.equal(sheet.getBoundUri(), hapUri);
  assert.equal(sheet.isConfirmEnabled(), true);

  const confirmBtns = findNodes(sheet._root, (n) => n.tag === "Button" && nodeText(n) === "安装");
  assert.equal(confirmBtns.length, 1);
  assert.equal(confirmBtns[0].props.enabled, true);
  assert.equal(confirmBtns[0].arg.stateEffect, true);

  fsOpened.length = 0;
  fsClosed.length = 0;
  mockFsFailAtUri = "";
  confirmBtns[0].props.onClick();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(fsOpened.length, 1, "store authorized URI opens 1 read-only FD");
  assert.equal(fsOpened[0].uri, hapUri);
  assert.equal(fsOpened[0].mode, 0);
  assert.deepEqual(nativeCalls, [{
    fn: "installStagedFdsAsync",
    fds: [fsOpened[0].fd],
    filenames: ["cn.hsa.app.hos_1.3.50.3100.hap"]
  }]);
  assert.deepEqual(fsClosed, [fsOpened[0].fd], "opened FD MUST be closed in finally (0 leak)");

  ab.onWindowStageDestroy();
  assert.equal(detached, true, "onWindowStageDestroy detaches avoidAreaChange listener");
  sheet.aboutToBeDeleted();
  ab.onDestroy();
});

await test("L1_loadContent_nonzero_error_revokes_and_disables_confirm_button", async () => {
  busMod.resetInstallRequestsForTest();
  hilogCalls.length = 0;
  nativeCalls.length = 0;
  mockCtxLocalStorage = undefined;

  const ab = new abMod.default();
  ab.onCreate({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/cn.demo/1/a.hap",
    parameters: { source: "org.paeoniaos.store" }
  }, {});
  const reqId = ab.getBoundRequestId();
  let capturedStorage = null;
  ab.onWindowStageCreate({
    getMainWindow() {},
    loadContent(_page, storage, cb) {
      capturedStorage = storage;
      cb(Object.assign(new Error("boom"), { code: 401 }));
    }
  });

  assert.equal(ab.getBoundRequestId(), "");
  assert.equal(busMod.getInstallRequest(reqId), undefined);
  assert.equal(hilogCalls.filter((x) => x.lvl === "error").length, 1);

  const sheet = sheetFactory(capturedStorage);
  renderSheet(sheet);
  assert.equal(sheet.getBoundRequestId(), "");
  assert.equal(sheet.isConfirmEnabled(), false);

  const fullText = nodeText(sheet._root);
  assert.ok(fullText.includes("未接收到安装包，请返回重试"), "unbound sheet shows clear retry prompt");
  assert.ok(!fullText.includes("Fail-Closed") && !fullText.includes("errno") && !fullText.includes("pending_bms_sync"),
    "no jargon leaked into InstallSheet UI");

  const confirmBtns = findNodes(sheet._root, (n) => n.tag === "Button" && nodeText(n) === "安装");
  assert.equal(confirmBtns.length, 1);
  assert.equal(confirmBtns[0].props.enabled, false, "empty unbound confirm button MUST be disabled");
  assert.equal(confirmBtns[0].arg.stateEffect, false);

  confirmBtns[0].props.onClick();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(nativeCalls.length, 0, "unbound confirm click must still reject Fail-Closed");

  sheet.aboutToBeDeleted();
  ab.onDestroy();
});

await test("L1_getSharedLocalStorage_fallback_preserves_instance_binding", () => {
  busMod.resetInstallRequestsForTest();
  hilogCalls.length = 0;

  const abA = new abMod.default();
  abA.onCreate({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/a.hap",
    parameters: { source: "org.paeoniaos.store" }
  }, {});
  const abB = new abMod.default();
  abB.onCreate({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/b/2/b.hap",
    parameters: { source: "org.paeoniaos.store" }
  }, {});

  /* Ark12 omits localStorage callback arg -> recovers exact per-window storage via getUIContext() */
  mockCtxLocalStorage = abB.getLocalStorage();
  const sheetB = sheetFactory(undefined);
  assert.equal(sheetB.getBoundRequestId(), abB.getBoundRequestId(), "recovers abB even though abA is ahead in FIFO");
  assert.ok(hilogCalls.some((x) => x.lvl === "info" && x.f.includes("src=%{public}s") && x.a[0] === "ctx" && x.a[2] === 1 && x.a[5] === 1));

  /* Fail-Closed: if shared LocalStorage has empty boundInstallRequestId, MUST NOT fall back to FIFO */
  const emptyLs = new MockLocalStorage({ abilityInstanceId: "fake", boundInstallRequestId: "" });
  mockCtxLocalStorage = emptyLs;
  const sheetBlocked = sheetFactory(undefined);
  assert.equal(sheetBlocked.getBoundRequestId(), "");
  assert.equal(sheetBlocked.isConfirmEnabled(), false);

  /* P1-2: empty default argStorage must NOT shadow valid ctxSharedStorage or LocalStorage.getShared() */
  const blankArgLs = new MockLocalStorage({});
  const abC = new abMod.default();
  abC.onCreate({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/c/3/c.hap",
    parameters: { source: "org.paeoniaos.store" }
  }, {});
  mockCtxLocalStorage = abC.getLocalStorage();
  const sheetRecoveredCtx = sheetFactory(blankArgLs);
  assert.equal(sheetRecoveredCtx.getBoundRequestId(), abC.getBoundRequestId(),
    "blank default argStorage must skip to valid ctxSharedStorage");

  /* P1-2: LocalStorage.getShared() fallback when both argStorage and ctxSharedStorage are empty/absent */
  const abD = new abMod.default();
  abD.onCreate({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/d/4/d.hap",
    parameters: { source: "org.paeoniaos.store" }
  }, {});
  mockCtxLocalStorage = new MockLocalStorage({});
  MockLocalStorage.getShared = () => abD.getLocalStorage();
  const sheetRecoveredShared = sheetFactory(new MockLocalStorage({}));
  assert.equal(sheetRecoveredShared.getBoundRequestId(), abD.getBoundRequestId(),
    "LocalStorage.getShared() recovers binding when arg and ctx storages are blank");

  /* P1-2: Explicit boundInstallRequestId="" in argStorage MUST STOP immediately (never leak LocalStorage.getShared()) */
  const explicitEmptyArg = new MockLocalStorage({ boundInstallRequestId: "" });
  const sheetExplicitEmpty = sheetFactory(explicitEmptyArg);
  assert.equal(sheetExplicitEmpty.getBoundRequestId(), "",
    "explicit empty boundInstallRequestId must fail closed without falling back to LocalStorage.getShared()");
  assert.equal(sheetExplicitEmpty.isConfirmEnabled(), false);

  /* P1-2: Explicit boundInstallAbilityId without boundInstallRequestId also stops fail-closed */
  const abilityKeyOnlyArg = new MockLocalStorage({ boundInstallAbilityId: "pkg-owner-x" });
  const sheetAbilityOnly = sheetFactory(abilityKeyOnlyArg);
  assert.equal(sheetAbilityOnly.getBoundRequestId(), "",
    "explicit boundInstallAbilityId without requestId must fail closed");

  /* P1-2: boundInstallAbilityId alias works when paired with valid boundInstallRequestId */
  const abE = new abMod.default();
  abE.onCreate({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/e/5/e.hap",
    parameters: { source: "org.paeoniaos.store" }
  }, {});
  const aliasOwnerLs = new MockLocalStorage({
    boundInstallRequestId: abE.getBoundRequestId(),
    boundInstallAbilityId: abE.getLocalStorage().get("abilityInstanceId")
  });
  const sheetAliasOwner = sheetFactory(aliasOwnerLs);
  assert.equal(sheetAliasOwner.getBoundRequestId(), abE.getBoundRequestId());

  delete MockLocalStorage.getShared;
  mockCtxLocalStorage = undefined;
  sheetB.aboutToBeDeleted();
  sheetBlocked.aboutToBeDeleted();
  sheetRecoveredCtx.aboutToBeDeleted();
  sheetRecoveredShared.aboutToBeDeleted();
  sheetExplicitEmpty.aboutToBeDeleted();
  sheetAbilityOnly.aboutToBeDeleted();
  sheetAliasOwner.aboutToBeDeleted();
  abA.onDestroy();
  abB.onDestroy();
  abC.onDestroy();
  abD.onDestroy();
  abE.onDestroy();
});

await test("L4_module_json5_skill_and_multi_module_want_parity", () => {
  const mod = JSON.parse(fs.readFileSync(MODULE_JSON5, "utf-8"));
  const pkgAbility = mod.module.abilities.find((a) => a.name === "PackageDirectInstallAbility");
  assert.ok(pkgAbility, "PackageDirectInstallAbility present");
  assert.equal(pkgAbility.exported, true);

  /* Preserve existing file UTD/MIME skill */
  const fileSkill = pkgAbility.skills.find((s) => Array.isArray(s.uris) && s.uris.some((u) => u.scheme === "file"));
  assert.ok(fileSkill, "existing file skill preserved");
  const utds = new Set(fileSkill.uris.map((u) => u.utd).filter(Boolean));
  for (const u of ["openharmony.hap", "openharmony.hsp", "openharmony.app", "com.android.apk"]) {
    assert.ok(utds.has(u), "missing file UTD: " + u);
  }
  const mimes = new Set(fileSkill.uris.map((u) => u.type).filter(Boolean));
  for (const m of [
    "application/vnd.android.package-archive",
    "application/vnd.openharmony.hap",
    "application/vnd.openharmony.hsp",
    "application/vnd.openharmony.app"
  ]) {
    assert.ok(mimes.has(m), "missing file MIME: " + m);
  }

  /* Verify paeonia-install://direct skill for canOpenLink */
  const directSkill = pkgAbility.skills.find(
    (s) => Array.isArray(s.uris) && s.uris.some((u) => u.scheme === "paeonia-install" && u.host === "direct")
  );
  assert.ok(directSkill, "paeonia-install://direct skill must exist");
  assert.ok(directSkill.actions.includes("ohos.want.action.viewData"));
  assert.ok(directSkill.entities.includes("entity.system.browsable"));

  /* Probe URI must NOT create a bogus install request */
  busMod.resetInstallRequestsForTest();
  const abProbe = new abMod.default();
  abProbe.onCreate({ action: "ohos.want.action.viewData", uri: "paeonia-install://direct" }, {});
  assert.equal(abProbe.getBoundRequestId(), "");
  abProbe.onDestroy();

  /* Exact multi-module inDir Want emitted by external package client DeviceInstallAdapter.ts */
  const inDirUri = "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/com.demo.multi/10";
  const abMulti = new abMod.default();
  abMulti.onCreate({
    bundleName: "org.paeoniaos.device.services",
    abilityName: "PackageDirectInstallAbility",
    action: "ohos.want.action.viewData",
    entities: ["entity.system.default"],
    uri: inDirUri,
    flags: 1,
    parameters: {
      "ohos.aafwk.param.callerBundleName": "org.paeoniaos.store",
      source: "org.paeoniaos.store",
      versionName: "6.10.14",
      versionCode: 10,
      installMode: "paeonia_direct_resign",
      orderedFiles: ["shared.hsp", "common.hsp", "../evil.hap", "bad/name.hap", "entry.hap"],
      sharedHspFirst: true,
      "--in-dir": inDirUri,
      inDir: inDirUri
    }
  }, {});
  const rec = busMod.getInstallRequest(abMulti.getBoundRequestId());
  assert.ok(rec);
  assert.equal(rec.uri, inDirUri);
  assert.equal(rec.source, "org.paeoniaos.store");
  assert.equal(rec.isMultiModule, true);
  assert.equal(rec.sharedHspFirst, true);
  assert.equal(rec.versionName, "6.10.14");
  assert.equal(rec.versionCode, 10);
  assert.deepEqual(rec.orderedFiles, ["shared.hsp", "common.hsp", "entry.hap"], "unsafe entries filtered");
  assert.ok(rec.fileName.includes("3 个模块") && !rec.fileName.includes("5 个模块"),
    "P1-3 displayName must reflect sanitized module count (3), got: " + rec.fileName);

  const multiSheet = sheetFactory(abMulti.getLocalStorage());
  renderSheet(multiSheet);
  assert.equal(multiSheet.isConfirmEnabled(), true);
  const multiText = nodeText(multiSheet._root);
  assert.ok(multiText.includes("多模块安装包"), "multi-module title displayed");
  assert.ok(multiText.includes("v6.10.14  共 3 个模块"), "multi-module subtitle includes version and sanitized count");
  assert.ok(!multiText.includes("5 个模块"));
  multiSheet.aboutToBeDeleted();
  abMulti.onDestroy();

  /* P1-3: 1 valid + 1 invalid orderedFile without inDir must NOT be misclassified as multi-module */
  const abSingleFiltered = new abMod.default();
  abSingleFiltered.onCreate({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/entry.hap",
    parameters: {
      source: "org.paeoniaos.store",
      orderedFiles: ["entry.hap", "../evil.hap"]
    }
  }, {});
  const recSingle = busMod.getInstallRequest(abSingleFiltered.getBoundRequestId());
  assert.ok(recSingle);
  assert.equal(recSingle.isMultiModule, false, "sanitized single module must stay isMultiModule=false");
  assert.deepEqual(recSingle.orderedFiles, ["entry.hap"]);
  abSingleFiltered.onDestroy();

  /* want.uris fallback + --in-dir fallback */
  const abUris = new abMod.default();
  abUris.onCreate({
    uris: ["file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/a.hap"],
    parameters: { source: "org.paeoniaos.store" }
  }, {});
  assert.ok(abUris.getBoundRequestId().length > 0);
  abUris.onDestroy();

  const abInDirOnly = new abMod.default();
  abInDirOnly.onCreate({
    parameters: {
      source: "org.paeoniaos.store",
      "--in-dir": inDirUri,
      orderedFiles: ["a.hsp", "entry.hap"]
    }
  }, {});
  const recInDir = busMod.getInstallRequest(abInDirOnly.getBoundRequestId());
  assert.ok(recInDir && recInDir.uri === inDirUri && recInDir.isMultiModule === true);
  abInDirOnly.onDestroy();
});

await test("L4_multi_module_want_uris_fd_streaming_and_cleanup", async () => {
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  mockFsFailAtUri = "";

  const base = "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/com.demo.multi/10";
  const uShared = base + "/shared.hsp";
  const uCommon = base + "/common.hsp";
  const uEntry = base + "/entry.hap";

  /* 1. Out-of-order want.uris[] is deterministically aligned to orderedFiles[], all FDs opened & closed */
  const ab = new abMod.default();
  ab.onCreate({
    bundleName: "org.paeoniaos.device.services",
    abilityName: "PackageDirectInstallAbility",
    action: "ohos.want.action.viewData",
    uri: uEntry,
    uris: [uEntry, uCommon, uShared],
    flags: 1,
    parameters: {
      "ohos.aafwk.param.callerBundleName": "org.paeoniaos.store",
      source: "org.paeoniaos.store",
      versionName: "6.10.14",
      versionCode: 10,
      orderedFiles: ["shared.hsp", "common.hsp", "entry.hap"],
      sharedHspFirst: true,
      isMultiModule: true
    }
  }, {});
  const rec = busMod.getInstallRequest(ab.getBoundRequestId());
  assert.ok(rec);
  assert.equal(rec.isMultiModule, true);
  assert.deepEqual(rec.uris, [uShared, uCommon, uEntry], "uris aligned to orderedFiles order");

  const sheet = sheetFactory(ab.getLocalStorage());
  renderSheet(sheet);
  const confirmBtn = findNodes(sheet._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0];
  confirmBtn.props.onClick();
  await new Promise((r) => setTimeout(r, 25));

  assert.equal(fsOpened.length, 3, "all 3 authorized module URIs opened");
  assert.deepEqual(fsOpened.map((x) => x.uri), [uShared, uCommon, uEntry]);
  assert.equal(nativeCalls.length, 1);
  assert.equal(nativeCalls[0].fn, "installStagedFdsAsync");
  assert.deepEqual(nativeCalls[0].filenames, ["shared.hsp", "common.hsp", "entry.hap"]);
  assert.deepEqual(nativeCalls[0].fds, fsOpened.map((x) => x.fd));
  assert.deepEqual(fsClosed.slice().sort((a, b) => a - b), fsOpened.map((x) => x.fd).sort((a, b) => a - b),
    "all 3 opened FDs closed in finally (zero FD leak)");
  sheet.aboutToBeDeleted();
  ab.onDestroy();

  /* 2. Partial openSync failure on 2nd URI closes already-opened 1st FD & skips NAPI call */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  mockFsFailAtUri = uCommon;

  const abFail = new abMod.default();
  abFail.onCreate({
    uri: uShared,
    uris: [uShared, uCommon, uEntry],
    flags: 1,
    parameters: {
      source: "org.paeoniaos.store",
      orderedFiles: ["shared.hsp", "common.hsp", "entry.hap"],
      isMultiModule: true
    }
  }, {});
  const sheetFail = sheetFactory(abFail.getLocalStorage());
  renderSheet(sheetFail);
  findNodes(sheetFail._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));

  assert.equal(fsOpened.length, 1, "only 1st URI opened before 2nd threw");
  assert.deepEqual(fsClosed, [fsOpened[0].fd], "1st opened FD MUST be closed in finally on error");
  assert.equal(nativeCalls.length, 0, "NAPI must NOT be called when openSync fails");
  assert.equal(sheetFail.__isError.get(), true);
  assert.ok(String(sheetFail.__statusMsg.get()).includes("无法读取已授权的安装包文件"));
  mockFsFailAtUri = "";
  sheetFail.aboutToBeDeleted();
  abFail.onDestroy();

  /* 3. NAPI exception still closes all opened FDs cleanly */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  const origStaged = globalThis.__mockNative.installStagedFdsAsync;
  globalThis.__mockNative.installStagedFdsAsync = async () => { throw new Error("ipc boom"); };
  const abEx = new abMod.default();
  abEx.onCreate({
    uri: uShared,
    uris: [uShared, uEntry],
    parameters: { source: "org.paeoniaos.store", orderedFiles: ["shared.hsp", "entry.hap"], isMultiModule: true }
  }, {});
  const sheetEx = sheetFactory(abEx.getLocalStorage());
  renderSheet(sheetEx);
  findNodes(sheetEx._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 2);
  assert.equal(fsClosed.length, 2, "all opened FDs closed even when NAPI rejects");
  assert.equal(sheetEx.__isError.get(), true);
  globalThis.__mockNative.installStagedFdsAsync = origStaged;
  sheetEx.aboutToBeDeleted();
  abEx.onDestroy();

  /* 4. Legacy /storage/Users/currentUser single .hap keeps direct installPackageAsync compatibility */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  const legacyPath = "/storage/Users/currentUser/Download/legacy.hap";
  const abLeg = new abMod.default();
  abLeg.onCreate({ uri: legacyPath, parameters: { source: "com.ohos.filemanager" } }, {});
  const sheetLeg = sheetFactory(abLeg.getLocalStorage());
  renderSheet(sheetLeg);
  findNodes(sheetLeg._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(fsOpened.length, 0, "legacy /storage/ path does not require openSync");
  assert.deepEqual(nativeCalls, [{ fn: "installPackageAsync", uri: legacyPath }]);
  sheetLeg.aboutToBeDeleted();
  abLeg.onDestroy();
});

await test("L4_r1_p0_ability_params_stream_ipc_e2e_and_conflict", async () => {
  const base = "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/com.demo.stream/20";
  const uShared = base + "/shared.hsp";
  const uCommon = base + "/common.hsp";
  const uEntry = base + "/entry.hap";

  /* 1. Real OHOS IPC Want: NO want.uris, strictly want.uri + parameters["ability.params.stream"] */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  mockFsFailAtUri = "";

  const abStream = new abMod.default();
  const realIpcWant = {
    bundleName: "org.paeoniaos.device.services",
    abilityName: "PackageDirectInstallAbility",
    action: "ohos.want.action.viewData",
    uri: uShared,
    flags: 1,
    parameters: {
      "ohos.aafwk.param.callerBundleName": "org.paeoniaos.store",
      source: "org.paeoniaos.store",
      versionName: "7.0.1",
      versionCode: 20,
      "ability.params.stream": [uShared, uCommon, uEntry],
      orderedFiles: ["shared.hsp", "common.hsp", "entry.hap"],
      sharedHspFirst: true,
      isMultiModule: true
    }
  };
  assert.equal("uris" in realIpcWant, false, "test input must explicitly omit top-level want.uris");
  abStream.onCreate(realIpcWant, {});
  const recStream = busMod.getInstallRequest(abStream.getBoundRequestId());
  assert.ok(recStream);
  assert.equal(recStream.streamUriConflict, false);
  assert.equal(recStream.urisOverflow, false);
  assert.equal(recStream.isMultiModule, true);
  assert.deepEqual(recStream.uris, [uShared, uCommon, uEntry]);

  const sheetStream = sheetFactory(abStream.getLocalStorage());
  renderSheet(sheetStream);
  assert.equal(sheetStream.isConfirmEnabled(), true);
  findNodes(sheetStream._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));

  assert.equal(fsOpened.length, 3, "all 3 stream URIs opened in exact sender order");
  assert.deepEqual(fsOpened.map((x) => x.uri), [uShared, uCommon, uEntry]);
  assert.equal(nativeCalls.length, 1);
  assert.equal(nativeCalls[0].fn, "installStagedFdsAsync");
  assert.deepEqual(nativeCalls[0].filenames, ["shared.hsp", "common.hsp", "entry.hap"]);
  assert.deepEqual(nativeCalls[0].fds, fsOpened.map((x) => x.fd));
  assert.deepEqual(fsClosed.slice().sort((a, b) => a - b), fsOpened.map((x) => x.fd).sort((a, b) => a - b),
    "all 3 stream FDs closed in finally");
  assert.equal(sheetStream.__isError.get(), false);
  assert.equal(busMod.getInstallRequest(abStream.getBoundRequestId()).status, "completed");
  sheetStream.aboutToBeDeleted();
  abStream.onDestroy();

  /* 2. Priority check: ability.params.stream takes precedence over stale want.uris */
  busMod.resetInstallRequestsForTest();
  const abPrio = new abMod.default();
  abPrio.onCreate({
    uri: uShared,
    uris: [uEntry],
    parameters: {
      source: "org.paeoniaos.store",
      "ability.params.stream": [uShared, uEntry],
      orderedFiles: ["shared.hsp", "entry.hap"]
    }
  }, {});
  const recPrio = busMod.getInstallRequest(abPrio.getBoundRequestId());
  assert.ok(recPrio);
  assert.equal(recPrio.streamUriConflict, false);
  assert.deepEqual(recPrio.uris, [uShared, uEntry], "ability.params.stream wins over want.uris");
  abPrio.onDestroy();

  /* 3. Conflict Fail-Closed: non-empty want.uri disagrees with stream[0] (multi-module) */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  const abConflict = new abMod.default();
  abConflict.onCreate({
    uri: uEntry,
    flags: 1,
    parameters: {
      source: "org.paeoniaos.store",
      "ability.params.stream": [uShared, uCommon, uEntry],
      orderedFiles: ["shared.hsp", "common.hsp", "entry.hap"],
      isMultiModule: true
    }
  }, {});
  const recConflict = busMod.getInstallRequest(abConflict.getBoundRequestId());
  assert.ok(recConflict && recConflict.streamUriConflict === true, "want.uri != stream[0] must flag streamUriConflict");
  const sheetConflict = sheetFactory(abConflict.getLocalStorage());
  renderSheet(sheetConflict);
  assert.equal(sheetConflict.isConfirmEnabled(), false, "confirm button disabled on stream conflict");
  assert.equal(sheetConflict.__isError.get(), true);
  assert.ok(String(sheetConflict.__statusMsg.get()).includes("不一致"));
  /* Even if onClick is invoked programmatically, runFdStagedInstallAsync still fails closed with 0 FD opens */
  findNodes(sheetConflict._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 0, "0 openSync calls on stream conflict");
  assert.equal(nativeCalls.length, 0, "0 native calls on stream conflict");
  assert.equal(busMod.getInstallRequest(abConflict.getBoundRequestId()).status, "failed");
  sheetConflict.aboutToBeDeleted();
  abConflict.onDestroy();

  /* 4. Conflict Fail-Closed: single file:///storage/... want.uri conflicts with stream[0] */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  const abSingleConflict = new abMod.default();
  abSingleConflict.onCreate({
    uri: "file:///storage/Users/currentUser/Download/a.hap",
    parameters: {
      source: "org.paeoniaos.store",
      "ability.params.stream": ["file:///storage/Users/currentUser/Download/b.hap"]
    }
  }, {});
  const sheetSingleConflict = sheetFactory(abSingleConflict.getLocalStorage());
  renderSheet(sheetSingleConflict);
  assert.equal(sheetSingleConflict.isConfirmEnabled(), false);
  findNodes(sheetSingleConflict._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 0);
  assert.equal(nativeCalls.length, 0, "conflicting single file:/// must NEVER fall through to installPackageAsync");
  sheetSingleConflict.aboutToBeDeleted();
  abSingleConflict.onDestroy();

  /* 5. Order mismatch Fail-Closed: ability.params.stream order disagrees with orderedFiles */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  const abMisorder = new abMod.default();
  abMisorder.onCreate({
    uri: uEntry,
    flags: 1,
    parameters: {
      source: "org.paeoniaos.store",
      "ability.params.stream": [uEntry, uShared],
      orderedFiles: ["shared.hsp", "entry.hap"],
      isMultiModule: true
    }
  }, {});
  const sheetMisorder = sheetFactory(abMisorder.getLocalStorage());
  renderSheet(sheetMisorder);
  findNodes(sheetMisorder._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 0, "misordered stream vs orderedFiles must fail closed before openSync");
  assert.equal(nativeCalls.length, 0);
  assert.equal(sheetMisorder.__isError.get(), true);
  sheetMisorder.aboutToBeDeleted();
  abMisorder.onDestroy();

  /* 6. Poisoned stream entry Fail-Closed (traversal item inside ability.params.stream) */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  const abPoison = new abMod.default();
  abPoison.onCreate({
    uri: uShared,
    parameters: {
      source: "org.paeoniaos.store",
      "ability.params.stream": [uShared, "file://org.paeoniaos.store/../evil.hap"],
      orderedFiles: ["shared.hsp", "evil.hap"]
    }
  }, {});
  const recPoison = busMod.getInstallRequest(abPoison.getBoundRequestId());
  assert.ok(recPoison && recPoison.streamUriConflict === true, "invalid stream entry must flag streamUriConflict");
  const sheetPoison = sheetFactory(abPoison.getLocalStorage());
  renderSheet(sheetPoison);
  assert.equal(sheetPoison.isConfirmEnabled(), false);
  findNodes(sheetPoison._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 0);
  assert.equal(nativeCalls.length, 0);
  sheetPoison.aboutToBeDeleted();
  abPoison.onDestroy();
});

await test("L4_r1_p1_file_triple_slash_native_and_anco_routing", async () => {
  /* Unit matrix for isAuthorizedSandboxFileUri */
  assert.equal(sheetMod.isAuthorizedSandboxFileUri("file:///storage/Users/currentUser/Download/demo.hap"), false);
  assert.equal(sheetMod.isAuthorizedSandboxFileUri("file:///storage/Users/currentUser/Download/demo.apk"), false);
  assert.equal(sheetMod.isAuthorizedSandboxFileUri("FILE:///storage/Users/currentUser/Download/demo.hap"), false);
  assert.equal(sheetMod.isAuthorizedSandboxFileUri("file://docs/storage/Users/currentUser/Download/demo.hap"), false);
  assert.equal(sheetMod.isAuthorizedSandboxFileUri("file://media/Photo/1/demo.hap"), false);
  assert.equal(sheetMod.isAuthorizedSandboxFileUri("file://org.paeoniaos.store"), false);
  assert.equal(sheetMod.isAuthorizedSandboxFileUri("/storage/Users/currentUser/Download/demo.hap"), false);
  assert.equal(
    sheetMod.isAuthorizedSandboxFileUri(
      "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/app.hap"
    ),
    true
  );

  /* 1. file:///storage/... .hap routes to native installPackageAsync (NO fileIo.openSync) */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  const tripleHap = "file:///storage/Users/currentUser/Download/local_demo.hap";
  const abHap = new abMod.default();
  abHap.onCreate({ uri: tripleHap, parameters: { source: "com.ohos.filemanager" } }, {});
  const sheetHap = sheetFactory(abHap.getLocalStorage());
  renderSheet(sheetHap);
  assert.equal(sheetHap.isConfirmEnabled(), true);
  findNodes(sheetHap._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 0, "file:///storage/... .hap must NOT invoke fileIo.openSync");
  assert.deepEqual(nativeCalls, [{ fn: "installPackageAsync", uri: tripleHap }]);
  assert.equal(sheetHap.__isError.get(), false);
  sheetHap.aboutToBeDeleted();
  abHap.onDestroy();

  /* 2. file:///storage/... .apk routes to AnCoFusionBridge.installApkAsync (NO fileIo.openSync) */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  const tripleApk = "file:///storage/Users/currentUser/Download/local_demo.apk";
  const abApk = new abMod.default();
  abApk.onCreate({ uri: tripleApk, parameters: { source: "com.ohos.filemanager" } }, {});
  const sheetApk = sheetFactory(abApk.getLocalStorage());
  renderSheet(sheetApk);
  assert.equal(sheetApk.isConfirmEnabled(), true);
  findNodes(sheetApk._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 0, "file:///storage/... .apk must NOT invoke fileIo.openSync");
  assert.equal(nativeCalls.length, 1);
  assert.equal(nativeCalls[0].fn, "ancoInstallApkAsync");
  assert.equal(nativeCalls[0].uri, "/storage/Users/currentUser/Download/local_demo.apk");
  assert.equal(sheetApk.__isError.get(), false);
  sheetApk.aboutToBeDeleted();
  abApk.onDestroy();

  /* 3. file://docs/storage/... .apk also stays on AnCoFusionBridge */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  const docsApk = "file://docs/storage/Users/currentUser/Download/docs_demo.apk";
  const abDocsApk = new abMod.default();
  abDocsApk.onCreate({ uri: docsApk, parameters: { source: "com.ohos.filemanager" } }, {});
  const sheetDocsApk = sheetFactory(abDocsApk.getLocalStorage());
  renderSheet(sheetDocsApk);
  findNodes(sheetDocsApk._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 0);
  assert.equal(nativeCalls.length, 1);
  assert.equal(nativeCalls[0].fn, "ancoInstallApkAsync");
  sheetDocsApk.aboutToBeDeleted();
  abDocsApk.onDestroy();

  /* 4. Authorized bundle-authority file://org.paeoniaos.store/... .hap still uses FD streaming */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  const storeHap = "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/store.hap";
  const abStore = new abMod.default();
  abStore.onCreate({ uri: storeHap, flags: 1, parameters: { source: "org.paeoniaos.store" } }, {});
  const sheetStore = sheetFactory(abStore.getLocalStorage());
  renderSheet(sheetStore);
  findNodes(sheetStore._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 1);
  assert.equal(fsOpened[0].uri, storeHap);
  assert.equal(nativeCalls.length, 1);
  assert.equal(nativeCalls[0].fn, "installStagedFdsAsync");
  assert.deepEqual(fsClosed, [fsOpened[0].fd]);
  sheetStore.aboutToBeDeleted();
  abStore.onDestroy();
});

await test("L4_r1_p1_overflow_65_modules_fail_closed", async () => {
  const base = "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/com.demo.big/65";
  const files65 = [];
  const uris65 = [];
  for (let i = 0; i < 65; ++i) {
    const fn = i === 64 ? "entry.hap" : ("mod_" + String(i).padStart(2, "0") + ".hsp");
    files65.push(fn);
    uris65.push(base + "/" + fn);
  }

  /* Sanitizers must preserve >64 overflow state (probe cap 65) instead of silently truncating to 64 */
  assert.equal(busMod.sanitizeInstallUris(uris65).length, 65, "sanitizeInstallUris must retain 65th item");
  assert.equal(busMod.sanitizeOrderedFiles(files65).length, 65, "sanitizeOrderedFiles must retain 65th item");

  /* 1. 65 modules via ability.params.stream MUST Fail-Closed with 0 openSync & 0 native calls */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  const ab65 = new abMod.default();
  ab65.onCreate({
    uri: uris65[0],
    flags: 1,
    parameters: {
      source: "org.paeoniaos.store",
      "ability.params.stream": uris65,
      orderedFiles: files65,
      isMultiModule: true
    }
  }, {});
  const rec65 = busMod.getInstallRequest(ab65.getBoundRequestId());
  assert.ok(rec65);
  assert.equal(rec65.uris.length, 65);
  assert.equal(rec65.orderedFiles.length, 65);
  assert.equal(rec65.urisOverflow, true);
  assert.equal(rec65.orderedFilesOverflow, true);

  const sheet65 = sheetFactory(ab65.getLocalStorage());
  renderSheet(sheet65);
  assert.equal(sheet65.isConfirmEnabled(), false, "confirm disabled on 65-module overflow");
  assert.equal(sheet65.__isError.get(), true);
  assert.ok(String(sheet65.__statusMsg.get()).includes("超过上限"));
  findNodes(sheet65._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 0, "0 openSync calls on 65-module overflow");
  assert.equal(nativeCalls.length, 0, "0 native calls on 65-module overflow");
  assert.equal(busMod.getInstallRequest(ab65.getBoundRequestId()).status, "failed");
  sheet65.aboutToBeDeleted();
  ab65.onDestroy();

  /* 2. 65 modules via legacy want.uris fallback also Fail-Closed */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  const ab65Legacy = new abMod.default();
  ab65Legacy.onCreate({
    uri: uris65[0],
    uris: uris65,
    parameters: {
      source: "org.paeoniaos.store",
      orderedFiles: files65,
      isMultiModule: true
    }
  }, {});
  const sheet65Legacy = sheetFactory(ab65Legacy.getLocalStorage());
  renderSheet(sheet65Legacy);
  assert.equal(sheet65Legacy.isConfirmEnabled(), false);
  findNodes(sheet65Legacy._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 0);
  assert.equal(nativeCalls.length, 0);
  sheet65Legacy.aboutToBeDeleted();
  ab65Legacy.onDestroy();

  /* 3. Exact upper boundary: 64 modules succeeds cleanly with 64 opened & 64 closed FDs */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  fsOpened.length = 0;
  fsClosed.length = 0;
  const files64 = files65.slice(0, 64);
  const uris64 = uris65.slice(0, 64);
  const ab64 = new abMod.default();
  ab64.onCreate({
    uri: uris64[0],
    flags: 1,
    parameters: {
      source: "org.paeoniaos.store",
      "ability.params.stream": uris64,
      orderedFiles: files64,
      isMultiModule: true
    }
  }, {});
  const rec64 = busMod.getInstallRequest(ab64.getBoundRequestId());
  assert.ok(rec64 && rec64.uris.length === 64 && rec64.urisOverflow === false && rec64.orderedFilesOverflow === false);
  const sheet64 = sheetFactory(ab64.getLocalStorage());
  renderSheet(sheet64);
  assert.equal(sheet64.isConfirmEnabled(), true, "64-module exact limit is allowed");
  findNodes(sheet64._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(fsOpened.length, 64);
  assert.equal(fsClosed.length, 64);
  assert.equal(nativeCalls.length, 1);
  assert.equal(nativeCalls[0].fn, "installStagedFdsAsync");
  assert.equal(nativeCalls[0].fds.length, 64);
  assert.equal(sheet64.__isError.get(), false);
  sheet64.aboutToBeDeleted();
  ab64.onDestroy();
});

await test("UI_polish_display_name_source_map_icon_security_and_autoclose", async () => {
  /* Real valid minimal binary headers for PNG, JPEG, and WebP */
  const pngBytes = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89
  ]);
  const jpgBytes = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
  const webpBytes = Buffer.from([
    0x52, 0x49, 0x46, 0x46, 0x1a, 0x00, 0x00, 0x00,
    0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20
  ]);
  const validPngUri = "data:image/png;base64," + pngBytes.toString("base64");
  const validJpgUri = "data:image/jpeg;base64," + jpgBytes.toString("base64");
  const validWebpUri = "data:image/webp;base64," + webpBytes.toString("base64");

  /* 1. App icon strict validation matrix */
  assert.equal(busMod.sanitizeAppIconBase64(validPngUri), validPngUri);
  assert.equal(busMod.sanitizeAppIconBase64(validJpgUri), validJpgUri);
  assert.equal(busMod.sanitizeAppIconBase64(validWebpUri), validWebpUri);
  /* Exact 192 KiB (196608-byte) valid PNG boundary passes; >192 KiB fails */
  assert.equal(busMod.MAX_APP_ICON_DATA_URI_BYTES, 192 * 1024);
  const maxPrefix = "data:image/png;base64,";
  const maxPayloadChars = busMod.MAX_APP_ICON_DATA_URI_BYTES - maxPrefix.length;
  const maxRawLen = Math.floor(maxPayloadChars / 4) * 3;
  const exactBuf = Buffer.alloc(maxRawLen, 0x41);
  pngBytes.copy(exactBuf, 0);
  const exactUri = maxPrefix + exactBuf.toString("base64");
  assert.ok(exactUri.length <= busMod.MAX_APP_ICON_DATA_URI_BYTES);
  assert.equal(busMod.sanitizeAppIconBase64(exactUri), exactUri, "<=192KiB valid PNG accepted");
  const overBuf = Buffer.alloc(maxRawLen + 3, 0x41);
  pngBytes.copy(overBuf, 0);
  const overUri = maxPrefix + overBuf.toString("base64");
  assert.ok(overUri.length > busMod.MAX_APP_ICON_DATA_URI_BYTES);
  assert.equal(busMod.sanitizeAppIconBase64(overUri), "", ">192KiB icon rejected");
  /* ~90 KiB PNG Data URI (above old 65536 cap, below 192 KiB) passes sanitize + createInstallRequest + sheet render */
  const hiResBuf = Buffer.alloc(67500, 0x42);
  pngBytes.copy(hiResBuf, 0);
  const hiResPngUri = maxPrefix + hiResBuf.toString("base64");
  assert.ok(hiResPngUri.length > 65536 && hiResPngUri.length < busMod.MAX_APP_ICON_DATA_URI_BYTES);
  assert.equal(busMod.sanitizeAppIconBase64(hiResPngUri), hiResPngUri, "~90KiB valid PNG accepted");
  busMod.resetInstallRequestsForTest();
  const hiResReq = busMod.createInstallRequest({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/doubao.hap",
    displayName: "豆包",
    appIconBase64: hiResPngUri
  }, "owner-hires-test");
  assert.equal(hiResReq.appIconBase64, hiResPngUri, "~90KiB valid PNG passed through createInstallRequest");
  assert.equal(busMod.createInstallRequest({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/over.hap",
    appIconBase64: overUri
  }, "owner-over-test").appIconBase64, "", ">192KiB icon dropped in createInstallRequest");
  assert.equal(busMod.createInstallRequest({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/svg.hap",
    appIconBase64: "data:image/svg+xml;base64," + Buffer.from("<svg/>").toString("base64")
  }, "owner-svg-test").appIconBase64, "", "SVG icon dropped in createInstallRequest");
  /* Window recreate retains ~90 KiB PNG icon and keeps Image wrapper visible while fallback is hidden */
  busMod.resetInstallRequestsForTest();
  const abHiRes = new abMod.default();
  abHiRes.onCreate({
    uri: "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/doubao.hap",
    parameters: {
      "ohos.aafwk.param.callerBundleName": "org.paeoniaos.store",
      displayName: "豆包",
      appIconBase64: hiResPngUri
    }
  }, {});
  const wsHiRes = {
    getMainWindow: (cb) => cb(0, null),
    loadContent: () => {}
  };
  abHiRes.onWindowStageCreate(wsHiRes);
  const shHiRes1 = sheetFactory(abHiRes.getLocalStorage());
  renderSheet(shHiRes1);
  shHiRes1.aboutToBeDeleted();
  abHiRes.onWindowStageCreate(wsHiRes);
  const shHiRes2 = sheetFactory(abHiRes.getLocalStorage());
  renderSheet(shHiRes2);
  const hiResImgs = findNodes(shHiRes2._root, (n) => n.tag === "Image");
  assert.equal(hiResImgs.length, 1, "recreated InstallSheet renders ~90KiB Image");
  assert.equal(hiResImgs[0].arg, hiResPngUri);
  const hiResImgWrap = findNodes(shHiRes2._root, (n) => n.tag === "Column" && n.children.some((c) => c.tag === "Image"))[0];
  assert.equal(hiResImgWrap.props.visibility, globalThis.Visibility.Visible);
  shHiRes2.aboutToBeDeleted();
  abHiRes.onDestroy();
  busMod.resetInstallRequestsForTest();

  const badIcons = [
    "",
    "https://evil.example/icon.png",
    "http://127.0.0.1/icon.png",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "data:image/svg+xml;base64," + Buffer.from("<svg><script>alert(1)</script></svg>").toString("base64"),
    "data:image/gif;base64," + Buffer.from("GIF89a123456").toString("base64"),
    "data:image/png;base64," + jpgBytes.toString("base64"),
    "data:image/jpeg;base64," + pngBytes.toString("base64"),
    "data:image/webp;base64," + pngBytes.toString("base64"),
    "data:image/png;base64," + pngBytes.toString("base64").slice(0, 10) + "\n" + pngBytes.toString("base64").slice(10),
    " " + validPngUri,
    validPngUri + " ",
    "data:image/png;base64,not!valid!base64==",
    "data:image/png;base64," + pngBytes.toString("base64").replace(/=+$/, "") + "Z",
    "data:image/png;base64," + Buffer.from("NOTPNG000000").toString("base64"),
    null,
    12345
  ];
  for (const bad of badIcons) {
    assert.equal(busMod.sanitizeAppIconBase64(bad), "", "Must drop invalid icon: " + String(bad).slice(0, 48));
  }

  /* 2. Display name sanitization, UUID fallback & friendly source mapping */
  assert.equal(busMod.resolveSourceDisplayName("org.paeoniaos.store"), "Paeonia Store");
  assert.equal(busMod.resolveSourceDisplayName("com.huawei.hmos.files"), "文件管理");
  assert.equal(busMod.resolveSourceDisplayName("org.paeoniaos.store", "org.paeoniaos.store", true), "Paeonia Store");
  assert.equal(busMod.resolveSourceDisplayName("org.paeoniaos.store", "  我的商店\n\u0000  ", true), "我的商店");
  assert.equal(busMod.resolveSourceDisplayName("com.evil.app", "Paeonia Store"), "com.evil.app");
  assert.equal(busMod.resolveSourceDisplayName("com.evil.app", "Paeonia Store", false), "com.evil.app");
  assert.equal(busMod.isTrustedSourceDisplayCaller("org.paeoniaos.store"), true);
  assert.equal(busMod.isTrustedSourceDisplayCaller("org.paeoniaos.device.services"), true);
  assert.equal(busMod.isTrustedSourceDisplayCaller("com.evil.app"), false);
  assert.equal(busMod.isTrustedSourceDisplayCaller(""), false);
  assert.equal(busMod.resolvePositiveByteSize(0, 1048576, 512), 1048576);
  assert.equal(busMod.resolvePositiveByteSize(0, 0, 2048), 2048);
  assert.equal(busMod.resolvePositiveByteSize(-5, Number.NaN, 0), 0);
  assert.equal(busMod.deriveReadableAppNameFromFileName("3f8a9c12-4b5d-4e6f-8a9b-1234567890ab.hap"), "待安装应用");
  assert.equal(busMod.deriveReadableAppNameFromFileName("Doubao_16.0.4.hap"), "Doubao_16.0.4");
  assert.equal(busMod.deriveReadableAppNameFromFileName("a.hsp", true), "多模块安装包");
  assert.equal(busMod.formatInstallMetaLine("16.0.4", Math.round(519.8 * 1024 * 1024), false, 1), "v16.0.4  519.8 MB");
  assert.equal(busMod.formatInstallMetaLine("v2.1.0", 0, true, 3), "v2.1.0  共 3 个模块");
  assert.equal(busMod.formatInstallMetaLine("", 0, false, 1), "");
  assert.equal(busMod.sanitizeDisplayText("应用\u001b\u0000名称\u202e测试\u00b7版", 80), "应用名称测试 版");
  assert.equal(busMod.sanitizeDisplayText("A".repeat(120), 80).length, 80);

  /* 3. Clean native confirmation sheet UI, icon onError fallback & terminateSelf() on cancel */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  mockCtxLocalStorage = undefined;
  let termCalls = 0;
  const ab = new abMod.default();
  ab.context = { terminateSelf: () => { termCalls += 1; return Promise.resolve(); } };
  const hapUri = "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/3f8a9c12-4b5d-4e6f-8a9b-1234567890ab.hap";
  ab.onCreate({
    uri: hapUri,
    flags: 1,
    parameters: {
      "ohos.aafwk.param.callerBundleName": "org.paeoniaos.store",
      source: "org.paeoniaos.store",
      displayName: "豆包",
      versionName: "16.0.4",
      versionCode: 160004,
      fileSizeBytes: Math.round(519.8 * 1024 * 1024),
      appIconBase64: validPngUri
    }
  }, {});
  const rec = busMod.getInstallRequest(ab.getBoundRequestId());
  assert.equal(rec.appName, "豆包");
  assert.equal(rec.displayName, "豆包");
  assert.equal(rec.sourceDisplayName, "Paeonia Store");
  assert.equal(rec.appIconBase64, validPngUri);

  const sheet = sheetFactory(ab.getLocalStorage());
  renderSheet(sheet);
  const fullText = nodeText(sheet._root);
  assert.ok(fullText.includes("安装应用"), "header is concise 安装应用");
  assert.ok(fullText.includes("豆包"), "shows real app name");
  assert.ok(fullText.includes("v16.0.4  519.8 MB"), "shows formatted version and size");
  assert.ok(fullText.includes("来自 Paeonia Store"), "shows friendly source name");
  for (const forbidden of [
    "pkg-req-",
    "file://",
    "org.paeoniaos.store",
    "请求编号",
    "文件位置",
    "安全提示",
    "确认执行校验与安装",
    "取消本次安装",
    "请核对来源与文件名",
    "3f8a9c12-4b5d-4e6f-8a9b-1234567890ab"
  ]) {
    assert.ok(!fullText.includes(forbidden), "UI must NOT expose noisy/raw token: " + forbidden);
  }
  assert.equal(sheet.__statusMsg.get(), "", "initial pending state has clean empty status strip");

  const imgs = findNodes(sheet._root, (n) => n.tag === "Image");
  assert.equal(imgs.length, 1, "valid PNG icon renders Image node");
  assert.equal(imgs[0].arg, validPngUri);
  assert.equal(imgs[0].props.width, 64);
  assert.equal(imgs[0].props.height, 64);
  assert.equal(imgs[0].props.borderRadius, 14);
  assert.equal(typeof imgs[0].props.onError, "function");
  imgs[0].props.onError();
  assert.equal(sheet.__iconLoadFailed.get(), true, "onError switches to fallback icon");

  const cancelBtns = findNodes(sheet._root, (n) => n.tag === "Button" && nodeText(n) === "取消");
  assert.equal(cancelBtns.length, 1);
  /* P1-2 & P1-D3: Rapid double-click on cancel invokes close strictly once */
  cancelBtns[0].props.onClick();
  cancelBtns[0].props.onClick();
  assert.equal(busMod.getInstallRequest(ab.getBoundRequestId()).status, "cancelled");
  assert.equal(termCalls, 1, "Cancel button MUST invoke abilityContext.terminateSelf() strictly once");
  sheet.aboutToBeDeleted();
  ab.onDestroy();

  /* 4. Complete flow: valid install switches primary button to 完成 and clicking closes window */
  busMod.resetInstallRequestsForTest();
  nativeCalls.length = 0;
  let termDone = 0;
  const abDone = new abMod.default();
  abDone.context = { terminateSelf: () => { termDone += 1; return Promise.resolve(); } };
  const storeHap = "file://org.paeoniaos.store/data/storage/el2/base/haps/entry/files/paeonia_downloads/a/1/good.hap";
  abDone.onCreate({
    uri: storeHap,
    flags: 1,
    parameters: {
      source: "com.huawei.hmos.files",
      appName: "测试应用",
      appIconBase64: "https://evil.example/remote.png"
    }
  }, {});
  const sheetDone = sheetFactory(abDone.getLocalStorage());
  renderSheet(sheetDone);
  assert.equal(findNodes(sheetDone._root, (n) => n.tag === "Image").length, 0, "malicious remote URL drops icon");
  assert.ok(nodeText(sheetDone._root).includes("来自 文件管理"));
  const installBtn = findNodes(sheetDone._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0];
  installBtn.props.onClick();
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(sheetDone.__completed.get(), true);
  assert.equal(busMod.getInstallRequest(abDone.getBoundRequestId()).status, "completed");
  /* Re-render after completion to verify button switches to 完成 and clicking closes window without re-installing */
  sheetDone._root.children.length = 0;
  sheetDone._stack = [sheetDone._root];
  renderSheet(sheetDone);
  const doneBtns = findNodes(sheetDone._root, (n) => n.tag === "Button" && nodeText(n) === "完成");
  assert.equal(doneBtns.length, 1, "Completed state shows 完成 primary button");
  doneBtns[0].props.onClick();
  assert.equal(termDone, 1, "Clicking 完成 MUST invoke abilityContext.terminateSelf()");
  assert.equal(nativeCalls.length, 1, "Clicking 完成 must NOT re-trigger installation");
  sheetDone.aboutToBeDeleted();
  abDone.onDestroy();

  /* 5. Unbound error sheet shows 关闭 button and closes cleanly via UIContext hostContext */
  busMod.resetInstallRequestsForTest();
  let hostTermCalls = 0;
  mockCtxLocalStorage = undefined;
  const origGetUIContext = ViewPU.prototype.getUIContext;
  ViewPU.prototype.getUIContext = function () {
    return { getHostContext: () => ({ terminateSelf: () => { hostTermCalls += 1; return Promise.resolve(); } }) };
  };
  try {
    const emptySheet = sheetFactory(new MockLocalStorage({ boundInstallRequestId: "" }));
    renderSheet(emptySheet);
    const closeBtns = findNodes(emptySheet._root, (n) => n.tag === "Button" && nodeText(n) === "关闭");
    assert.equal(closeBtns.length, 1, "Invalid/unbound sheet shows 关闭 button");
    closeBtns[0].props.onClick();
    assert.equal(hostTermCalls, 1, "关闭 button closes window via hostContext.terminateSelf()");
    emptySheet.aboutToBeDeleted();
  } finally {
    ViewPU.prototype.getUIContext = origGetUIContext;
  }

  /* 6. Failed install preserves sanitized error and shows 关闭 button */
  busMod.resetInstallRequestsForTest();
  let termFail = 0;
  const origInstPkg = globalThis.__mockNative.installPackageAsync;
  globalThis.__mockNative.installPackageAsync = async () => JSON.stringify({
    ok: false,
    code: -13,
    message: "特权安装代理拒绝安装 (Fail-Closed)"
  });
  const abFailUi = new abMod.default();
  abFailUi.context = { terminateSelf: () => { termFail += 1; return Promise.resolve(); } };
  abFailUi.onCreate({ uri: "/storage/Users/currentUser/Download/fail.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
  const sheetFailUi = sheetFactory(abFailUi.getLocalStorage());
  renderSheet(sheetFailUi);
  findNodes(sheetFailUi._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(sheetFailUi.__installFailed.get(), true);
  assert.equal(sheetFailUi.__isError.get(), true);
  const errMsg = String(sheetFailUi.__statusMsg.get());
  assert.ok(!errMsg.includes("Fail-Closed") && !errMsg.includes("特权安装代理"));
  sheetFailUi._root.children.length = 0;
  sheetFailUi._stack = [sheetFailUi._root];
  renderSheet(sheetFailUi);
  const closeFailBtns = findNodes(sheetFailUi._root, (n) => n.tag === "Button" && nodeText(n) === "关闭");
  assert.equal(closeFailBtns.length, 1);
  closeFailBtns[0].props.onClick();
  closeFailBtns[0].props.onClick();
  assert.equal(termFail, 1, "关闭 on failed sheet invokes terminateSelf() strictly once");
  assert.equal(busMod.getInstallRequest(abFailUi.getBoundRequestId()).status, "failed",
    "P1-2: closing failed sheet MUST keep request status as failed (never cancelled)");
  globalThis.__mockNative.installPackageAsync = origInstPkg;
  sheetFailUi.aboutToBeDeleted();
  abFailUi.onDestroy();
});

await test("R2_source_spoof_block_busy_backpress_idempotent_close_and_fallbacks", async () => {
  /* 1. P1-1: Untrusted caller spoofing sourceDisplayName="Paeonia Store" and source="org.paeoniaos.store" */
  busMod.resetInstallRequestsForTest();
  const abSpoof = new abMod.default();
  abSpoof.onCreate({
    uri: "/storage/Users/currentUser/Download/spoof.hap",
    parameters: {
      "ohos.aafwk.param.callerBundleName": "com.evil.app",
      source: "org.paeoniaos.store",
      sourceDisplayName: "Paeonia Store",
      displayName: "普通应用"
    }
  }, {});
  const recSpoof = busMod.getInstallRequest(abSpoof.getBoundRequestId());
  assert.equal(recSpoof.source, "com.evil.app");
  assert.equal(recSpoof.sourceDisplayName, "com.evil.app", "Untrusted caller MUST NOT spoof Paeonia Store");
  const shSpoof = sheetFactory(abSpoof.getLocalStorage());
  renderSheet(shSpoof);
  const spoofTxt = nodeText(shSpoof._root);
  assert.ok(spoofTxt.includes("来自 com.evil.app"));
  assert.ok(!spoofTxt.includes("Paeonia Store"));
  shSpoof.aboutToBeDeleted();
  abSpoof.onDestroy();

  /* 2. P1-1: Missing AMS callerBundleName also ignores custom sourceDisplayName */
  busMod.resetInstallRequestsForTest();
  const abNoAms = new abMod.default();
  abNoAms.onCreate({
    uri: "/storage/Users/currentUser/Download/noams.hap",
    parameters: {
      source: "org.paeoniaos.store",
      sourceDisplayName: "系统官方商店",
      displayName: "测试"
    }
  }, {});
  const recNoAms = busMod.getInstallRequest(abNoAms.getBoundRequestId());
  assert.equal(recNoAms.sourceDisplayName, "Paeonia Store", "Missing AMS callerBundleName must ignore custom sourceDisplayName");
  abNoAms.onDestroy();

  /* 3. P1-1: Allowlisted AMS callers may supply custom sourceDisplayName */
  busMod.resetInstallRequestsForTest();
  const abTrusted = new abMod.default();
  abTrusted.onCreate({
    uri: "/storage/Users/currentUser/Download/ok.hap",
    parameters: {
      "ohos.aafwk.param.callerBundleName": "org.paeoniaos.device.services",
      sourceDisplayName: "系统安装器"
    }
  }, {});
  assert.equal(busMod.getInstallRequest(abTrusted.getBoundRequestId()).sourceDisplayName, "系统安装器");
  abTrusted.onDestroy();

  /* 4. P1-2: onBackPress intercepts back while busy; idempotent terminateSelf on rapid complete/cancel */
  busMod.resetInstallRequestsForTest();
  let resolveInstall = null;
  let termBusy = 0;
  const origInst = globalThis.__mockNative.installPackageAsync;
  globalThis.__mockNative.installPackageAsync = () => new Promise((r) => {
    resolveInstall = () => r(JSON.stringify({ ok: true, code: 0, message: "安装完成" }));
  });
  const abBusy = new abMod.default();
  abBusy.context = { terminateSelf: () => { termBusy += 1; return Promise.resolve(); } };
  abBusy.onCreate({ uri: "/storage/Users/currentUser/Download/busy.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
  const shBusy = sheetFactory(abBusy.getLocalStorage());
  renderSheet(shBusy);
  findNodes(shBusy._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
  assert.equal(shBusy.__busy.get(), true);
  assert.equal(shBusy.onBackPress(), true, "P1-2: onBackPress MUST return true while installing");
  assert.equal(abBusy.onBackPressed(), true, "P1-D3: Ability onBackPressed MUST return true while installing");
  shBusy.cancelInstall();
  assert.equal(termBusy, 0, "cancelInstall ignored while busy");
  resolveInstall();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(shBusy.__completed.get(), true);
  assert.equal(shBusy.onBackPress(), true, "P1-D3: completed onBackPress handles structured close");
  shBusy._root.children.length = 0;
  shBusy._stack = [shBusy._root];
  renderSheet(shBusy);
  const doneBtn = findNodes(shBusy._root, (n) => n.tag === "Button" && nodeText(n) === "完成")[0];
  doneBtn.props.onClick();
  doneBtn.props.onClick();
  shBusy.cancelInstall();
  assert.equal(termBusy, 1, "P1-2: terminateSelf MUST fire strictly once across back/done/cancel");
  assert.equal(busMod.getInstallRequest(abBusy.getBoundRequestId()).status, "completed");
  globalThis.__mockNative.installPackageAsync = origInst;
  shBusy.aboutToBeDeleted();
  abBusy.onDestroy();

  /* 5. P1-2: Precheck conflict sheet close must not flip pending status to cancelled */
  busMod.resetInstallRequestsForTest();
  let termConflict = 0;
  const abPre = new abMod.default();
  abPre.context = { terminateSelf: () => { termConflict += 1; return Promise.resolve(); } };
  abPre.onCreate({
    uri: "file://org.paeoniaos.store/a.hap",
    parameters: {
      "ohos.aafwk.param.callerBundleName": "org.paeoniaos.store",
      "ability.params.stream": ["file://org.paeoniaos.store/b.hap"]
    }
  }, {});
  const preId = abPre.getBoundRequestId();
  const shPre = sheetFactory(abPre.getLocalStorage());
  renderSheet(shPre);
  shPre.cancelInstall();
  shPre.cancelInstall();
  assert.equal(termConflict, 1);
  assert.equal(busMod.getInstallRequest(preId).status, "pending", "P1-2: precheck failed sheet close does not force cancelled");
  shPre.aboutToBeDeleted();
  abPre.onDestroy();

  /* 6. P2: Control-char-only displayName falls back to appName -> fileName; zero sizes fall through to totalSizeBytes/fileSize */
  busMod.resetInstallRequestsForTest();
  const abP2a = new abMod.default();
  abP2a.onCreate({
    uri: "/storage/Users/currentUser/Download/raw_a.hap",
    parameters: {
      displayName: "\u0000\u001b   ",
      appName: "豆包",
      fileSizeBytes: 0,
      totalSizeBytes: 1048576,
      fileSize: 512,
      versionName: "2.0"
    }
  }, {});
  const recP2a = busMod.getInstallRequest(abP2a.getBoundRequestId());
  assert.equal(recP2a.displayName, "豆包");
  assert.equal(recP2a.fileSizeBytes, 1048576);
  const shP2a = sheetFactory(abP2a.getLocalStorage());
  assert.equal(shP2a.getDisplayMetaLine(), "v2.0  1.0 MB");
  shP2a.aboutToBeDeleted();
  abP2a.onDestroy();

  const abP2b = new abMod.default();
  abP2b.onCreate({
    uri: "/storage/Users/currentUser/Download/FallbackApp.hap",
    parameters: {
      displayName: "\n\t\u0007",
      appName: "\u001b\u0000",
      fileName: "FallbackApp.hap",
      fileSizeBytes: 0,
      totalSizeBytes: 0,
      fileSize: 2048
    }
  }, {});
  const recP2b = busMod.getInstallRequest(abP2b.getBoundRequestId());
  assert.equal(recP2b.displayName, "FallbackApp");
  assert.equal(recP2b.fileSizeBytes, 2048);
  abP2b.onDestroy();

  /* 7. Nit: Image sits inside wrapper Column so __iconLoadFailed does not recreate Image */
  busMod.resetInstallRequestsForTest();
  const pngHdr = "data:image/png;base64," + Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52
  ]).toString("base64");
  const abNit = new abMod.default();
  abNit.onCreate({
    uri: "/storage/Users/currentUser/Download/icon.hap",
    parameters: { appIconBase64: pngHdr, displayName: "图标测试" }
  }, {});
  const shNit = sheetFactory(abNit.getLocalStorage());
  const imgCbs = [];
  const origObs = shNit.observeComponentCreation2.bind(shNit);
  shNit.observeComponentCreation2 = (cb, comp) => {
    if (comp === globalThis.Image) imgCbs.push(cb);
    return origObs(cb, comp);
  };
  renderSheet(shNit);
  assert.equal(imgCbs.length, 1);
  const srcOfImgCb = Function.prototype.toString.call(imgCbs[0]);
  assert.ok(!srcOfImgCb.includes("__iconLoadFailed.get"), "Nit: Image closure must NOT subscribe to __iconLoadFailed.get()");
  const imgWrapper = findNodes(shNit._root, (n) => n.tag === "Column" && n.children.some((c) => c.tag === "Image"))[0];
  assert.ok(imgWrapper && imgWrapper.props.visibility === globalThis.Visibility.Visible);
  shNit.aboutToBeDeleted();
  abNit.onDestroy();
});

await test("D3_D8_terminateSelfWithResult_backpress_fallback_and_friendly_error_ui", async () => {
  /* 1. classifyInstallFailure unit checks + path redaction + no U+00B7/U+30FB */
  const cQuoted = busMod.redactInstallTechDetail(
    'open "/data/service/my certs/a.cer" \'\/data/x y/z.hap\' dir=[/data/service/中文目录/a+b@1.hap] obj={/data/service/brace/b.hap} uri="file://org.paeoniaos.store/a/b.hap" missing=5/5'
  );
  assert.ok(!cQuoted.includes("/data/"), "MUST redact quoted, bracketed, braced, spaced, and non-ASCII paths");
  assert.ok(!cQuoted.includes("中文目录") && !cQuoted.includes("a+b@1.hap") && !cQuoted.includes("brace"), "MUST redact non-ASCII, braced, and special-char segments");
  assert.ok(cQuoted.includes('"[路径已隐藏]"') && cQuoted.includes("'[路径已隐藏]'") && cQuoted.includes("[[路径已隐藏]]") && cQuoted.includes("{[路径已隐藏]}"),
    "MUST preserve surrounding quotes, brackets, and braces when redacting paths");
  assert.ok(cQuoted.includes('uri="[URI已隐藏]"'), "MUST preserve closing quote when redacting URI");
  assert.ok(cQuoted.includes("missing=5/5"), "MUST preserve numeric ratio 5/5");

  /* 1b. P2-N2 exact f_056 regression: isolated " / " separator preserved & placeholders stay closed */
  const f056Raw =
    "安装失败 (rc=-5): INSTALL_ERR cleaned=0 warnings=0: CERT_MISSING(missing=5/5 dir=/data/service/el1/public/dijun/certs first=dijun_sub_ca.cert.pem): unsigned pkg needs local certs; plaintext commercial pkg installs directly without certs, or sign unsigned pkg on host / deploy user certs (never bundle private keys in /vendor)";
  const f056Out = busMod.redactInstallTechDetail(f056Raw);
  assert.ok(!f056Out.includes("/data/"), "f_056 MUST redact /data/...");
  assert.ok(!f056Out.includes("/vendor"), "f_056 MUST redact /vendor");
  assert.ok(f056Out.includes("dir=[路径已隐藏]"), "f_056 MUST redact dir=/data/... to dir=[路径已隐藏]");
  assert.ok(f056Out.includes("in [路径已隐藏])"), "f_056 MUST redact /vendor to [路径已隐藏]");
  assert.ok(f056Out.includes("on host / deploy user certs"), "f_056 MUST preserve natural-language ' / ' separator");
  assert.ok(f056Out.includes("missing=5/5"), "f_056 MUST preserve ratio 5/5");
  assert.equal((f056Out.match(/\[/g) || []).length, (f056Out.match(/\]/g) || []).length, "f_056 brackets balanced");
  assert.ok(!/\[(?:路径|URI)已隐藏(?!\])/.test(f056Out), "f_056 zero unclosed placeholder");
  const f056Classified = busMod.classifyInstallFailure(-5, f056Raw);
  assert.ok(f056Classified.techDetail.includes("on host / deploy user certs"));
  assert.ok(!f056Classified.techDetail.includes("/data/") && !f056Classified.techDetail.includes("/vendor"));

  /* 1c. P2-N2 boundary & negative matrix: root assignments, quoted spaced paths, English 'A / B', truncation split guard */
  assert.equal(busMod.redactInstallTechDetail("dir=/"), "dir=[路径已隐藏]");
  assert.equal(busMod.redactInstallTechDetail("path=/"), "path=[路径已隐藏]");
  assert.equal(busMod.redactInstallTechDetail("dir=/ next"), "dir=[路径已隐藏] next");
  assert.equal(busMod.redactInstallTechDetail("path=/; next"), "path=[路径已隐藏]; next");
  assert.equal(busMod.redactInstallTechDetail("[/] {/} (/)"), "[[路径已隐藏]] {[路径已隐藏]} ([路径已隐藏])");
  assert.equal(busMod.redactInstallTechDetail('"/data/a b/c"'), '"[路径已隐藏]"');
  assert.equal(busMod.redactInstallTechDetail("'/data/a b/c'"), "'[路径已隐藏]'");
  assert.equal(busMod.redactInstallTechDetail("/vendor"), "[路径已隐藏]");
  assert.equal(busMod.redactInstallTechDetail("/"), "[路径已隐藏]");
  assert.equal(busMod.redactInstallTechDetail(" / "), "[路径已隐藏]");
  assert.equal(busMod.redactInstallTechDetail("/ leading"), "[路径已隐藏] leading");
  assert.equal(busMod.redactInstallTechDetail("a // b"), "a [路径已隐藏] b");
  assert.equal(busMod.redactInstallTechDetail("A / B"), "A / B");
  assert.equal(busMod.redactInstallTechDetail("host / deploy"), "host / deploy");
  const maxTechLen = busMod.MAX_INSTALL_TECH_DETAIL_LEN;
  assert.ok(maxTechLen >= 300, "techDetail max length holds full f_056 diagnostic");
  const partialPlaceholderRe = /\[(?:路|路径|路径已|路径已隐|路径已隐藏|U|UR|URI|URI已|URI已隐|URI已隐藏)$/;
  for (let pad = maxTechLen - 12; pad <= maxTechLen + 2; ++pad) {
    for (const token of ["/data/secret/file", "file://org.paeoniaos.store/a/b.hap", "[路径已隐藏]", "[URI已隐藏]"]) {
      const sample = "a".repeat(Math.max(0, pad - 1)) + " " + token + " tail";
      const out = busMod.redactInstallTechDetail(sample);
      assert.ok(out.length <= maxTechLen, `len <= ${maxTechLen} at pad=${pad}`);
      assert.ok(!/\[(?:路径|URI)已隐藏(?!\])/.test(out), `no unclosed placeholder at pad=${pad} for ${token}`);
      if (partialPlaceholderRe.test(out)) {
        assert.ok(out.endsWith("[路径已隐藏]") || out.endsWith("[URI已隐藏]"), `partial placeholder leak at pad=${pad}: ${out.slice(-16)}`);
      }
      assert.ok(!out.includes("/data/secret") && !out.includes("file://"), `no raw path/URI leak at pad=${pad}`);
    }
  }
  const surOut = busMod.redactInstallTechDetail("a".repeat(maxTechLen - 1) + "\uD83D\uDE00 tail");
  assert.ok(surOut.length <= maxTechLen);
  const lastSur = surOut.charCodeAt(surOut.length - 1);
  assert.ok(!(lastSur >= 0xd800 && lastSur <= 0xdbff), "no dangling high surrogate at truncation boundary");

  const cLeakyCn = busMod.classifyInstallFailure(-5, "安装失败 (rc=-5)");
  assert.equal(cLeakyCn.userMessage, "安装包未能完成安装，请检查安装包完整性或重试。",
    "isFriendlyChineseMessage MUST reject raw rc= leakage");
  assert.equal(
    busMod.classifyInstallFailure(-13, "安装异常 err=-13").userMessage,
    "安装包未能完成安装，请检查安装包完整性或重试。"
  );
  assert.equal(
    busMod.classifyInstallFailure(-9, "打开异常 fd=3").userMessage,
    "安装包未能完成安装，请检查安装包完整性或重试。"
  );

  const cCert = busMod.classifyInstallFailure(
    -5,
    "INSTALL_ERR cleaned=0 warnings=0: CERT_MISSING(missing=5/5 dir=/data/service/el1/public/dijun_hap_installd/certs extra=file://org.paeoniaos.store/a/b.hap)"
  );
  assert.equal(cCert.reasonCode, "CERT_MISSING");
  assert.equal(
    cCert.userMessage,
    "未配置本机应用重签证书，暂无法安装未签名安装包。请先部署本机证书或安装官方签名包。"
  );
  assert.ok(!cCert.userMessage.includes("/") && !cCert.userMessage.includes("CERT_MISSING"));
  assert.ok(cCert.techDetail.includes("CERT_MISSING") && cCert.techDetail.includes("-5"));
  assert.ok(cCert.techDetail.includes("missing=5/5"), "preserve ratio 5/5 in tech detail");
  assert.ok(!cCert.techDetail.includes("/data/service/"), "redact absolute POSIX path");
  assert.ok(!cCert.techDetail.includes("file://org.paeoniaos.store"), "redact file:// URI");

  const cAnc = busMod.classifyInstallFailure(-5, "INSTALL_ERR: cannot anchor install directory walk");
  assert.equal(cAnc.reasonCode, "ANCHOR_DIR_WALK");
  assert.equal(cAnc.userMessage, "多模块安装包目录校验受限，安装已中止。");

  const cCont = busMod.classifyInstallFailure(-35, "CONTAINER_NOT_RUNNING: container stopped");
  assert.equal(cCont.reasonCode, "CONTAINER_NOT_RUNNING");
  assert.equal(cCont.userMessage, "安卓容器未运行，请先开启容器后再试。");

  const cOther = busMod.classifyInstallFailure(-17, "weird failure at /tmp/secret/path/");
  assert.equal(cOther.reasonCode, "INSTALL_FAILED");
  assert.equal(cOther.userMessage, "安装包未能完成安装，请检查安装包完整性或重试。");
  assert.ok(!cOther.techDetail.includes("/tmp/secret"));

  assert.equal(busMod.sanitizeExitReasonCode("bad/../path:ok"), "BADPATHOK");

  const origInst = globalThis.__mockNative.installPackageAsync;
  try {
    /* 2. installed -> resultCode=0, status="installed", rc=0 */
    busMod.resetInstallRequestsForTest();
    const resDone = [];
    let fbDone = 0;
    globalThis.__mockNative.installPackageAsync = async () => JSON.stringify({
      ok: true, code: 0, message: "安装完成"
    });
    const ab1 = new abMod.default();
    ab1.context = {
      terminateSelfWithResult: (r) => { resDone.push(r); return Promise.resolve(); },
      terminateSelf: () => { fbDone += 1; return Promise.resolve(); }
    };
    ab1.onCreate({ uri: "/storage/Users/currentUser/Download/ok1.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
    const req1 = ab1.getBoundRequestId();
    const sh1 = sheetFactory(ab1.getLocalStorage());
    renderSheet(sh1);
    findNodes(sh1._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    sh1._root.children.length = 0;
    sh1._stack = [sh1._root];
    renderSheet(sh1);
    findNodes(sh1._root, (n) => n.tag === "Button" && nodeText(n) === "完成")[0].props.onClick();
    sh1.onBackPress();
    assert.equal(resDone.length, 1);
    assert.equal(fbDone, 0);
    assert.deepEqual(resDone[0], {
      resultCode: 0,
      want: { parameters: { status: "installed", rc: 0, reason: "", requestId: req1 } }
    });
    assert.equal(busMod.getInstallRequest(req1).status, "completed");
    sh1.aboutToBeDeleted();
    ab1.onDestroy();

    /* 3. cancelled via onBackPress -> resultCode=1, status="cancelled", rc=-1 */
    busMod.resetInstallRequestsForTest();
    const resCan = [];
    const ab2 = new abMod.default();
    ab2.context = {
      terminateSelfWithResult: (r) => { resCan.push(r); return Promise.resolve(); }
    };
    ab2.onCreate({ uri: "/storage/Users/currentUser/Download/can.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
    const req2 = ab2.getBoundRequestId();
    const sh2 = sheetFactory(ab2.getLocalStorage());
    renderSheet(sh2);
    assert.equal(sh2.onBackPress(), true);
    assert.equal(sh2.onBackPress(), true);
    assert.equal(resCan.length, 1);
    assert.deepEqual(resCan[0], {
      resultCode: 1,
      want: { parameters: { status: "cancelled", rc: -1, reason: "", requestId: req2 } }
    });
    assert.equal(busMod.getInstallRequest(req2).status, "cancelled");
    sh2.aboutToBeDeleted();
    ab2.onDestroy();

    /* 4. failed CERT_MISSING -> friendly Chinese default + collapsible detail + resultCode=2 on back */
    busMod.resetInstallRequestsForTest();
    const resFail = [];
    globalThis.__mockNative.installPackageAsync = async () => JSON.stringify({
      ok: false,
      code: -5,
      message: "INSTALL_ERR cleaned=0 warnings=0: CERT_MISSING(missing=5/5 dir=/data/service/el1/public/dijun_hap_installd/certs)"
    });
    const ab3 = new abMod.default();
    ab3.context = {
      terminateSelfWithResult: (r) => { resFail.push(r); return Promise.resolve(); }
    };
    ab3.onCreate({ uri: "/storage/Users/currentUser/Download/unsigned.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
    const req3 = ab3.getBoundRequestId();
    const sh3 = sheetFactory(ab3.getLocalStorage());
    renderSheet(sh3);
    findNodes(sh3._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    sh3._root.children.length = 0;
    sh3._stack = [sh3._root];
    renderSheet(sh3);
    const collapsedTxt = nodeText(sh3._root);
    assert.ok(collapsedTxt.includes("未配置本机应用重签证书，暂无法安装未签名安装包。"));
    assert.ok(collapsedTxt.includes("查看技术详情"));
    assert.ok(!collapsedTxt.includes("CERT_MISSING"), "default collapsed MUST hide raw reason token");
    assert.ok(!collapsedTxt.includes("/data/service/"), "default collapsed MUST hide raw path");
    assert.ok(!collapsedTxt.includes("INSTALL_ERR"), "default collapsed MUST hide raw english diag");
    assert.equal(sh3.__showTechDetail.get(), false);
    const toggleBtnOnErr = findNodes(sh3._root, (n) => n.tag === "Button" && nodeText(n) === "查看技术详情")[0];
    assert.equal(toggleBtnOnErr.props.enabled, true, "toggle button enabled on failure");

    /* Expand tech detail */
    findNodes(sh3._root, (n) => n.tag === "Button" && nodeText(n) === "查看技术详情")[0].props.onClick();
    sh3._root.children.length = 0;
    sh3._stack = [sh3._root];
    renderSheet(sh3);
    const expandedTxt = nodeText(sh3._root);
    assert.ok(expandedTxt.includes("收起技术详情"));
    assert.ok(expandedTxt.includes("CERT_MISSING") && expandedTxt.includes("-5"));
    assert.ok(!expandedTxt.includes("/data/service/"), "expanded detail MUST redact absolute path");

    /* Collapse again */
    findNodes(sh3._root, (n) => n.tag === "Button" && nodeText(n) === "收起技术详情")[0].props.onClick();
    assert.equal(sh3.__showTechDetail.get(), false);

    /* Back press closes with resultCode=2 and preserves failed status */
    assert.equal(sh3.onBackPress(), true);
    assert.equal(resFail.length, 1);
    assert.deepEqual(resFail[0], {
      resultCode: 2,
      want: { parameters: { status: "failed", rc: -5, reason: "CERT_MISSING", requestId: req3 } }
    });
    assert.equal(busMod.getInstallRequest(req3).status, "failed");
    sh3.aboutToBeDeleted();
    ab3.onDestroy();

    /* 5. terminateSelfWithResult rejection/sync throw smoothly falls back to terminateSelf */
    busMod.resetInstallRequestsForTest();
    let fbThrow = 0;
    const ab4 = new abMod.default();
    ab4.context = {
      terminateSelfWithResult: () => { throw new Error("unsupported"); },
      terminateSelf: () => { fbThrow += 1; return Promise.resolve(); }
    };
    ab4.onCreate({ uri: "/storage/Users/currentUser/Download/fb.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
    const sh4 = sheetFactory(ab4.getLocalStorage());
    renderSheet(sh4);
    sh4.cancelInstall();
    assert.equal(fbThrow, 1, "sync throw from terminateSelfWithResult falls back to terminateSelf");
    sh4.aboutToBeDeleted();
    ab4.onDestroy();

    /* 6. Ability onBackPressed emits structured result if page did not close first */
    busMod.resetInstallRequestsForTest();
    const abBack = [];
    const ab5 = new abMod.default();
    ab5.context = {
      terminateSelfWithResult: (r) => { abBack.push(r); return Promise.resolve(); }
    };
    ab5.onCreate({
      uri: "file://org.paeoniaos.store/a.hap",
      parameters: {
        "ohos.aafwk.param.callerBundleName": "org.paeoniaos.store",
        "ability.params.stream": ["file://org.paeoniaos.store/b.hap"]
      }
    }, {});
    const req5 = ab5.getBoundRequestId();
    const sh5 = sheetFactory(ab5.getLocalStorage());
    renderSheet(sh5);
    assert.equal(ab5.onBackPressed(), true);
    assert.equal(abBack.length, 1);
    assert.deepEqual(abBack[0], {
      resultCode: 2,
      want: { parameters: { status: "failed", rc: -22, reason: "STREAM_URI_CONFLICT", requestId: req5 } }
    });
    assert.equal(busMod.getInstallRequest(req5).status, "pending", "precheck status stays pending");
    sh5.aboutToBeDeleted();
    ab5.onDestroy();

    /* 7. Ability onBackPressed on pending valid request transitions status to cancelled & blocks submission */
    busMod.resetInstallRequestsForTest();
    const abCanRes = [];
    const ab6 = new abMod.default();
    ab6.context = {
      terminateSelfWithResult: (r) => { abCanRes.push(r); return Promise.resolve(); }
    };
    ab6.onCreate({ uri: "/storage/Users/currentUser/Download/ab_cancel.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
    const req6 = ab6.getBoundRequestId();
    assert.equal(ab6.onBackPressed(), true);
    assert.equal(abCanRes.length, 1);
    assert.deepEqual(abCanRes[0], {
      resultCode: 1,
      want: { parameters: { status: "cancelled", rc: -1, reason: "", requestId: req6 } }
    });
    assert.equal(busMod.getInstallRequest(req6).status, "cancelled", "Ability backpress MUST transition pending to cancelled");
    assert.equal(busMod.beginInstallRequestSubmission(req6).ok, false, "Cancelled request MUST reject later submission");
    ab6.onDestroy();

    /* 8. Ability onBackPressed BEFORE InstallSheet constructs still returns precheck failure */
    busMod.resetInstallRequestsForTest();
    const abEarlyRes = [];
    const ab7 = new abMod.default();
    ab7.context = {
      terminateSelfWithResult: (r) => { abEarlyRes.push(r); return Promise.resolve(); }
    };
    ab7.onCreate({
      uri: "file://org.paeoniaos.store/a.hap",
      parameters: {
        "ohos.aafwk.param.callerBundleName": "org.paeoniaos.store",
        "ability.params.stream": ["file://org.paeoniaos.store/b.hap"]
      }
    }, {});
    const req7 = ab7.getBoundRequestId();
    assert.equal(ab7.onBackPressed(), true);
    assert.equal(abEarlyRes.length, 1);
    assert.deepEqual(abEarlyRes[0], {
      resultCode: 2,
      want: { parameters: { status: "failed", rc: -22, reason: "STREAM_URI_CONFLICT", requestId: req7 } }
    });
    ab7.onDestroy();

    /* 9. terminateSelfWithResult async rejection falls back to terminateSelf */
    busMod.resetInstallRequestsForTest();
    let fbAsync = 0;
    const ab8 = new abMod.default();
    ab8.context = {
      terminateSelfWithResult: () => Promise.reject(new Error("rpc failed")),
      terminateSelf: () => { fbAsync += 1; return Promise.resolve(); }
    };
    ab8.onCreate({ uri: "/storage/Users/currentUser/Download/fbasync.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
    const sh8 = sheetFactory(ab8.getLocalStorage());
    renderSheet(sh8);
    assert.equal(findNodes(sh8._root, (n) => n.tag === "Button" && nodeText(n) === "查看技术详情")[0].props.enabled, false,
      "toggle button disabled when no error");
    sh8.cancelInstall();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(fbAsync, 1, "async rejection from terminateSelfWithResult falls back to terminateSelf");
    sh8.aboutToBeDeleted();
    ab8.onDestroy();

    /* 10. Rejected install promise classifies CERT_MISSING & null resolution fails safely */
    busMod.resetInstallRequestsForTest();
    const ab9Res = [];
    const ab9 = new abMod.default();
    ab9.context = { terminateSelfWithResult: (r) => { ab9Res.push(r); return Promise.resolve(); } };
    ab9.onCreate({ uri: "/storage/Users/currentUser/Download/rej.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
    const req9 = ab9.getBoundRequestId();
    const sh9 = sheetFactory(ab9.getLocalStorage());
    sh9.bridge.installPackageAsync = () => Promise.reject(
      Object.assign(new Error("INSTALL_ERR: CERT_MISSING(missing=5/5 dir=\"/data/service/certs\")"), { code: -5 })
    );
    renderSheet(sh9);
    findNodes(sh9._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sh9.__installFailed.get(), true);
    assert.ok(String(sh9.__statusMsg.get()).includes("未配置本机应用重签证书"));
    assert.ok(!String(sh9.__techDetail.get()).includes("/data/service/certs"));
    assert.equal(sh9.onBackPress(), true);
    assert.deepEqual(ab9Res[0], {
      resultCode: 2,
      want: { parameters: { status: "failed", rc: -5, reason: "CERT_MISSING", requestId: req9 } }
    });
    sh9.aboutToBeDeleted();
    ab9.onDestroy();

    /* 11. Null install resolution fails safely without throwing */
    busMod.resetInstallRequestsForTest();
    const ab10Res = [];
    const ab10 = new abMod.default();
    ab10.context = { terminateSelfWithResult: (r) => { ab10Res.push(r); return Promise.resolve(); } };
    ab10.onCreate({ uri: "/storage/Users/currentUser/Download/nullres.hap", parameters: { source: "com.huawei.hmos.files" } }, {});
    const req10 = ab10.getBoundRequestId();
    const sh10 = sheetFactory(ab10.getLocalStorage());
    sh10.bridge.installPackageAsync = () => Promise.resolve(null);
    renderSheet(sh10);
    findNodes(sh10._root, (n) => n.tag === "Button" && nodeText(n) === "安装")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sh10.__installFailed.get(), true);
    assert.equal(sh10.onBackPress(), true);
    assert.deepEqual(ab10Res[0], {
      resultCode: 2,
      want: { parameters: { status: "failed", rc: -1, reason: "INSTALL_FAILED", requestId: req10 } }
    });
    sh10.aboutToBeDeleted();
    ab10.onDestroy();
  } finally {
    globalThis.__mockNative.installPackageAsync = origInst;
  }
});

console.log(`ALL_L1_L4_TS_TESTS_PASS count=${passed}`);
