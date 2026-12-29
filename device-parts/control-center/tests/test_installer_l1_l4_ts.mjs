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
      if (!leaf) curView._stack.push(node);
    },
    createWithChild(arg) { this.create(arg); },
    pop() {
      if (leaf) throw new Error("Leaf .pop() forbidden: " + tag);
      curView._stack.pop();
    }
  };
  return new Proxy(base, {
    get(target, prop) {
      if (prop in target) return target[prop];
      return (val) => {
        const top = curView._stack[curView._stack.length - 1];
        top.props[prop] = val;
      };
    }
  });
}

for (const w of ["Column", "Row", "Scroll", "Text", "Button"]) {
  globalThis[w] = makeWidget(w, false);
}
for (const w of ["Divider", "SymbolGlyph"]) {
  globalThis[w] = makeWidget(w, true);
}
globalThis.ButtonType = { Normal: 0 };
globalThis.HorizontalAlign = { Start: 0, Center: 1 };
globalThis.VerticalAlign = { Center: 1 };
globalThis.Alignment = { TopStart: 0 };
globalThis.FlexAlign = { Center: 1 };
globalThis.FontWeight = { Medium: 500, Bold: 700 };
globalThis.TextAlign = { Center: 1 };
globalThis.TextOverflow = { Ellipsis: 1 };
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

  const confirmBtns = findNodes(sheet._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"));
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

  const confirmBtns = findNodes(sheet._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"));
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

  /* Exact multi-module inDir Want emitted by the client app DeviceInstallAdapter.ts */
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
  assert.ok(nodeText(multiSheet._root).includes("多模块安装包（共 3 个模块）"));
  assert.ok(!nodeText(multiSheet._root).includes("5 个模块"));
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
  const confirmBtn = findNodes(sheet._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0];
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
  findNodes(sheetFail._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetEx._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetLeg._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetStream._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetConflict._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetSingleConflict._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetMisorder._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetPoison._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetHap._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetApk._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetDocsApk._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheetStore._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheet65._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheet65Legacy._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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
  findNodes(sheet64._root, (n) => n.tag === "Button" && nodeText(n).includes("确认执行校验与安装"))[0].props.onClick();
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

console.log(`ALL_L1_L4_TS_TESTS_PASS count=${passed}`);
