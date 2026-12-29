#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * test_local_backup_integration.mjs - Wave P1-1 integration & boundary suite for
 * LocalBackupExtAbility, LocalBackupBridge (`--pass-fd` NAPI contract),
 * LocalBackupPage (.130 ArkUI + ViewStack + theme + zero-leak), and merged manifests.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import module from "node:module";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const CTRL_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HAP_ROOT = path.join(CTRL_ROOT, "app/hap");
const ETS_DIR = path.join(HAP_ROOT, "entry/src/main/ets");

const mockRt = {
  native: null,
  namedRoutes: {},
  routerBackCalls: 0
};

module.registerHooks({
  resolve(spec, ctx, next) {
    if (spec === "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi") {
      return { shortCircuit: true, url: "mock://dijuncontrolnapi" };
    }
    if (spec.startsWith("@ohos:")) {
      return { shortCircuit: true, url: "mock://" + spec.slice(6) };
    }
    if (
      (spec.startsWith("./") || spec.startsWith("../")) &&
      !/\.(ts|js|mjs)$/.test(spec) &&
      ctx.parentURL?.startsWith("file://")
    ) {
      const cand = path.resolve(path.dirname(fileURLToPath(ctx.parentURL)), spec + ".ts");
      if (fs.existsSync(cand)) return { shortCircuit: true, url: pathToFileURL(cand).href };
    }
    return next(spec, ctx);
  },
  load(url, _ctx, next) {
    if (url === "mock://dijuncontrolnapi") {
      return {
        shortCircuit: true,
        format: "module",
        source: "export default new Proxy({}, { get(_t, k) { const o = globalThis.__mockLbRt.native; return o ? o[k] : undefined; } });"
      };
    }
    if (url === "mock://router") {
      return {
        shortCircuit: true,
        format: "module",
        source: "export default { getLength(){ return '1'; }, back(){ globalThis.__mockLbRt.routerBackCalls++; } };"
      };
    }
    if (url === "mock://hilog") {
      return { shortCircuit: true, format: "module", source: "export default { info(){}, warn(){}, error(){}, debug(){} };" };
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

globalThis.__mockLbRt = mockRt;

let curView = null;
let curId = -1;
let nextId = 1;
let createsInCb = 0;

class ViewPU {
  constructor() {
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
    "width", "height", "padding", "margin", "backgroundColor", "backgroundBlurStyle",
    "borderRadius", "border", "justifyContent", "alignItems", "layoutWeight", "flexShrink",
    "constraintSize", "fontSize", "maxFontScale", "fontWeight", "fontColor", "textAlign",
    "maxLines", "textOverflow", "wordBreak", "visibility", "onClick", "onChange",
    "placeholderColor", "align", "clip", "scrollBar", "scrollBarWidth", "onDidScroll",
    "edgeEffect", "strokeWidth", "color", "vertical", "checked", "draggable",
    "selectedColor", "switchPointColor", "enabled", "linearGradient", "shadow",
    "hitTestBehavior", "opacity", "type", "accessibilityText"
  ]) {
    c[m] = (val) => {
      const n = curView._re || curView._last || curView._stack[curView._stack.length - 1];
      if (n) n.props[m] = val;
    };
  }
  return c;
}

Object.assign(globalThis, {
  ViewPU,
  ObservedPropertySimplePU,
  LocalStorage: MockLocalStorage,
  SubscriberManager: { Get: () => ({ delete() {} }) },
  Stack: makeComp("Stack"),
  Column: makeComp("Column"),
  Row: makeComp("Row"),
  Scroll: makeComp("Scroll"),
  Text: makeComp("Text"),
  TextInput: makeComp("TextInput", true),
  Button: makeComp("Button"),
  Toggle: makeComp("Toggle"),
  Divider: makeComp("Divider", true),
  SymbolGlyph: makeComp("SymbolGlyph", true),
  ButtonType: { Normal: 0 },
  ToggleType: { Switch: 1 },
  InputType: { Normal: 0, Password: 7 },
  HorizontalAlign: { Start: 0, Center: 1 },
  VerticalAlign: { Center: 1 },
  Alignment: { TopStart: 0, Center: 4 },
  FlexAlign: { Start: 0, Center: 1, End: 2, SpaceBetween: 3 },
  GradientDirection: { Bottom: 3 },
  HitTestMode: { None: 3 },
  FontWeight: { Normal: 400, Medium: 500, Bold: 700 },
  TextAlign: { Start: 0, Center: 1, End: 2 },
  TextOverflow: { Ellipsis: 1 },
  WordBreak: { BREAK_WORD: 2 },
  Visibility: { Visible: 0, None: 2 },
  BarState: { Auto: 1 },
  EdgeEffect: { Spring: 0 },
  registerNamedRoute: (fn, _n, opts) => {
    if (opts?.pagePath) mockRt.namedRoutes[opts.pagePath] = { fn, opts };
  }
});

const bridgeMod = await import(pathToFileURL(path.join(ETS_DIR, "model/LocalBackupBridge.ts")).href);
const extMod = await import(pathToFileURL(path.join(ETS_DIR, "extension/LocalBackupExtAbility.ts")).href);
const pageMod = await import(pathToFileURL(path.join(ETS_DIR, "pages/LocalBackupPage.ts")).href);
const safeBus = await import(pathToFileURL(path.join(ETS_DIR, "model/SafeAreaBus.ts")).href);

function walk(n, fn) { if (!n) return; fn(n); for (const c of n.children) walk(c, fn); }
function collect(root, tag) { const r = []; walk(root, (n) => { if (n.tag === tag) r.push(n); }); return r; }

test("merged module.json5, pack.info, main_pages, settings_menu, and bilingual strings", () => {
  const appJ = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "AppScope/app.json5"), "utf8"));
  assert.ok(appJ.app.versionCode >= 3000002, "versionCode must remain >= 3000002");

  const modJ = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "entry/src/main/module.json5"), "utf8"));
  const modStr = JSON.stringify(modJ);
  assert.ok(!modStr.includes("entity.system.home"), "zero entity.system.home");
  assert.ok(!modStr.includes("action.system.home"), "zero action.system.home");
  assert.ok(!modStr.includes("ohos.want.action.home"), "zero ohos.want.action.home");

  const exts = modJ.module.extensionAbilities;
  for (const keep of ["EuiccManagerUIExtension", "SoftwareUpdateUIExtension", "LocalBackupExtAbility"]) {
    assert.ok(exts.some((e) => e.name === keep), `missing extension ${keep}`);
  }
  const lb = exts.find((e) => e.name === "LocalBackupExtAbility");
  assert.equal(lb.type, "sys/commonUI");
  assert.equal(lb.srcEntry, "./ets/extension/LocalBackupExtAbility.ets");
  assert.equal(lb.metadata.find((m) => m.name === "metadata.launcher.hidden")?.value, "true");
  assert.equal(lb.metadata.find((m) => m.name === "metadata.settings.parentKey")?.value, "system_and_updates");

  const accPerm = modJ.module.requestPermissions.find((p) => p.name === "ohos.permission.ACCESS_SYSTEM_SETTINGS");
  assert.ok(accPerm.usedScene.abilities.includes("LocalBackupExtAbility"));

  const packJ = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "pack.info"), "utf8"));
  assert.ok(packJ.summary.app.version.code >= 3000002);
  assert.ok(packJ.summary.modules[0].extensionAbilities.some((e) => e.name === "LocalBackupExtAbility"));

  const mp = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "entry/src/main/resources/base/profile/main_pages.json"), "utf8"));
  assert.ok(mp.src.includes("pages/LocalBackupPage"));
  assert.ok(mp.src.includes("euicc/EuiccManagerPage"));
  assert.ok(mp.src.includes("ota/SoftwareUpdatePage"));

  const sm = JSON.parse(fs.readFileSync(path.join(HAP_ROOT, "entry/src/main/resources/base/profile/settings_menu.json"), "utf8"));
  const menuEntry = sm.menus.find((m) => m.key === "paeoniaos_local_encrypted_backup");
  assert.ok(menuEntry);
  assert.equal(menuEntry.parentKey, "system_and_updates");
  assert.equal(menuEntry.targetExtensionAbility, "LocalBackupExtAbility");

  for (const rel of [
    "AppScope/resources/base/element/string.json",
    "AppScope/resources/en_US/element/string.json",
    "entry/src/main/resources/base/element/string.json",
    "entry/src/main/resources/en_US/element/string.json"
  ]) {
    const raw = fs.readFileSync(path.join(HAP_ROOT, rel), "utf8");
    assert.ok(!raw.includes("\u00b7") && !raw.includes("\u30fb"), `middot in ${rel}`);
    const map = Object.fromEntries(JSON.parse(raw).string.map((x) => [x.name, x.value]));
    assert.ok(map.LocalBackup_label && map.LocalBackup_summary, `missing LocalBackup strings in ${rel}`);
  }
});

test("LocalBackupBridge never leaks passphrase into paramsJson and fails closed", async () => {
  const secret = "Paeonia#SuperSecret!2026";
  const calls = [];
  const adapter = bridgeMod.createLocalBackupNativeAdapter({
    async localBackupStartAsync(paramsJson, passphrase) {
      calls.push({ fn: "start", paramsJson, passphrase });
      assert.equal(paramsJson.includes(secret), false, "passphrase leaked into paramsJson");
      assert.equal(paramsJson.toLowerCase().includes("passphrase"), false, "passphrase key in paramsJson");
      return JSON.stringify({
        status: "OK",
        archive_path: "/data/backup/b1.pabk",
        manifest_path: "/data/backup/backup_manifest.json",
        archive_bytes: 12345,
        archive_sha256: "b".repeat(64),
        entries: 5,
        skipped_blacklist: 2,
        skipped_symlink: 1,
        skipped_secret_json: 1,
        recovery_linked: true
      });
    },
    async localBackupRestoreAsync(paramsJson, passphrase) {
      calls.push({ fn: "restore", paramsJson, passphrase });
      assert.equal(paramsJson.includes(secret), false, "passphrase leaked into restore paramsJson");
      return JSON.stringify({ ok: false, errorCode: "LB_ERR_AUTH_FAILED" });
    },
    async localBackupInspectRecoveryAsync(recoveryDir) {
      calls.push({ fn: "inspect", recoveryDir });
      return JSON.stringify({
        format: "paeoniaos-backup-v1",
        part_count: 11,
        part_mask: "0x7FF",
        restore_safe_mask: "0x77F",
        total_bytes: 704,
        verified: true,
        checksums_matched: true,
        persist_readonly: true
      });
    }
  });

  const prog = [];
  const bk = await adapter.startBackup(
    {
      medium: "hdc",
      otgPath: "",
      nasUrl: "",
      domains: { appManifest: true, userFiles: true, sysConfig: true, linkRecoveryMeta: true },
      passphrase: secret
    },
    (pct, ph) => prog.push([pct, ph])
  );
  assert.equal(bk.ok, true);
  assert.equal(bk.skipped.blacklistCount, 2);
  assert.equal(bk.recovery.linked, true);
  assert.equal(calls[0].passphrase, secret);
  assert.ok(prog.length >= 2);

  const rs = await adapter.startRestore(
    { archivePath: "/data/backup/b1.pabk", restoreDir: "/data/restore", verifyOnly: false, passphrase: secret },
    () => {}
  );
  assert.equal(rs.ok, false);
  assert.equal(rs.errorCode, "LB_ERR_AUTH_FAILED");

  const rec = await adapter.inspectRecovery("/data/rec");
  assert.equal(rec.linked, true);
  assert.equal(rec.partCount, 11);
  assert.equal(rec.persistReadonly, true);

  /* Absent / malformed / throwing NAPI fail closed cleanly */
  const absent = bridgeMod.createLocalBackupNativeAdapter(null);
  assert.equal((await absent.startBackup({ medium: "hdc", otgPath: "", nasUrl: "", domains: { appManifest: true, userFiles: false, sysConfig: false, linkRecoveryMeta: false }, passphrase: secret }, () => {})).errorCode, "LB_ERR_CRYPTO");
  const badJson = bridgeMod.createLocalBackupNativeAdapter({
    async localBackupStartAsync() { return "{broken"; },
    async localBackupRestoreAsync() { throw new Error("boom"); },
    async localBackupInspectRecoveryAsync() { return "not-json"; }
  });
  assert.equal((await badJson.startBackup({ medium: "hdc", otgPath: "", nasUrl: "", domains: { appManifest: true, userFiles: false, sysConfig: false, linkRecoveryMeta: false }, passphrase: secret }, () => {})).errorCode, "LB_ERR_CRYPTO");
  assert.equal((await badJson.startRestore({ archivePath: "/a.pabk", restoreDir: "", verifyOnly: true, passphrase: secret }, () => {})).errorCode, "LB_ERR_CRYPTO");
  assert.equal((await badJson.inspectRecovery("/data/rec")).linked, false);
});

test("LocalBackupExtAbility lifecycle and LocalBackupPage ViewPU theme/stack/hygiene", async () => {
  const ext = new extMod.default();
  let loaded = "";
  const session = {
    getUIExtensionHostWindowProxy: () => ({ getWindowAvoidArea: () => ({ topRect: { height: 90 }, bottomRect: { height: 0 } }), on() {}, off() {} }),
    loadContent: (p) => { loaded = p; },
    setWindowBackgroundColor() {},
    setWindowSystemBarProperties() {}
  };
  ext.onCreate();
  ext.onSessionCreate({ parameters: { statusBarHeight: 90 } }, session);
  assert.equal(loaded, "pages/LocalBackupPage");
  assert.equal(ext.getActiveSessionCount(), 1);
  ext.onConfigurationUpdate({ colorMode: 0 });
  ext.onSessionDestroy(session);
  assert.equal(ext.getActiveSessionCount(), 0);
  ext.onDestroy();

  assert.ok(mockRt.namedRoutes["pages/LocalBackupPage"], "named route must be registered");

  safeBus.setDarkMode(false);
  const page = new pageMod.LocalBackupPage(undefined, {}, new MockLocalStorage({}));
  curView = page; curId = -1;
  try { page.initialRender(); } finally { curView = null; curId = -1; }
  assert.equal(page._stack.length, 0, "ViewStack balanced");
  assert.equal(page._root.props.backgroundColor, "#F1F3F5");

  safeBus.setDarkMode(true);
  assert.ok(page.updateDirtyElements() > 0, "dark mode reactive");
  assert.equal(page._root.props.backgroundColor, "#000000");

  const texts = collect(page._root, "Text").map((t) => String(t.arg ?? ""));
  assert.ok(texts.includes("本地加密备份与恢复"));
  assert.ok(texts.includes("仅校验备份包"));
  assert.ok(texts.includes("开始安全还原"));
  assert.ok(texts.includes("开始本地加密备份"));
  assert.ok(texts.includes("取消当前操作"));

  /* R1 P1-2: All 6 TextInputs define placeholderColor, both password inputs bind `text`,
   * typing NEVER dirties any TextInput elmtId (IME cursor-safe), and backup+restore success clear passwords */
  const allInputs = collect(page._root, "TextInput");
  assert.equal(allInputs.length, 6, "expected 6 TextInput fields");
  for (const inp of allInputs) {
    assert.ok(typeof inp.props.placeholderColor === "string" && inp.props.placeholderColor.length > 0,
      `missing placeholderColor on TextInput(${inp.arg?.placeholder})`);
  }
  const pwInputs = allInputs.filter((i) => i.props.type === InputType.Password);
  assert.equal(pwInputs.length, 2, "expected 2 password TextInputs");
  assert.equal(pwInputs[0].arg.text, "");
  assert.equal(pwInputs[1].arg.text, "");

  /* Typing into all 6 inputs must NOT dirty any TextInput element */
  const inputIds = new Set(allInputs.map((i) => i.elmtId));
  page._dirty.clear();
  allInputs[0].props.onChange("/mnt/otg/NewDir");
  allInputs[1].props.onChange("smb://192.168.1.201/NewShare");
  pwInputs[0].props.onChange("Paeonia#Strong!2026");
  pwInputs[1].props.onChange("Paeonia#Strong!2026");
  allInputs[4].props.onChange("/data/bk/new.pabk");
  allInputs[5].props.onChange("/data/rst/newdir");
  for (const id of inputIds) {
    assert.equal(page._dirty.has(id), false, `IME violation: typing dirtied TextInput elmtId=${id}`);
  }

  /* Backup success clears BOTH password fields & bumps __pwRev so native text becomes "" */
  const backupBtn = collect(page._root, "Button").find((b) =>
    collect(b, "Text").some((t) => t.arg === "开始本地加密备份")
  );
  assert.ok(backupBtn);
  mockRt.native = {
    async localBackupStartAsync() {
      return JSON.stringify({ status: "OK", archive_path: "/data/bk/done.pabk", archive_bytes: 1024 });
    },
    async localBackupRestoreAsync() {
      return JSON.stringify({ status: "OK", entries_restored: 3 });
    },
    async localBackupInspectRecoveryAsync() {
      return JSON.stringify({ linked: false });
    }
  };
  page.getController().setMedium("hdc");
  backupBtn.props.onClick();
  await new Promise((r) => setTimeout(r, 20));
  page.updateDirtyElements();
  assert.equal(pwInputs[0].arg.text, "", "backup success must clear passphrase TextInput.text");
  assert.equal(pwInputs[1].arg.text, "", "backup success must clear confirm TextInput.text");
  assert.equal(allInputs[4].arg.text, "/data/bk/done.pabk", "backup success updates archivePath input");

  /* Restore success clears BOTH password fields & bumps __pwRev so native text becomes "" */
  pwInputs[0].props.onChange("Paeonia#Restore!2026");
  pwInputs[1].props.onChange("Paeonia#Restore!2026");
  allInputs[4].props.onChange("/data/bk/done.pabk");
  allInputs[5].props.onChange("/data/rst/out");
  const restoreBtn = collect(page._root, "Button").find((b) =>
    collect(b, "Text").some((t) => t.arg === "开始安全还原")
  );
  assert.ok(restoreBtn);
  restoreBtn.props.onClick();
  await new Promise((r) => setTimeout(r, 20));
  page.updateDirtyElements();
  assert.equal(pwInputs[0].arg.text, "", "restore success must clear passphrase TextInput.text");
  assert.equal(pwInputs[1].arg.text, "", "restore success must clear confirm TextInput.text");
  mockRt.native = null;
  page.aboutToBeDeleted();

  const pageSrc = fs.readFileSync(path.join(ETS_DIR, "pages/LocalBackupPage.ts"), "utf8");
  const pageCode = pageSrc.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(?<!:)\/\/[^\n]*/g, " ");
  assert.ok(!pageCode.includes("createWithLabel"), "zero createWithLabel");
  assert.ok(!pageCode.includes("WordBreak.BREAK_ALL"), "zero BREAK_ALL");
  assert.ok(!pageSrc.includes("\u00b7") && !pageSrc.includes("\u30fb"), "zero middots");
  for (const leaf of ["Slider", "Radio", "Divider", "SymbolGlyph", "TextInput", "Image"]) {
    assert.ok(!pageCode.includes(`${leaf}.pop(`), `zero ${leaf}.pop()`);
  }
  const hexes = new Set((pageCode.match(/#[0-9A-Fa-f]{6,8}\b/g) || []).map((h) => h.toUpperCase()));
  for (const hx of hexes) {
    assert.ok(hx === "#FFFFFF" || hx === "#00000000", `unexpected hardcoded hex ${hx}`);
  }
});
