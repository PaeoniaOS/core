#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * test_feedback_log_ui.mjs - Dedicated Node v26 native TypeScript verification suite
 * for the upgraded FeedbackLogPage, ControlBridge log/health/history APIs, and
 * direct Settings -> FeedbackLogPage routing (SectionBus + SettingsMenuExtAbility).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import module from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CTRL_ROOT = path.resolve(__dirname, "..");
const ETS_DIR = path.resolve(CTRL_ROOT, "app/hap/entry/src/main/ets");

const calls = {
  ping: 0,
  health: 0,
  list: 0,
  exportCalls: [],
  estimateCalls: [],
  startRecordCalls: [],
  deleteCalls: [],
  pasteboardWrites: [],
  startedWants: []
};

let mockStartAbilityMode = "ok";
let mockHealthResponse = {
  ok: true,
  code: 0,
  romVersion: "dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031",
  kernelVersion: "6.18.67-4k-dijun #1 SMP PREEMPT",
  selinuxMode: "enforcing",
  pstoreCount: 2,
  faultloggerCount: 3,
  recentFaultProcs: ["render_service", "camera_host"],
  latestFaultEpoch: 1766320000,
  outDir: "/storage/Users/currentUser/Download/DijunLogs",
  freeBytes: 4294967296,
  freeMb: "4096.00"
};

let mockExportsList = [
  { name: "dijun-logs-minimal-20261221_120000.tar.gz", bytes: 2097152, mtimeEpoch: 1766318400 },
  { name: "dijun-logs-full-20261220_100000.tar.gz", bytes: 10485760, mtimeEpoch: 1766224800 }
];

let mockDeleteShouldFail = false;

globalThis.__fbMockNative = {
  getLastError: () => "",
  getRomVersion: () => "dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031",
  getStateJson: () => "{}",
  logPingAsync: async () => {
    calls.ping += 1;
    return JSON.stringify({
      ok: true, code: 0,
      romVersion: "dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031",
      recording: false, readOnly: true
    });
  },
  logHealthSummaryAsync: async () => {
    calls.health += 1;
    return JSON.stringify(mockHealthResponse);
  },
  logListExportsAsync: async () => {
    calls.list += 1;
    return JSON.stringify({
      ok: true, code: 0,
      outDir: "/storage/Users/currentUser/Download/DijunLogs",
      freeBytes: 4294967296,
      freeMb: "4096.00",
      totalCount: mockExportsList.length,
      items: mockExportsList
    });
  },
  logDeleteExportAsync: async (name) => {
    calls.deleteCalls.push(name);
    if (mockDeleteShouldFail) {
      return JSON.stringify({ ok: false, code: -13, error: "invalid_name" });
    }
    const idx = mockExportsList.findIndex((it) => it.name === name);
    const freed = idx >= 0 ? mockExportsList[idx].bytes : 0;
    if (idx >= 0) mockExportsList.splice(idx, 1);
    return JSON.stringify({
      ok: true, code: 0,
      deletedName: name,
      freedBytes: freed,
      freeBytes: 4294967296 + freed,
      freeMb: ((4294967296 + freed) / (1024 * 1024)).toFixed(2)
    });
  },
  logEstimateAsync: async (tier, category) => {
    calls.estimateCalls.push({ tier, category });
    return JSON.stringify({
      ok: true, code: 0, tier, category: category || "general",
      rawBytes: 12582912, rawMb: "12.00",
      estArchiveBytes: 3145728, estMb: "3.00",
      fileCount: 18, freeBytes: 4294967296, freeMb: "4096.00",
      minFreeBytes: 268435456, minFreeMb: "256.00", enoughSpace: true
    });
  },
  logExportAsync: async (tier, category) => {
    calls.exportCalls.push({ tier, category });
    const cat = category || "general";
    const name = `dijun-logs-${tier}-20261221_150000.tar.gz`;
    return JSON.stringify({
      ok: true, code: 0, tier, category: cat,
      archiveName: name,
      archivePath: `/storage/Users/currentUser/Download/DijunLogs/${name}`,
      archiveBytes: 1572864, archiveMb: "1.50",
      rawBytes: 6291456, fileCount: 14, skippedCount: 2,
      symlinkRejected: 1, deniedRejected: 3,
      romVersion: "dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031",
      recordAutoStopped: false, recordElapsedSec: 0,
      sanitizeTotal: 25,
      sanitizeCounts: {
        imei: 2, imsi: 1, iccid: 1, sn: 1, udid: 1, phone: 1, email: 1,
        wifiSsid: 1, wifiBssid: 1, wifiPsk: 1, password: 1, mac: 1,
        publicIp: 1, ipv6: 1, gpsCoord: 1, token: 3, cookie: 1,
        privateKey: 1, sno: 1, cta: 1, fpUid: 1, camFuseId: 1
      },
      excludedNotice: "已禁止采集 location_keys* / 凭据 / 生物特征 / 个人媒体目录",
      previewExcerpt: "=== PREVIEW-EXCERPT ===\n1) [REDACTED:IMEI]\n2) [REDACTED:CAM_FUSE_ID]\n"
    });
  },
  logStartRecordAsync: async (category) => {
    calls.startRecordCalls.push({ category });
    return JSON.stringify({
      ok: true, code: 0, active: true, autoStopped: false,
      elapsedSec: 0, remainingSec: 600, maxSec: 600
    });
  },
  logRecordStatusAsync: async () => JSON.stringify({
    ok: true, code: 0, active: false, autoStopped: false,
    elapsedSec: 0, remainingSec: 600, maxSec: 600
  }),
  logStopAndPackAsync: async () => JSON.stringify({
    ok: true, code: 0, tier: "record", category: "audio",
    archiveName: "dijun-logs-record-20261221_151000.tar.gz",
    archivePath: "/storage/Users/currentUser/Download/DijunLogs/dijun-logs-record-20261221_151000.tar.gz",
    archiveBytes: 524288, archiveMb: "0.50", rawBytes: 2097152,
    fileCount: 7, skippedCount: 0, symlinkRejected: 0, deniedRejected: 0,
    romVersion: "dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031",
    recordAutoStopped: false, recordElapsedSec: 32,
    sanitizeTotal: 4, sanitizeCounts: { token: 4 },
    excludedNotice: "ok", previewExcerpt: "=== PREVIEW ==="
  }),
  logCancelRecordAsync: async () => JSON.stringify({ ok: true, code: 0 })
};

globalThis.__fbMockPasteboard = {
  MIMETYPE_TEXT_PLAIN: "text/plain",
  createData: (_mime, text) => ({ text }),
  getSystemPasteboard: () => ({
    setData: async (data) => {
      calls.pasteboardWrites.push(String(data.text || ""));
    }
  })
};

globalThis.__fbMockRouter = {
  pushUrl: () => {},
  replaceUrl: () => {},
  back: () => {},
  getLength: () => "1"
};

module.registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi") {
      return { shortCircuit: true, url: "mock://dijuncontrolnapi" };
    }
    if (specifier.startsWith("@ohos:")) {
      return { shortCircuit: true, url: "mock://" + specifier.slice(6) };
    }
    if ((specifier.startsWith("./") || specifier.startsWith("../")) &&
        !specifier.endsWith(".ts") && !specifier.endsWith(".js") && !specifier.endsWith(".mjs") &&
        context.parentURL && context.parentURL.startsWith("file://")) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      const cand = path.resolve(parentDir, specifier + ".ts");
      if (fs.existsSync(cand)) {
        return { shortCircuit: true, url: pathToFileURL(cand).href };
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === "mock://dijuncontrolnapi") {
      return { shortCircuit: true, format: "module", source: "export default globalThis.__fbMockNative;" };
    }
    if (url === "mock://pasteboard") {
      return { shortCircuit: true, format: "module", source: "export default globalThis.__fbMockPasteboard;" };
    }
    if (url === "mock://router") {
      return { shortCircuit: true, format: "module", source: "export default globalThis.__fbMockRouter;" };
    }
    if (url === "mock://hilog") {
      return { shortCircuit: true, format: "module", source: "export default { debug(){}, info(){}, warn(){}, error(){}, fatal(){} };" };
    }
    if (url.startsWith("mock://")) {
      return { shortCircuit: true, format: "module", source: "export default {};" };
    }
    return nextLoad(url, context);
  }
});

const renderedTexts = [];
function resetTexts() { renderedTexts.length = 0; }
function makeComp(name) {
  const fn = () => {};
  fn.create = (arg) => {
    if (name === "Text" && typeof arg === "string") renderedTexts.push(arg);
  };
  fn.createWithChild = () => {};
  fn.createWithLabel = (lbl) => { if (typeof lbl === "string") renderedTexts.push(lbl); };
  fn.pop = () => {};
  for (const m of [
    "width", "height", "padding", "margin", "backgroundColor", "backgroundBlurStyle",
    "borderRadius", "border", "justifyContent", "alignItems", "layoutWeight",
    "flexShrink", "constraintSize", "fontSize", "maxFontScale", "fontWeight",
    "fontColor", "textAlign", "maxLines", "textOverflow", "wordBreak", "visibility",
    "onClick", "onChange", "checked", "enabled", "opacity", "clip", "scrollBar",
    "edgeEffect", "strokeWidth", "color", "vertical", "onDidScroll", "placeholderColor",
    "placeholderFont", "caretColor", "type", "accessibilityText", "align", "fontStyle"
  ]) {
    fn[m] = () => {};
  }
  return fn;
}

globalThis.ViewPU = class ViewPU {
  constructor() {}
  id__() { return 7; }
  finalizeConstruction() {}
  aboutToBeDeletedInternal() {}
  updateDirtyElements() {}
  observeComponentCreation2(cb) { cb(); }
};
globalThis.ObservedPropertySimplePU = class ObservedPropertySimplePU {
  constructor(v) { this._v = v; }
  get() { return this._v; }
  set(v) { this._v = v; }
  purgeDependencyOnElmtId() {}
  aboutToBeDeleted() {}
};
globalThis.SubscriberManager = { Get: () => ({ delete: () => {} }) };
globalThis.Stack = makeComp("Stack");
globalThis.Column = makeComp("Column");
globalThis.Row = makeComp("Row");
globalThis.Scroll = makeComp("Scroll");
globalThis.Text = makeComp("Text");
globalThis.TextInput = makeComp("TextInput");
globalThis.Button = makeComp("Button");
globalThis.ButtonType = { Normal: 0 };
globalThis.Radio = makeComp("Radio");
globalThis.Divider = makeComp("Divider");
globalThis.SymbolGlyph = makeComp("SymbolGlyph");
globalThis.Scroller = class Scroller { currentOffset() { return { xOffset: 0, yOffset: 0 }; } };
globalThis.HorizontalAlign = { Start: 0, Center: 1 };
globalThis.VerticalAlign = { Center: 1 };
globalThis.Alignment = { TopStart: 0, Center: 4 };
globalThis.FlexAlign = { Start: 0, Center: 1, End: 2, SpaceBetween: 3 };
globalThis.FontWeight = { Normal: 400, Medium: 500, Bold: 700 };
globalThis.TextAlign = { Center: 1, Start: 0 };
globalThis.TextOverflow = { Ellipsis: 1 };
globalThis.WordBreak = { NORMAL: 0, BREAK_ALL: 1, BREAK_WORD: 2 };
globalThis.Visibility = { Visible: 0, None: 2 };
globalThis.BarState = { Auto: 1, Off: 0 };
globalThis.EdgeEffect = { Spring: 0 };
globalThis.registerNamedRoute = () => {};

const flush = () => new Promise((r) => setTimeout(r, 15));

async function main() {
  let pass = 0;
  const ok = (cond, msg) => { assert.ok(cond, msg); pass += 1; };

  /* 1. SectionBus direct FeedbackLogPage routing (takes priority over section="system_tools") */
  const secMod = await import(pathToFileURL(path.join(ETS_DIR, "model/SectionBus.ts")).href);
  ok(secMod.resolveSectionFromWant({
    parameters: { section: "system_tools", menuKey: "dijun_feedback_and_logs" }
  }).page === "pages/FeedbackLogPage", "SectionBus prioritizes menuKey=dijun_feedback_and_logs over section=system_tools");
  ok(secMod.resolveSectionFromWant({
    parameters: { section: "system_tools", entryKey: "dijun_feedback_and_logs" }
  }).page === "pages/FeedbackLogPage", "SectionBus resolves entryKey=dijun_feedback_and_logs");
  ok(secMod.resolveSectionFromWant({
    parameters: { subUri: "pages/FeedbackLogPage" }
  }).page === "pages/FeedbackLogPage", "SectionBus resolves subUri=pages/FeedbackLogPage");
  ok(secMod.resolveSectionFromWant({
    parameters: { pushParams: "dijun_feedback_and_logs" }
  }).page === "pages/FeedbackLogPage", "SectionBus resolves pushParams=dijun_feedback_and_logs");
  ok(secMod.resolveSectionFromWant({
    action: "org.paeoniaos.device.services.OPEN_FEEDBACK_LOGS"
  }).page === "pages/FeedbackLogPage", "SectionBus resolves OPEN_FEEDBACK_LOGS action");
  const sysFallback = secMod.resolveSectionFromWant({ parameters: { section: "system_tools" } });
  ok(sysFallback.page === "pages/Index" && sysFallback.section === "system_tools",
     "SectionBus preserves SystemToolsExtAbility Index routing when no direct Feedback key");

  /* 2. ControlBridge 8 categories + 22-cat formatter + dual templates */
  const brMod = await import(pathToFileURL(path.join(ETS_DIR, "model/ControlBridge.ts")).href);
  ok(brMod.LOG_CATEGORY_OPTIONS.length === 8, "ControlBridge defines 8 problem categories");
  ok(brMod.getRecommendedTierForCategory("crash") === "full", "crash recommends full archive");
  ok(brMod.getRecommendedTierForCategory("battery") === "record", "battery recommends record tier");
  ok(brMod.getRecommendedTierForCategory("camera") === "minimal", "camera recommends minimal category archive");
  const cntSummary = brMod.formatSanitizeCountsSummary({
    ...brMod.emptySanitizeCounts(), sno: 2, cta: 1, fpUid: 3, camFuseId: 4
  });
  ok(cntSummary.includes("SNO") && cntSummary.includes("CTA") &&
     cntSummary.includes("指纹") && cntSummary.includes("相机模组"),
     `formatSanitizeCountsSummary renders 4 new categories: ${cntSummary}`);

  const mdTpl = brMod.buildDetailedFeedbackTemplate({
    romVersion: "dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031",
    kernelVersion: "6.18.67-4k-dijun",
    categoryLabel: "相机与人脸",
    frequency: "必现",
    anomalySummary: "异常重启记录 2 份，近期崩溃记录 3 条",
    steps: "1. 打开相机\n2. 切换长焦",
    attachment: "dijun-logs-record-20261221.tar.gz"
  });
  ok(mdTpl.includes("## 问题反馈") && mdTpl.includes("dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031") &&
     mdTpl.includes("6.18.67-4k-dijun") && mdTpl.includes("相机与人脸") &&
     !mdTpl.includes("http://") && !mdTpl.includes("https://") &&
     !mdTpl.includes("KiLiminal") && !mdTpl.includes("\u00B7"),
     "Markdown template includes real metadata with ZERO private URLs or middle dots");

  /* 3. FeedbackLogPage interactive lifecycle */
  const safeBus = await import(pathToFileURL(path.join(ETS_DIR, "model/SafeAreaBus.ts")).href);
  const { FeedbackLogPage } = await import(pathToFileURL(path.join(ETS_DIR, "pages/FeedbackLogPage.ts")).href);
  const page = new FeedbackLogPage(undefined, {});
  await flush();

  ok(calls.ping === 1 && calls.health === 1 && calls.list === 1,
     "FeedbackLogPage constructor loads ping + health summary + export history asynchronously");
  resetTexts();
  page.initialRender();
  const initTxt = renderedTexts.join("\n");
  ok(initTxt.includes("dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031"),
     "Page renders real const.dijun.build.version Build ID");
  ok(initTxt.includes("6.18.67-4k-dijun"), "Page renders kernel version");
  ok(initTxt.includes("Enforcing"), "Page renders SELinux enforcing label");
  ok(initTxt.includes("异常重启记录 2 份") && initTxt.includes("render_service"),
     "Page renders local pstore/faultlogger anomaly alert card");

  /* 4. One-tap anomaly export */
  page.quickExportAnomalyAsync();
  await flush();
  ok(calls.exportCalls.length === 1 &&
     calls.exportCalls[0].tier === "minimal" &&
     calls.exportCalls[0].category === "crash",
     "One-tap anomaly export invokes minimal + crash category");

  /* 5. Category selection + smart tier recommendation + pass-through */
  page.selectCategory("display");
  await flush();
  page.exportTierAsync(page.__selectedTier.get());
  await flush();
  ok(calls.exportCalls.length === 2 && calls.exportCalls[1].category === "display",
     "Selected category display passes through to logExportAsync");

  page.selectCategory("audio");
  await flush();
  page.startRecordAsync();
  await flush();
  ok(calls.startRecordCalls.length === 1 && calls.startRecordCalls[0].category === "audio",
     "Selected category audio passes through to logStartRecordAsync");

  /* 6. Share / open folder with live context AND graceful degradation without context */
  safeBus.setActiveExtensionContext({
    startAbility: async (want) => {
      calls.startedWants.push(want);
      if (mockStartAbilityMode === "reject") throw new Error("not_supported");
    }
  });
  page.shareExportedArchive();
  await flush();
  ok(calls.startedWants.length === 1 &&
     calls.startedWants[0].action === "ohos.want.action.sendData" &&
     String(calls.startedWants[0].uri).startsWith("file://"),
     "shareExportedArchive launches ohos.want.action.sendData with file:// URI");

  mockStartAbilityMode = "reject";
  const pbBefore = calls.pasteboardWrites.length;
  page.shareExportedArchive();
  await flush();
  ok(calls.pasteboardWrites.length === pbBefore + 1 &&
     String(page.__shareNotice.get()).includes("文件管理"),
     "shareExportedArchive degrades gracefully to clipboard path copy + FileManager guide on error");

  mockStartAbilityMode = "ok";
  page.openExportsFolder();
  await flush();
  ok(calls.startedWants.some((w) => w.bundleName === "com.ohos.filemanager"),
     "openExportsFolder launches com.ohos.filemanager when available");
  safeBus.clearActiveExtensionContext();

  const pbBefore2 = calls.pasteboardWrites.length;
  page.openExportsFolder();
  await flush();
  ok(calls.pasteboardWrites.length === pbBefore2 + 1,
     "openExportsFolder degrades gracefully to clipboard copy when context absent");

  /* 7. Dual-mode feedback template switch */
  page.__templateMode.set("minimal");
  const tMin = page.currentTemplateText();
  ok(tMin.includes("ROM 版本") && tMin.includes("场景:"), "Minimal template includes ROM version & category");
  page.__templateMode.set("detailed");
  const tDet = page.currentTemplateText();
  ok(tDet.includes("## 问题反馈") && tDet.includes("6.18.67-4k-dijun") && !tDet.includes("https://"),
     "Detailed Markdown template renders cleanly without private URLs");

  /* 8. History archive select & delete + concurrent delete race guard + current result reset (B-P1-1) */
  /* Add freshly exported archive to mock history list and verify deleting it clears result card */
  mockExportsList.unshift({
    name: String(page.__resArchiveName.get()),
    bytes: 1572864,
    mtimeEpoch: 1766322000
  });
  page.refreshExportsListAsync();
  await flush();
  ok(Boolean(page.__hasResult.get()) === true, "Result card is visible before deleting active archive");

  /* Simulate slow delete Promise to test concurrent double-tap serialization (B-P1-1) */
  let releaseSlowDelete = null;
  const origDel = globalThis.__fbMockNative.logDeleteExportAsync;
  globalThis.__fbMockNative.logDeleteExportAsync = (name) => new Promise((resolve) => {
    calls.deleteCalls.push(name);
    releaseSlowDelete = () => {
      const idx = mockExportsList.findIndex((it) => it.name === name);
      const freed = idx >= 0 ? mockExportsList[idx].bytes : 0;
      if (idx >= 0) mockExportsList.splice(idx, 1);
      resolve(JSON.stringify({
        ok: true, code: 0,
        deletedName: name,
        freedBytes: freed,
        freeBytes: 4294967296 + freed,
        freeMb: ((4294967296 + freed) / (1024 * 1024)).toFixed(2)
      }));
    };
  });
  const delCntBefore = calls.deleteCalls.length;
  page.deleteHistoryExportAsync(0);
  /* Rapid second tap while first delete is still in-flight MUST be ignored */
  page.deleteHistoryExportAsync(0);
  page.deleteHistoryExportAsync(1);
  ok(calls.deleteCalls.length === delCntBefore + 1 && Boolean(page.__historyLoading.get()) === true,
     "B-P1-1 concurrent delete clicks are serialized by __historyLoading / historyDeleteInFlight lock");
  releaseSlowDelete();
  globalThis.__fbMockNative.logDeleteExportAsync = origDel;
  await flush();
  ok(Boolean(page.__hasResult.get()) === false &&
     String(page.__resArchiveName.get()) === "" &&
     String(page.__resPreview.get()) === "" &&
     String(page.__shareNotice.get()) === "",
     "B-P1-1 deleting currently displayed export resets __hasResult and clears stale preview/share state");

  page.selectHistoryIntoTemplate(0);
  ok(String(page.__resArchiveName.get()) === "dijun-logs-minimal-20261221_120000.tar.gz",
     "selectHistoryIntoTemplate populates archive name into template");
  const listCallsBefore = calls.list;
  page.deleteHistoryExportAsync(0);
  await flush();
  ok(calls.deleteCalls.includes("dijun-logs-minimal-20261221_120000.tar.gz") &&
     calls.list === listCallsBefore + 1 &&
     String(page.__historyNotice.get()).includes("已删除"),
     "deleteHistoryExportAsync deletes target archive, updates notice, and refreshes list");

  mockDeleteShouldFail = true;
  page.deleteHistoryExportAsync(0);
  await flush();
  ok(!String(page.__historyNotice.get()).includes("-13") &&
     !String(page.__historyNotice.get()).includes("错误码") &&
     String(page.__historyNotice.get()).includes("清理失败"),
     "Failed delete shows clean user-friendly notice without raw error code");

  page.aboutToDisappear();
  page.aboutToBeDeleted();

  console.log(`FEEDBACK_LOG_UI_SUITE ALL_PASS checks=${pass}`);
}

main().catch((err) => {
  console.error("FEEDBACK_LOG_UI_SUITE_FAIL:", err);
  process.exit(1);
});
