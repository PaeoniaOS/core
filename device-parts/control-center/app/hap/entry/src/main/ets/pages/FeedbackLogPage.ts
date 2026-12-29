/* SPDX-License-Identifier: Apache-2.0
 * FeedbackLogPage.ts - Native HarmonyOS 7.0 offline sanitized log export,
 * local health overview, category-guided collection, dual-mode feedback template,
 * and history archive management page.
 */
import hilog from "@ohos:hilog";
import pasteboard from "@ohos:pasteboard";
import router from "@ohos:router";
import {
  getSafeTopVp,
  getSafeBottomVp,
  getSafeLeftVp,
  getSafeRightVp,
  addSafeAreaListener,
  removeSafeAreaListener,
  getHostEmbedded,
  addHostEmbeddedListener,
  removeHostEmbeddedListener,
  getDarkMode,
  addDarkModeListener,
  removeDarkModeListener,
  getThemePalette,
  getActiveAbilityContext,
  requestHostBack
} from "../model/SafeAreaBus";
import {
  ControlBridge,
  LOG_CATEGORY_OPTIONS,
  getLogCategoryLabel,
  getRecommendedTierForCategory,
  buildMinimalFeedbackTemplate,
  buildDetailedFeedbackTemplate,
  formatSanitizeCountsSummary
} from "../model/ControlBridge";
import type {
  LogTier,
  LogCategory,
  FeedbackTemplateMode,
  ReproFrequency,
  LogExportResult,
  LogExportItem
} from "../model/ControlBridge";
import {
  PAGE_PAD_H,
  CARD_RADIUS,
  INNER_RADIUS,
  TITLE_FP,
  SUBTITLE_FP,
  MAX_FONT_SCALE,
  SYS_SYMBOL,
  wordBreakSafe,
  sanitizeUserMessage,
  renderTopBar,
  renderGroupHeader,
  renderDivider,
  renderRadioRow,
  renderSegmentedControl,
  renderNavRow
} from "../model/NativeUiKit";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Stack: any;
declare const Column: any;
declare const Row: any;
declare const Scroll: any;
declare const Text: any;
declare const TextInput: any;
declare const Button: any;
declare const ButtonType: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const Alignment: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const TextAlign: any;
declare const TextOverflow: any;
declare const Visibility: any;
declare const BarState: any;
declare const EdgeEffect: any;
declare const Scroller: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

const TIER_IDS: LogTier[] = ["minimal", "record", "full"];
const TIER_TITLES: string[] = [
  "精简场景包 (默认)",
  "复现录制包",
  "全量日志包"
];
const TIER_DESCS: string[] = [
  "包含近期关键系统日志、所选场景诊断信息与基础运行状态摘要，体积较小",
  "开始录制后复现问题，停止即可导出该时段内的新增日志 (最长 10 分钟自动停止)",
  "包含完整系统日志、全部异常记录与各子系统诊断信息，适合复杂问题排查"
];

const MAX_HISTORY_SLOTS: number = 8;

function tierDisplayName(tier: LogTier): string {
  if (tier === "full") return "全量日志包";
  if (tier === "record") return "复现录制包";
  return "精简场景包";
}

function selinuxDisplayLabel(mode: string): string {
  const m = String(mode || "").trim().toLowerCase();
  if (m === "enforcing") return "强制保护 (Enforcing)";
  if (m === "permissive") return "调试记录 (Permissive)";
  if (m === "disabled") return "未启用";
  return "检测中";
}

function formatDurationSec(sec: number): string {
  const s = sec > 0 ? Math.floor(sec) : 0;
  const m = Math.floor(s / 60);
  const r = s % 60;
  const rs = r < 10 ? ("0" + String(r)) : String(r);
  return String(m) + " 分 " + rs + " 秒";
}

function formatEpochShort(epochSec: number): string {
  if (!epochSec || !Number.isFinite(epochSec) || epochSec <= 0) return "";
  try {
    const d = new Date(epochSec * 1000);
    const pad = (n: number): string => (n < 10 ? ("0" + String(n)) : String(n));
    return (
      String(d.getFullYear()) + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) +
      " " + pad(d.getHours()) + ":" + pad(d.getMinutes())
    );
  } catch (_e) {
    return "";
  }
}

function shortenKernelLine(raw: string): string {
  const s = String(raw || "").trim();
  if (s.length === 0 || s === "unavailable") return "读取中";
  const idx = s.indexOf(" (");
  const head = idx > 8 ? s.slice(0, idx) : s;
  return head.length > 64 ? (head.slice(0, 64) + "...") : head;
}

function hasRouterHistory(): boolean {
  try {
    return Number(router.getLength ? router.getLength() : 0) > 1;
  } catch (_e) {
    return false;
  }
}

export class FeedbackLogPage extends ViewPU {
  private bridge: ControlBridge;
  private obsList: any[];
  private safeAreaListener: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private hostEmbeddedListener: ((embedded: boolean) => void) | undefined = undefined;
  private darkModeListener: ((dark: boolean) => void) | undefined = undefined;
  private disposed: boolean = false;
  private scroller: any = undefined;
  private scrollOffsetAcc: number = 0;

  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __hostEmbedded: any;
  private __darkMode: any;
  private __headerCollapsed: any;

  /* Device health & local anomaly summary */
  private __romVersion: any;
  private __kernelVersion: any;
  private __selinuxMode: any;
  private __rebootRecordCount: any;
  private __crashRecordCount: any;
  private __recentCrashProcs: any;
  private __freeSpaceMb: any;
  private __outDirPath: any;

  /* Category guidance & tier selection */
  private __selectedCategory: any;
  private __selectedTier: any;
  private __busy: any;
  private __progressMsg: any;
  private __errorMsg: any;

  /* Full / selected tier size estimate */
  private __estLoading: any;
  private __estText: any;
  private __estWarn: any;

  /* Record tier state */
  private __recActive: any;
  private __recAutoStopped: any;
  private __recStatusText: any;

  /* Export result, share/open closure & mandatory local sanitize preview */
  private __hasResult: any;
  private __resArchiveName: any;
  private __resArchivePath: any;
  private __resSizeLine: any;
  private __resGuardLine: any;
  private __resSanTotal: any;
  private __resSanDetail: any;
  private __resExcluded: any;
  private __resPreview: any;
  private __previewExpanded: any;
  private __shareNotice: any;

  /* Dual-mode feedback template */
  private __templateMode: any;
  private __frequency: any;
  private __reproSteps: any;
  private __copyNotice: any;

  /* History export archive management (collapsible + 8 fixed slots) */
  private __historyExpanded: any;
  private __historyLoading: any;
  private __historyCount: any;
  private __historyItemsJson: any;
  private __historyNotice: any;
  private historyItemsCache: LogExportItem[] = [];
  private historyDeleteInFlight: boolean = false;

  constructor(parent: any, params: any, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, undefined, elmtId, extraInfo);
    this.bridge = new ControlBridge();
    this.obsList = [];
    if (typeof Scroller === "function") {
      try { this.scroller = new Scroller(); } catch (_e) { this.scroller = undefined; }
    }

    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(getSafeLeftVp());
    this.__safeRightVp = this.mkObs(getSafeRightVp());
    this.__hostEmbedded = this.mkObs(getHostEmbedded());
    this.__darkMode = this.mkObs(getDarkMode());
    this.__headerCollapsed = this.mkObs(false);

    this.__romVersion = this.mkObs("HarmonyOS-7.0.0.130-SP10-Alpha1-dijun");
    this.__kernelVersion = this.mkObs("");
    this.__selinuxMode = this.mkObs("unknown");
    this.__rebootRecordCount = this.mkObs(0);
    this.__crashRecordCount = this.mkObs(0);
    this.__recentCrashProcs = this.mkObs("");
    this.__freeSpaceMb = this.mkObs("");
    this.__outDirPath = this.mkObs("");

    this.__selectedCategory = this.mkObs("general");
    this.__selectedTier = this.mkObs("minimal");
    this.__busy = this.mkObs(false);
    this.__progressMsg = this.mkObs("准备就绪，仅在点击操作时按需运行，空闲后自动退出");
    this.__errorMsg = this.mkObs("");

    this.__estLoading = this.mkObs(false);
    this.__estText = this.mkObs("选择“全量日志包”或点击“刷新体积预估”可查看预计大小");
    this.__estWarn = this.mkObs("");

    this.__recActive = this.mkObs(false);
    this.__recAutoStopped = this.mkObs(false);
    this.__recStatusText = this.mkObs("当前未开始录制 (最长 10 分钟自动停止)");

    this.__hasResult = this.mkObs(false);
    this.__resArchiveName = this.mkObs("");
    this.__resArchivePath = this.mkObs("");
    this.__resSizeLine = this.mkObs("");
    this.__resGuardLine = this.mkObs("");
    this.__resSanTotal = this.mkObs(0);
    this.__resSanDetail = this.mkObs("");
    this.__resExcluded = this.mkObs("");
    this.__resPreview = this.mkObs("");
    this.__previewExpanded = this.mkObs(false);
    this.__shareNotice = this.mkObs("");

    this.__templateMode = this.mkObs("minimal");
    this.__frequency = this.mkObs("必现");
    this.__reproSteps = this.mkObs("");
    this.__copyNotice = this.mkObs("");

    this.__historyExpanded = this.mkObs(false);
    this.__historyLoading = this.mkObs(false);
    this.__historyCount = this.mkObs(0);
    this.__historyItemsJson = this.mkObs("[]");
    this.__historyNotice = this.mkObs("");

    this.safeAreaListener = (topVp: number, botVp: number, leftVp: number, rightVp: number) => {
      if (!this.disposed) {
        this.__safeTopVp.set(topVp);
        this.__safeBottomVp.set(botVp);
        this.__safeLeftVp.set(leftVp);
        this.__safeRightVp.set(rightVp);
      }
    };
    addSafeAreaListener(this.safeAreaListener);

    this.hostEmbeddedListener = (embedded: boolean) => {
      if (!this.disposed) {
        this.__hostEmbedded.set(embedded);
      }
    };
    addHostEmbeddedListener(this.hostEmbeddedListener);

    this.darkModeListener = (dark: boolean) => {
      if (!this.disposed) {
        this.__darkMode.set(dark);
      }
    };
    addDarkModeListener(this.darkModeListener);

    this.setInitiallyProvidedValue(params);
    this.finalizeConstruction();

    this.probeInitialAsync();
  }

  private mkObs(initVal: any): any {
    const p = new ObservedPropertySimplePU(initVal, this, "");
    this.obsList.push(p);
    return p;
  }

  setInitiallyProvidedValue(_params: any): void {}
  updateStateVars(_params: any): void {}

  purgeVariableDependenciesOnElmtId(rmElmtId: number): void {
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].purgeDependencyOnElmtId(rmElmtId);
    }
  }

  aboutToDisappear(): void {
    this.disposed = true;
    removeSafeAreaListener(this.safeAreaListener);
    removeHostEmbeddedListener(this.hostEmbeddedListener);
    removeDarkModeListener(this.darkModeListener);
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    removeSafeAreaListener(this.safeAreaListener);
    removeHostEmbeddedListener(this.hostEmbeddedListener);
    removeDarkModeListener(this.darkModeListener);
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    SubscriberManager.Get().delete(this.id__());
    this.aboutToBeDeletedInternal();
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  private updateScrollCollapse(yOffset: number): void {
    if (!this.disposed) {
      const next = Number(yOffset) > 6;
      if (Boolean(this.__headerCollapsed.get()) !== next) {
        this.__headerCollapsed.set(next);
      }
    }
  }

  private probeInitialAsync(): void {
    this.bridge.logPingAsync().then((ping) => {
      if (this.disposed) return;
      if (ping.ok) {
        this.__romVersion.set(ping.romVersion);
        if (ping.recording) {
          this.refreshRecordStatusAsync();
        }
      }
    }).catch(() => {});

    this.refreshHealthSummaryAsync();
    this.refreshExportsListAsync();
  }

  private refreshHealthSummaryAsync(): void {
    this.bridge.logHealthSummaryAsync().then((hs) => {
      if (this.disposed || !hs.ok) return;
      if (hs.romVersion.length > 0) this.__romVersion.set(hs.romVersion);
      if (hs.kernelVersion.length > 0) this.__kernelVersion.set(hs.kernelVersion);
      this.__selinuxMode.set(hs.selinuxMode);
      this.__rebootRecordCount.set(hs.pstoreCount);
      this.__crashRecordCount.set(hs.faultloggerCount);
      this.__recentCrashProcs.set(hs.recentFaultProcs.join("、"));
      if (hs.freeMb.length > 0 && hs.freeBytes > 0) this.__freeSpaceMb.set(hs.freeMb + " MB");
      if (hs.outDir.length > 0) this.__outDirPath.set(hs.outDir);
    }).catch(() => {});
  }

  private refreshExportsListAsync(): void {
    this.__historyLoading.set(true);
    this.bridge.logListExportsAsync().then((res) => {
      if (this.disposed) return;
      this.__historyLoading.set(false);
      this.historyDeleteInFlight = false;
      if (!res.ok) return;
      this.historyItemsCache = res.items.slice(0, MAX_HISTORY_SLOTS);
      this.__historyCount.set(res.totalCount);
      this.__historyItemsJson.set(JSON.stringify(this.historyItemsCache));
      if (res.freeMb.length > 0 && res.freeBytes > 0) {
        this.__freeSpaceMb.set(res.freeMb + " MB");
      }
      if (res.outDir.length > 0) {
        this.__outDirPath.set(res.outDir);
      }
    }).catch(() => {
      if (!this.disposed) {
        this.__historyLoading.set(false);
        this.historyDeleteInFlight = false;
      }
    });
  }

  private selectCategory(cat: LogCategory): void {
    this.__selectedCategory.set(cat);
    const recTier = getRecommendedTierForCategory(cat);
    this.__selectedTier.set(recTier);
    this.__errorMsg.set("");
    if (recTier === "full") {
      this.refreshEstimateAsync("full", cat);
    } else if (recTier === "record") {
      this.refreshRecordStatusAsync();
    }
  }

  private selectTier(tier: LogTier): void {
    this.__selectedTier.set(tier);
    this.__errorMsg.set("");
    const cat = this.__selectedCategory.get() as LogCategory;
    if (tier === "full") {
      this.refreshEstimateAsync("full", cat);
    } else if (tier === "record") {
      this.refreshRecordStatusAsync();
    }
  }

  private currentCategoryHint(): string {
    const cur = String(this.__selectedCategory.get() || "general") as LogCategory;
    for (let i = 0; i < LOG_CATEGORY_OPTIONS.length; ++i) {
      if (LOG_CATEGORY_OPTIONS[i].id === cur) {
        const opt = LOG_CATEGORY_OPTIONS[i];
        return "场景说明: " + opt.hint + "（已智能推荐“" + tierDisplayName(opt.recommendedTier) + "”，也可下方手动切换）";
      }
    }
    return "按所选场景自动附带对应子系统诊断状态";
  }

  private anomalySummaryLine(): string {
    const rb = Number(this.__rebootRecordCount.get() || 0);
    const cr = Number(this.__crashRecordCount.get() || 0);
    const procs = String(this.__recentCrashProcs.get() || "");
    if (rb <= 0 && cr <= 0) {
      return "本机近期未检测到异常重启或崩溃记录";
    }
    const parts: string[] = [];
    if (rb > 0) parts.push("异常重启记录 " + String(rb) + " 份");
    if (cr > 0) parts.push("近期崩溃记录 " + String(cr) + " 条");
    if (procs.length > 0) parts.push("涉及进程: " + procs);
    return parts.join("，");
  }

  private quickExportAnomalyAsync(): void {
    if (this.__busy.get()) return;
    this.__selectedCategory.set("crash");
    this.__selectedTier.set("minimal");
    this.exportTierAsync("minimal", "crash");
  }

  private formatLogOpError(raw: string, fallback: string): string {
    const clean = sanitizeUserMessage(raw, fallback);
    return /[\u4e00-\u9fff]/.test(clean) ? clean : fallback;
  }

  private refreshEstimateAsync(tier: LogTier, category?: LogCategory): void {
    const cat = category || (this.__selectedCategory.get() as LogCategory);
    this.__estLoading.set(true);
    this.__estText.set("正在扫描并预估" + tierDisplayName(tier) + "体积...");
    this.__estWarn.set("");
    this.bridge.logEstimateAsync(tier, cat).then((est) => {
      if (this.disposed) return;
      this.__estLoading.set(false);
      if (!est.ok) {
        hilog.warn(0xD100, "FeedbackLogPage", "logEstimate failed code=%{public}d", est.code);
        this.__estText.set(this.formatLogOpError(est.error, "体积预估失败，日志服务暂不可用"));
        this.__estWarn.set("请稍后重试，若持续失败可重启设备后再试");
        return;
      }
      if (est.freeMb.length > 0 && est.freeBytes > 0) {
        this.__freeSpaceMb.set(est.freeMb + " MB");
      }
      this.__estText.set(
        "预计打包约 " + est.estMb + " MB (原始约 " + est.rawMb + " MB，共 " +
        String(est.fileCount) + " 个文件，下载目录可用 " + est.freeMb + " MB)"
      );
      if (!est.enoughSpace) {
        this.__estWarn.set(
          "存储空间不足：导出前至少需保留 " + est.minFreeMb + " MB 可用空间，当前无法导出"
        );
      } else {
        this.__estWarn.set("");
      }
    }).catch(() => {
      if (!this.disposed) {
        this.__estLoading.set(false);
        this.__estText.set("体积预估异常");
      }
    });
  }

  private refreshRecordStatusAsync(): void {
    this.bridge.logRecordStatusAsync().then((st) => {
      if (this.disposed) return;
      if (!st.ok) {
        hilog.warn(0xD100, "FeedbackLogPage", "logRecordStatus failed code=%{public}d", st.code);
        this.__recActive.set(false);
        this.__recAutoStopped.set(false);
        this.__recStatusText.set(this.formatLogOpError(st.error, "无法读取录制状态，请稍后重试"));
        return;
      }
      this.__recActive.set(st.active);
      this.__recAutoStopped.set(st.autoStopped);
      if (!st.active) {
        this.__recStatusText.set("当前未开始录制 (最长 " + formatDurationSec(st.maxSec) + " 自动停止)");
      } else if (st.autoStopped) {
        this.__recStatusText.set(
          "已达到 " + formatDurationSec(st.maxSec) + " 上限并自动停止，请点击“停止并打包”导出"
        );
      } else {
        this.__recStatusText.set(
          "录制进行中：已用时 " + formatDurationSec(st.elapsedSec) +
          "，剩余 " + formatDurationSec(st.remainingSec)
        );
      }
    }).catch(() => {});
  }

  private startRecordAsync(): void {
    if (this.__busy.get()) return;
    const cat = this.__selectedCategory.get() as LogCategory;
    this.__busy.set(true);
    this.__errorMsg.set("");
    this.__progressMsg.set("正在准备录制起始记录...");
    this.bridge.logStartRecordAsync(cat).then((st) => {
      if (this.disposed) return;
      this.__busy.set(false);
      if (!st.ok) {
        hilog.warn(0xD100, "FeedbackLogPage", "logStartRecord failed code=%{public}d", st.code);
        this.__errorMsg.set(this.formatLogOpError(st.error, "启动录制失败，请稍后重试"));
        this.__progressMsg.set("启动录制未完成");
        return;
      }
      this.__recActive.set(true);
      this.__recAutoStopped.set(false);
      this.__recStatusText.set(
        "录制已开启 (" + getLogCategoryLabel(cat) + ")：请返回复现问题，完成后点击“停止并打包” (最长 " +
        formatDurationSec(st.maxSec) + ")"
      );
      this.__progressMsg.set("录制已准备就绪，期间不常驻后台");
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__errorMsg.set("启动录制时出现异常");
      }
    });
  }

  private cancelRecordAsync(): void {
    if (this.__busy.get()) return;
    this.bridge.logCancelRecordAsync().then((ok) => {
      if (this.disposed) return;
      if (ok) {
        this.__recActive.set(false);
        this.__recAutoStopped.set(false);
        this.__recStatusText.set("已取消本次录制");
        this.__progressMsg.set("录制记录已清理");
      } else {
        this.__errorMsg.set("取消录制失败，请稍后重试");
      }
    }).catch(() => {});
  }

  private applyExportResult(res: LogExportResult): void {
    if (!res.ok) {
      hilog.warn(0xD100, "FeedbackLogPage", "logExport failed code=%{public}d", res.code);
      this.__errorMsg.set(this.formatLogOpError(res.error, "导出未完成，请确认存储空间充足后重试"));
      this.__progressMsg.set("日志导出未完成，未生成损坏文件");
      return;
    }
    this.__errorMsg.set("");
    this.__shareNotice.set("");
    this.__romVersion.set(res.romVersion);
    this.__hasResult.set(true);
    this.__resArchiveName.set(res.archiveName);
    this.__resArchivePath.set(res.archivePath);
    const tierLabel = tierDisplayName(res.tier as LogTier);
    const catLabel = getLogCategoryLabel(res.category);
    const recNote = res.tier === "record"
      ? ("，时长 " + formatDurationSec(res.recordElapsedSec) + (res.recordAutoStopped ? " (超时自动停止)" : ""))
      : "";
    this.__resSizeLine.set(
      tierLabel + " (" + catLabel + ")，共 " + res.archiveMb + " MB，" + String(res.fileCount) + " 个文件" + recNote
    );
    this.__resGuardLine.set(
      "已完成 22 类强制脱敏，跳过无关文件 " + String(res.skippedCount) +
      " 项，拦截受限项 " + String(res.symlinkRejected + res.deniedRejected) + " 项"
    );
    this.__resSanTotal.set(res.sanitizeTotal);
    this.__resSanDetail.set(formatSanitizeCountsSummary(res.sanitizeCounts));
    this.__resExcluded.set(res.excludedNotice);
    this.__resPreview.set(res.previewExcerpt);
    this.__previewExpanded.set(false);
    this.__progressMsg.set("导出完成：已保存至下载目录，可直接分享、查看脱敏摘要或复制反馈模板");
    this.refreshExportsListAsync();
  }

  private exportTierAsync(tier: LogTier, categoryOverride?: LogCategory): void {
    if (this.__busy.get()) return;
    const cat = categoryOverride || (this.__selectedCategory.get() as LogCategory);
    this.__busy.set(true);
    this.__errorMsg.set("");
    this.__progressMsg.set(
      "正在按“" + getLogCategoryLabel(cat) + "”收集、脱敏并打包" + tierDisplayName(tier) + "，请稍候..."
    );
    this.bridge.logExportAsync(tier, cat).then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.applyExportResult(res);
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__errorMsg.set("日志导出时出现异常");
      }
    });
  }

  private stopAndPackRecordAsync(): void {
    if (this.__busy.get()) return;
    this.__busy.set(true);
    this.__errorMsg.set("");
    this.__progressMsg.set("正在整理录制期间的新增日志并脱敏打包，请稍候...");
    this.bridge.logStopAndPackAsync().then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      if (res.ok) {
        this.__recActive.set(false);
        this.__recAutoStopped.set(false);
        this.__recStatusText.set("录制已结束并完成打包");
      }
      this.applyExportResult(res);
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__errorMsg.set("停止录制并打包时出现异常");
      }
    });
  }

  private writeClipboardText(text: string, onDone: (ok: boolean) => void): void {
    try {
      const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, text);
      const sysPb = pasteboard.getSystemPasteboard();
      sysPb.setData(data).then(() => {
        if (!this.disposed) onDone(true);
      }).catch(() => {
        if (!this.disposed) onDone(false);
      });
    } catch (_e) {
      if (!this.disposed) onDone(false);
    }
  }

  private copyArchivePathFallback(guidePrefix: string): void {
    const ap = String(this.__resArchivePath.get() || this.__outDirPath.get() || "Download/DijunLogs");
    this.writeClipboardText(ap, (ok: boolean) => {
      const copied = ok ? "已复制保存路径，" : "";
      this.__shareNotice.set(
        guidePrefix + copied + "请打开“文件管理”，进入“下载 / DijunLogs”找到并发送该日志包"
      );
    });
  }

  private shareExportedArchive(): void {
    const ap = String(this.__resArchivePath.get() || "");
    if (ap.length === 0) return;
    const ctx = getActiveAbilityContext(this);
    if (ctx && typeof ctx.startAbility === "function") {
      try {
        const want = {
          action: "ohos.want.action.sendData",
          uri: ap.startsWith("file://") ? ap : ("file://" + ap),
          type: "application/gzip",
          parameters: {
            "ability.params.stream": [ap.startsWith("file://") ? ap : ("file://" + ap)]
          }
        };
        const p = ctx.startAbility(want);
        if (p && typeof p.then === "function") {
          p.then(() => {
            if (!this.disposed) this.__shareNotice.set("已拉起系统分享界面");
          }).catch(() => {
            if (!this.disposed) this.copyArchivePathFallback("当前环境暂不支持直拉分享，");
          });
          return;
        }
        this.__shareNotice.set("已请求系统分享界面");
        return;
      } catch (_e) {
      }
    }
    this.copyArchivePathFallback("当前环境暂不支持直拉分享，");
  }

  private openExportsFolder(): void {
    const dir = String(this.__outDirPath.get() || "");
    const ctx = getActiveAbilityContext(this);
    if (ctx && typeof ctx.startAbility === "function") {
      try {
        const want: Record<string, any> = {
          bundleName: "com.ohos.filemanager",
          abilityName: "MainAbility"
        };
        if (dir.length > 0) {
          want.parameters = { filePath: dir };
        }
        const p = ctx.startAbility(want);
        if (p && typeof p.then === "function") {
          p.then(() => {
            if (!this.disposed) this.__shareNotice.set("已打开文件管理，请进入“下载 / DijunLogs”查看");
          }).catch(() => {
            if (!this.disposed) this.copyArchivePathFallback("暂无法直拉文件管理，");
          });
          return;
        }
        this.__shareNotice.set("已请求打开文件管理");
        return;
      } catch (_e) {
      }
    }
    this.copyArchivePathFallback("");
  }

  private selectHistoryIntoTemplate(idx: number): void {
    if (idx < 0 || idx >= this.historyItemsCache.length) return;
    const it = this.historyItemsCache[idx];
    const baseDir = String(this.__outDirPath.get() || "Download/DijunLogs");
    const fullPath = baseDir.endsWith("/") ? (baseDir + it.name) : (baseDir + "/" + it.name);
    this.__resArchiveName.set(it.name);
    this.__resArchivePath.set(fullPath);
    this.__historyNotice.set("已填入反馈模板: " + it.name);
  }

  private deleteHistoryExportAsync(idx: number): void {
    if (this.__busy.get() || this.__historyLoading.get() || this.historyDeleteInFlight ||
        idx < 0 || idx >= this.historyItemsCache.length) {
      return;
    }
    const it = this.historyItemsCache[idx];
    this.historyDeleteInFlight = true;
    this.__historyLoading.set(true);
    this.__historyNotice.set("正在清理 " + it.name + "...");
    this.bridge.logDeleteExportAsync(it.name).then((res) => {
      if (this.disposed) return;
      if (!res.ok) {
        hilog.warn(0xD100, "FeedbackLogPage", "logDeleteExport failed code=%{public}d", res.code);
        this.historyDeleteInFlight = false;
        this.__historyLoading.set(false);
        this.__historyNotice.set(this.formatLogOpError(res.error, "清理失败，请稍后重试"));
        return;
      }
      if (res.freeMb.length > 0 && res.freeBytes > 0) {
        this.__freeSpaceMb.set(res.freeMb + " MB");
      }
      if (String(this.__resArchiveName.get()) === it.name) {
        this.__hasResult.set(false);
        this.__resArchiveName.set("");
        this.__resArchivePath.set("");
        this.__resSizeLine.set("");
        this.__resGuardLine.set("");
        this.__resSanTotal.set(0);
        this.__resSanDetail.set("");
        this.__resExcluded.set("");
        this.__resPreview.set("");
        this.__previewExpanded.set(false);
        this.__shareNotice.set("");
      }
      const freedMb = (res.freedBytes / (1024 * 1024)).toFixed(2);
      this.__historyNotice.set("已删除 " + res.deletedName + "，释放 " + freedMb + " MB");
      /* Keep __historyLoading & historyDeleteInFlight locked until list refresh completes */
      this.refreshExportsListAsync();
    }).catch(() => {
      if (!this.disposed) {
        this.historyDeleteInFlight = false;
        this.__historyLoading.set(false);
        this.__historyNotice.set("清理历史日志包出现异常");
      }
    });
  }

  private currentTemplateText(): string {
    const attName = String(this.__resArchiveName.get() || "");
    const attPath = String(this.__resArchivePath.get() || "");
    const att = attName.length > 0
      ? (attPath.length > 0 ? (attName + " (" + attPath + ")") : attName)
      : "请附上 Download/DijunLogs/ 下导出的脱敏日志包";
    const catLabel = getLogCategoryLabel(String(this.__selectedCategory.get() || "general"));
    const mode = String(this.__templateMode.get() || "minimal") as FeedbackTemplateMode;
    if (mode === "detailed") {
      return buildDetailedFeedbackTemplate({
        romVersion: String(this.__romVersion.get() || ""),
        kernelVersion: shortenKernelLine(String(this.__kernelVersion.get() || "")),
        categoryLabel: catLabel,
        frequency: this.__frequency.get() as ReproFrequency,
        anomalySummary: this.anomalySummaryLine(),
        steps: String(this.__reproSteps.get() || ""),
        attachment: att
      });
    }
    return buildMinimalFeedbackTemplate(
      String(this.__romVersion.get() || ""),
      this.__frequency.get() as ReproFrequency,
      String(this.__reproSteps.get() || ""),
      att,
      catLabel
    );
  }

  private copyTemplateToClipboard(): void {
    const text = this.currentTemplateText();
    this.writeClipboardText(text, (ok: boolean) => {
      if (ok) {
        this.__copyNotice.set("已复制反馈模板到剪贴板");
      } else {
        this.__copyNotice.set("剪贴板写入失败，请手动复制上方模板");
      }
    });
  }

  private getHistorySlotItem(idx: number): LogExportItem | undefined {
    /* Subscribe to __historyItemsJson so slots re-render whenever history changes */
    const raw = String(this.__historyItemsJson.get() || "[]");
    if (idx < this.historyItemsCache.length) {
      return this.historyItemsCache[idx];
    }
    if (raw.length <= 2) return undefined;
    return undefined;
  }

  initialRender(): void {
    const getDark = (): boolean => Boolean(this.__darkMode.get());

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Stack.create({ alignContent: Alignment.TopStart });
      Stack.width("100%");
      Stack.height("100%");
      Stack.backgroundColor(th.pageBg);
    }, Stack);

    /* Clipped Scroll Body (scrolls under floating frosted-glass top bar) */
    this.observeComponentCreation2(() => {
      if (this.scroller !== undefined) {
        Scroll.create(this.scroller);
      } else {
        Scroll.create();
      }
      Scroll.width("100%");
      Scroll.height("100%");
      Scroll.align(Alignment.TopStart);
      Scroll.clip(true);
      Scroll.scrollBar(BarState.Auto);
      if (typeof Scroll.scrollBarWidth === "function") {
        Scroll.scrollBarWidth(3);
      }
      Scroll.edgeEffect(EdgeEffect.Spring);
      if (typeof Scroll.onDidScroll === "function") {
        Scroll.onDidScroll((_x: number, yDelta: number) => {
          if (this.scroller && typeof this.scroller.currentOffset === "function") {
            const off = this.scroller.currentOffset();
            this.updateScrollCollapse(off && typeof off.yOffset === "number" ? off.yOffset : 0);
          } else {
            this.scrollOffsetAcc = Math.max(0, this.scrollOffsetAcc + Number(yDelta || 0));
            this.updateScrollCollapse(this.scrollOffsetAcc);
          }
        });
      } else if (typeof Scroll.onScroll === "function") {
        Scroll.onScroll((_x: number, yDelta: number) => {
          if (this.scroller && typeof this.scroller.currentOffset === "function") {
            const off = this.scroller.currentOffset();
            this.updateScrollCollapse(off && typeof off.yOffset === "number" ? off.yOffset : 0);
          } else {
            this.scrollOffsetAcc = Math.max(0, this.scrollOffsetAcc + Number(yDelta || 0));
            this.updateScrollCollapse(this.scrollOffsetAcc);
          }
        });
      }
      if (typeof Scroll.onScrollEdge === "function") {
        Scroll.onScrollEdge((side: number) => {
          if (side === 0) {
            this.scrollOffsetAcc = 0;
            this.updateScrollCollapse(0);
          }
        });
      }
    }, Scroll);

    this.observeComponentCreation2(() => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.padding({
        left: PAGE_PAD_H + this.__safeLeftVp.get(),
        right: PAGE_PAD_H + this.__safeRightVp.get(),
        top: Number(this.__safeTopVp.get() || 0) + 68,
        bottom: Math.max(Number(this.__safeBottomVp.get() || 0), 28) + 36
      });
    }, Column);

    /* ==================== Card 0: Local Status & Anomaly Alert Card ==================== */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 6 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("仅在本地离线导出，所有档位均自动脱敏，不会联网上传");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("系统版本: " + String(this.__romVersion.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const kv = shortenKernelLine(String(this.__kernelVersion.get() || ""));
      Text.create("内核版本: " + kv);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
      Text.visibility(String(this.__kernelVersion.get() || "").length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const se = selinuxDisplayLabel(String(this.__selinuxMode.get() || "unknown"));
      const freeStr = String(this.__freeSpaceMb.get() || "");
      const line = freeStr.length > 0
        ? ("安全策略: " + se + " | 下载目录可用: " + freeStr)
        : ("安全策略: " + se);
      Text.create(line);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Local Abnormal Reboot / Crash Reminder Banner */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const hasAnom = Number(this.__rebootRecordCount.get() || 0) > 0 ||
        Number(this.__crashRecordCount.get() || 0) > 0;
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor(th.warningBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(hasAnom ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("检测到本地异常记录: " + this.anomalySummaryLine());
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.warningText);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: !busy });
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 14, right: 14, top: 6, bottom: 6 });
      Button.backgroundColor(busy ? th.disabledBg : th.warningSolidBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.quickExportAnomalyAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      Text.create(busy ? "正在导出异常日志..." : "一键导出异常日志");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(busy ? th.disabledText : "#FFFFFF");
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();
    Column.pop();
    Column.pop();

    /* ==================== Group 1: Problem Category Guidance ==================== */
    renderGroupHeader(this, getDark, "选择问题场景");

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    for (let rowIdx = 0; rowIdx < 4; ++rowIdx) {
      const leftOpt = LOG_CATEGORY_OPTIONS[rowIdx * 2];
      const rightOpt = LOG_CATEGORY_OPTIONS[rowIdx * 2 + 1];

      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);

      const pair = [leftOpt, rightOpt];
      for (let colIdx = 0; colIdx < 2; ++colIdx) {
        const opt = pair[colIdx];
        this.observeComponentCreation2(() => {
          const th = getThemePalette(getDark());
          const sel = (this.__selectedCategory.get() === opt.id);
          Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
          Button.layoutWeight(1);
          Button.flexShrink(1);
          Button.constraintSize({ minWidth: 0, minHeight: 38 });
          Button.padding({ left: 10, right: 10, top: 6, bottom: 6 });
          Button.backgroundColor(sel ? th.accentSolidBg : th.pillSoftBg);
          Button.borderRadius(INNER_RADIUS);
          Button.onClick(() => { this.selectCategory(opt.id); });
        }, Button);
        this.observeComponentCreation2(() => {
          const th = getThemePalette(getDark());
          const sel = (this.__selectedCategory.get() === opt.id);
          Text.create(opt.label);
          Text.width("100%");
          Text.fontSize(SUBTITLE_FP);
          Text.maxFontScale(MAX_FONT_SCALE);
          Text.fontWeight(FontWeight.Medium);
          Text.fontColor(sel ? "#FFFFFF" : th.textPrimary);
          Text.textAlign(TextAlign.Center);
          Text.maxLines(1);
          Text.textOverflow({ overflow: TextOverflow.Ellipsis });
        }, Text);
        Text.pop();
        Button.pop();
      }
      Row.pop();
    }

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(this.currentCategoryHint());
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    /* ==================== Group 2: Native 3-Tier Radio Selector ==================== */
    renderGroupHeader(this, getDark, "选择日志导出档位");

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.clip(true);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    for (let i = 0; i < 3; ++i) {
      const tid = TIER_IDS[i];
      if (i > 0) {
        renderDivider(this, getDark, 16, 16);
      }
      renderRadioRow(this, {
        getDark,
        value: tid,
        group: "log_export_tier",
        title: TIER_TITLES[i],
        subtitle: TIER_DESCS[i],
        isSelected: () => this.__selectedTier.get() === tid,
        onSelect: () => { this.selectTier(tid); }
      });
    }
    Column.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("所有档位均自动执行 22 类本地隐私脱敏，自动排除短信、联系人、相册、定位密钥与个人应用私有数据。");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.padding({ left: 12, right: 12 });
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Tier Action Card */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    /* Full tier live size estimate hint block */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__selectedTier.get() === "full" ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("全量日志体积预估: " + String(this.__estText.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const w = String(this.__estWarn.get() || "");
      Text.create(w);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.dangerText);
      Text.wordBreak(wordBreakSafe());
      Text.visibility(w.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 14, right: 14, top: 6, bottom: 6 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.refreshEstimateAsync("full"); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(this.__estLoading.get() ? "预估中..." : "刷新体积预估");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();
    Column.pop();

    /* Action buttons for minimal / full */
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.visibility(this.__selectedTier.get() !== "record" ? Visibility.Visible : Visibility.None);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const t = this.__selectedTier.get() as LogTier;
      const busy = Boolean(this.__busy.get());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: !busy });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 44 });
      Button.padding({ left: 12, right: 12, top: 10, bottom: 10 });
      Button.backgroundColor(busy ? th.disabledBg : th.accentSolidBg);
      Button.borderRadius(CARD_RADIUS);
      Button.onClick(() => { this.exportTierAsync(t); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const t = this.__selectedTier.get() as LogTier;
      const busy = Boolean(this.__busy.get());
      const label = busy
        ? "正在脱敏并打包..."
        : (t === "full" ? "导出全量脱敏日志包" : "导出精简脱敏日志包");
      Text.create(label);
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(busy ? th.disabledText : "#FFFFFF");
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
    Row.pop();

    /* Action controls for record tier */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__selectedTier.get() === "record" ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__recStatusText.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(this.__recActive.get() ? th.accent : th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const active = Boolean(this.__recActive.get());
      const busy = Boolean(this.__busy.get());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: !busy });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 40 });
      Button.padding({ left: 8, right: 8, top: 8, bottom: 8 });
      Button.backgroundColor(busy ? th.disabledBg : (active ? th.pillSoftBg : th.accentSolidBg));
      Button.borderRadius(CARD_RADIUS);
      Button.onClick(() => { this.startRecordAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const active = Boolean(this.__recActive.get());
      const busy = Boolean(this.__busy.get());
      Text.create(active ? "重新开始录制" : "开始录制");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(busy ? th.disabledText : (active ? th.accent : "#FFFFFF"));
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const active = Boolean(this.__recActive.get());
      const busy = Boolean(this.__busy.get());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: active && !busy });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 40 });
      Button.padding({ left: 8, right: 8, top: 8, bottom: 8 });
      Button.backgroundColor((!active || busy) ? th.disabledBg : th.warningSolidBg);
      Button.borderRadius(CARD_RADIUS);
      Button.onClick(() => { this.stopAndPackRecordAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const active = Boolean(this.__recActive.get());
      const busy = Boolean(this.__busy.get());
      Text.create(busy ? "打包中..." : "停止并打包");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor((!active || busy) ? th.disabledText : "#FFFFFF");
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
    Row.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 36 });
      Button.padding({ left: 8, right: 8, top: 6, bottom: 6 });
      Button.backgroundColor(th.neutralBtnBg);
      Button.borderRadius(INNER_RADIUS);
      Button.onClick(() => { this.refreshRecordStatusAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("刷新计时");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 36 });
      Button.padding({ left: 8, right: 8, top: 6, bottom: 6 });
      Button.backgroundColor(th.dangerBg);
      Button.borderRadius(INNER_RADIUS);
      Button.onClick(() => { this.cancelRecordAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("取消录制");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.dangerText);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
    Row.pop();
    Column.pop();

    /* Progress & Error Status */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__progressMsg.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const err = String(this.__errorMsg.get() || "");
      Text.create(err);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.dangerText);
      Text.wordBreak(wordBreakSafe());
      Text.visibility(err.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
    Column.pop();

    /* ==================== Group 3: Export Result, Share & Preview ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 6 });
      Column.width("100%");
      Column.visibility(this.__hasResult.get() ? Visibility.Visible : Visibility.None);
    }, Column);

    renderGroupHeader(this, getDark, "导出结果与脱敏汇总");

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("输出文件: " + String(this.__resArchiveName.get()));
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("保存路径: " + String(this.__resArchivePath.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__resSizeLine.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__resGuardLine.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.successText);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Export closure action bar: Share / Open Folder / Copy Path */
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 38 });
      Button.padding({ left: 8, right: 8, top: 6, bottom: 6 });
      Button.backgroundColor(th.accentSolidBg);
      Button.borderRadius(INNER_RADIUS);
      Button.onClick(() => { this.shareExportedArchive(); });
    }, Button);
    this.observeComponentCreation2(() => {
      Text.create("分享日志包");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#FFFFFF");
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 38 });
      Button.padding({ left: 8, right: 8, top: 6, bottom: 6 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(INNER_RADIUS);
      Button.onClick(() => { this.openExportsFolder(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("打开目录");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 38 });
      Button.padding({ left: 8, right: 8, top: 6, bottom: 6 });
      Button.backgroundColor(th.neutralBtnBg);
      Button.borderRadius(INNER_RADIUS);
      Button.onClick(() => {
        const ap = String(this.__resArchivePath.get() || "");
        if (ap.length > 0) {
          this.writeClipboardText(ap, (ok: boolean) => {
            this.__shareNotice.set(ok ? "已复制保存路径到剪贴板" : "复制路径失败，请手动记录上方路径");
          });
        }
      });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("复制路径");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
    Row.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const sn = String(this.__shareNotice.get() || "");
      Text.create(sn);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.successText);
      Text.wordBreak(wordBreakSafe());
      Text.visibility(sn.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    renderDivider(this, getDark, 0, 0);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("已脱敏敏感信息: " + String(this.__resSanTotal.get()) + " 处");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__resSanDetail.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    renderDivider(this, getDark, 0, 0);

    renderNavRow(this, {
      getDark,
      padH: 0,
      padV: 8,
      title: () => (this.__previewExpanded.get() ? "收起脱敏摘要预览" : "展开查看脱敏摘要"),
      trailingSymbolId: () => (this.__previewExpanded.get() ? SYS_SYMBOL.chevron_up : SYS_SYMBOL.chevron_down),
      onClick: () => { this.__previewExpanded.set(!this.__previewExpanded.get()); }
    });

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 6 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__previewExpanded.get() ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__resExcluded.get()));
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.successText);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__resPreview.get()));
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();
    Column.pop();
    Column.pop();

    /* ==================== Group 4: Dual-Mode Feedback Template ==================== */
    renderGroupHeader(this, getDark, "问题反馈模板");

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    /* Dual-mode switcher: Minimal Group vs Detailed Markdown */
    renderSegmentedControl(this, {
      getDark,
      compact: true,
      items: [
        {
          label: "极简群内模板",
          isSelected: () => this.__templateMode.get() === "minimal",
          onSelect: () => { this.__templateMode.set("minimal"); }
        },
        {
          label: "详细排查模板",
          isSelected: () => this.__templateMode.get() === "detailed",
          onSelect: () => { this.__templateMode.set("detailed"); }
        }
      ]
    });

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const isDet = (this.__templateMode.get() === "detailed");
      Text.create(
        isDet
          ? "自动带上系统版本、内核、问题场景与本地异常摘要，适合整理完整排查记录。"
          : "仅包含 4 项必要信息，复制后连同下载目录中的脱敏日志包一并发送。"
      );
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("出现频率");
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create();
      Row.width(136);
      Row.flexShrink(0);
    }, Row);
    renderSegmentedControl(this, {
      getDark,
      compact: true,
      items: [
        {
          label: "必现",
          isSelected: () => this.__frequency.get() === "必现",
          onSelect: () => { this.__frequency.set("必现"); }
        },
        {
          label: "偶现",
          isSelected: () => this.__frequency.get() === "偶现",
          onSelect: () => { this.__frequency.set("偶现"); }
        }
      ]
    });
    Row.pop();
    Row.pop();

    this.observeComponentCreation2(() => {
      /* Do NOT read __reproSteps.get() here so TextInput is not recreated on each keystroke */
      const th = getThemePalette(getDark());
      TextInput.create({
        placeholder: "简短复现步骤 (例如: 1.打开应用 2.切换页面 3.出现异常)"
      });
      TextInput.width("100%");
      TextInput.height(44);
      TextInput.fontSize(SUBTITLE_FP);
      TextInput.fontColor(th.textPrimary);
      TextInput.placeholderColor(th.textMuted);
      TextInput.backgroundColor(th.surfaceBg);
      TextInput.borderRadius(INNER_RADIUS);
      TextInput.onChange((val: string) => {
        this.__reproSteps.set(String(val || ""));
      });
    }, TextInput);
    /* Leaf component in .130 SP10 ArkUI: intentionally NO TextInput.pop() */

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(this.currentTemplateText());
      Text.width("100%");
      Text.fontSize(13);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.width("100%");
      Button.constraintSize({ minHeight: 44 });
      Button.padding({ left: 16, right: 16, top: 10, bottom: 10 });
      Button.backgroundColor(th.accentSolidBg);
      Button.borderRadius(CARD_RADIUS);
      Button.onClick(() => { this.copyTemplateToClipboard(); });
    }, Button);
    this.observeComponentCreation2(() => {
      Text.create("一键复制反馈模板");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#FFFFFF");
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const note = String(this.__copyNotice.get() || "");
      Text.create(note);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.successText);
      Text.wordBreak(wordBreakSafe());
      Text.visibility(note.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
    Column.pop();

    /* ==================== Group 5: Collapsible History Export Manager ==================== */
    renderGroupHeader(this, getDark, "历史日志包管理");

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    renderNavRow(this, {
      getDark,
      padH: 0,
      padV: 4,
      title: () => ("历史导出包 (" + String(this.__historyCount.get()) + " 个)"),
      subtitle: () => {
        const fm = String(this.__freeSpaceMb.get() || "");
        return fm.length > 0
          ? ("支持一键填入模板或清理释放空间，当前可用 " + fm)
          : "展开查看下载目录中的历史脱敏日志包";
      },
      trailingSymbolId: () => (this.__historyExpanded.get() ? SYS_SYMBOL.chevron_up : SYS_SYMBOL.chevron_down),
      onClick: () => {
        const next = !Boolean(this.__historyExpanded.get());
        this.__historyExpanded.set(next);
        if (next) {
          this.refreshExportsListAsync();
        }
      }
    });

    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.visibility(this.__historyExpanded.get() ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const cnt = Number(this.__historyCount.get() || 0);
      Text.create(cnt > 0 ? ("仅展示最近 " + String(Math.min(cnt, MAX_HISTORY_SLOTS)) + " 份日志包") : "下载目录暂无历史日志包");
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.flexShrink(0);
      Button.constraintSize({ minHeight: 34 });
      Button.padding({ left: 12, right: 12, top: 4, bottom: 4 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(16);
      Button.onClick(() => { this.refreshExportsListAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(this.__historyLoading.get() ? "刷新中..." : "刷新列表");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();
    Row.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const hn = String(this.__historyNotice.get() || "");
      Text.create(hn);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.successText);
      Text.wordBreak(wordBreakSafe());
      Text.visibility(hn.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    for (let slotIdx = 0; slotIdx < MAX_HISTORY_SLOTS; ++slotIdx) {
      const sIdx = slotIdx;
      this.observeComponentCreation2(() => {
        const it = this.getHistorySlotItem(sIdx);
        Column.create({ space: 6 });
        Column.width("100%");
        Column.visibility(it !== undefined ? Visibility.Visible : Visibility.None);
      }, Column);

      if (sIdx > 0) {
        renderDivider(this, getDark, 0, 0);
      }

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const it = this.getHistorySlotItem(sIdx);
        Text.create(it ? it.name : "");
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.textPrimary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const it = this.getHistorySlotItem(sIdx);
        const dt = it ? formatEpochShort(it.mtimeEpoch) : "";
        const meta = it ? (it.sizeMb + " MB" + (dt.length > 0 ? (" | " + dt) : "")) : "";
        Text.create(meta);
        Text.width("100%");
        Text.fontSize(12);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
        Button.layoutWeight(1);
        Button.flexShrink(1);
        Button.constraintSize({ minWidth: 0, minHeight: 34 });
        Button.padding({ left: 10, right: 10, top: 4, bottom: 4 });
        Button.backgroundColor(th.pillSoftBg);
        Button.borderRadius(INNER_RADIUS);
        Button.onClick(() => { this.selectHistoryIntoTemplate(sIdx); });
      }, Button);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("填入模板");
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.accent);
        Text.textAlign(TextAlign.Center);
        Text.maxLines(1);
      }, Text);
      Text.pop();
      Button.pop();

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const locked = Boolean(this.__busy.get()) || Boolean(this.__historyLoading.get());
        Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
        Button.layoutWeight(1);
        Button.flexShrink(1);
        Button.constraintSize({ minWidth: 0, minHeight: 34 });
        Button.padding({ left: 10, right: 10, top: 4, bottom: 4 });
        Button.backgroundColor(th.dangerBg);
        Button.borderRadius(INNER_RADIUS);
        Button.enabled(!locked);
        Button.opacity(locked ? 0.5 : 1.0);
        Button.onClick(() => { this.deleteHistoryExportAsync(sIdx); });
      }, Button);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("删除清理");
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.dangerText);
        Text.textAlign(TextAlign.Center);
        Text.maxLines(1);
      }, Text);
      Text.pop();
      Button.pop();
      Row.pop();
      Column.pop();
    }
    Column.pop();
    Column.pop();

    Column.pop(); /* End Scroll Content */
    Scroll.pop();

    /* Floating Frosted-Glass Safe-Area Header */
    renderTopBar(this, {
      getDark,
      getSafeTop: () => Number(this.__safeTopVp.get() || 0),
      getSafeLeft: () => Number(this.__safeLeftVp.get() || 0),
      getSafeRight: () => Number(this.__safeRightVp.get() || 0),
      getTitle: () => "问题反馈与日志",
      getTitleSize: () => 20,
      getCollapsed: () => Boolean(this.__headerCollapsed.get()),
      getShowBack: () => Boolean(this.__hostEmbedded.get()) || hasRouterHistory(),
      onBack: () => {
        try {
          if (hasRouterHistory()) {
            router.back();
            return;
          }
        } catch (_e) {
        }
        requestHostBack();
      }
    });

    Stack.pop(); /* End Root Stack */
  }
}

registerNamedRoute(() => new FeedbackLogPage(undefined, {}), "", {
  bundleName: "org.paeoniaos.device.services",
  moduleName: "entry",
  pagePath: "pages/FeedbackLogPage",
  pageFullPath: "entry/src/main/ets/pages/FeedbackLogPage",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
