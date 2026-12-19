/* SPDX-License-Identifier: Apache-2.0
 * FeedbackLogPage.ts - Native HarmonyOS 7.0 offline sanitized log export & feedback page.
 */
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
  requestHostBack
} from "../model/SafeAreaBus";
import {
  ControlBridge,
  buildMinimalFeedbackTemplate,
  formatSanitizeCountsSummary
} from "../model/ControlBridge";
import type {
  LogTier,
  ReproFrequency,
  LogExportResult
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
  renderTopBar,
  renderGroupHeader,
  renderDivider,
  renderRadioRow,
  renderNavRow
} from "../model/NativeUiKit";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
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
  "包含近期关键系统日志、最近异常记录与基础运行状态摘要，体积较小",
  "开始录制后复现问题，停止即可导出该时段内的新增日志 (最长 10 分钟自动停止)",
  "包含完整系统日志、全部异常记录与各子系统诊断信息，适合复杂问题排查"
];

function formatDurationSec(sec: number): string {
  const s = sec > 0 ? Math.floor(sec) : 0;
  const m = Math.floor(s / 60);
  const r = s % 60;
  const rs = r < 10 ? ("0" + String(r)) : String(r);
  return String(m) + " 分 " + rs + " 秒";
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

  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __hostEmbedded: any;
  private __darkMode: any;
  private __selectedTier: any;
  private __romVersion: any;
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

  /* Export result & mandatory local sanitize preview */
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

  /* Minimal internal-group feedback template (strictly 4 items only) */
  private __frequency: any;
  private __reproSteps: any;
  private __copyNotice: any;

  constructor(parent: any, params: any, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, undefined, elmtId, extraInfo);
    this.bridge = new ControlBridge();
    this.obsList = [];

    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(getSafeLeftVp());
    this.__safeRightVp = this.mkObs(getSafeRightVp());
    this.__hostEmbedded = this.mkObs(getHostEmbedded());
    this.__darkMode = this.mkObs(getDarkMode());
    this.__selectedTier = this.mkObs("minimal");
    this.__romVersion = this.mkObs("HarmonyOS-NEXT-7.0-dijun-alpha");
    this.__busy = this.mkObs(false);
    this.__progressMsg = this.mkObs("准备就绪，仅在点击操作时按需运行，空闲后自动退出");
    this.__errorMsg = this.mkObs("");

    this.__estLoading = this.mkObs(false);
    this.__estText = this.mkObs("选择「全量日志包」或点击「刷新体积预估」可查看预计大小");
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

    this.__frequency = this.mkObs("必现");
    this.__reproSteps = this.mkObs("");
    this.__copyNotice = this.mkObs("");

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
  }

  private selectTier(tier: LogTier): void {
    this.__selectedTier.set(tier);
    this.__errorMsg.set("");
    if (tier === "full") {
      this.refreshEstimateAsync("full");
    } else if (tier === "record") {
      this.refreshRecordStatusAsync();
    }
  }

  private refreshEstimateAsync(tier: LogTier): void {
    this.__estLoading.set(true);
    this.__estText.set("正在扫描并预估" + (tier === "full" ? "全量日志包" : "日志包") + "体积...");
    this.__estWarn.set("");
    this.bridge.logEstimateAsync(tier).then((est) => {
      if (this.disposed) return;
      this.__estLoading.set(false);
      if (!est.ok) {
        this.__estText.set("体积预估失败，日志服务暂不可用 (错误码 " + String(est.code) + ")");
        this.__estWarn.set("请稍后重试，若持续失败可重启设备后再试");
        return;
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
        this.__recActive.set(false);
        this.__recAutoStopped.set(false);
        this.__recStatusText.set("无法读取录制状态 (错误码 " + String(st.code) + ")");
        return;
      }
      this.__recActive.set(st.active);
      this.__recAutoStopped.set(st.autoStopped);
      if (!st.active) {
        this.__recStatusText.set("当前未开始录制 (最长 " + formatDurationSec(st.maxSec) + " 自动停止)");
      } else if (st.autoStopped) {
        this.__recStatusText.set(
          "已达到 " + formatDurationSec(st.maxSec) + " 上限并自动停止，请点击「停止并打包」导出"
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
    this.__busy.set(true);
    this.__errorMsg.set("");
    this.__progressMsg.set("正在准备录制起始记录...");
    this.bridge.logStartRecordAsync().then((st) => {
      if (this.disposed) return;
      this.__busy.set(false);
      if (!st.ok) {
        this.__errorMsg.set("启动录制失败 (错误码 " + String(st.code) + ")");
        this.__progressMsg.set("启动录制未完成");
        return;
      }
      this.__recActive.set(true);
      this.__recAutoStopped.set(false);
      this.__recStatusText.set(
        "录制已开启：请返回复现问题，完成后点击「停止并打包」 (最长 " + formatDurationSec(st.maxSec) + ")"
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
      this.__errorMsg.set("导出失败 (错误码 " + String(res.code) + ")");
      this.__progressMsg.set("日志导出未完成，未生成损坏文件");
      return;
    }
    this.__errorMsg.set("");
    this.__romVersion.set(res.romVersion);
    this.__hasResult.set(true);
    this.__resArchiveName.set(res.archiveName);
    this.__resArchivePath.set(res.archivePath);
    const tierLabel = res.tier === "full" ? "全量日志包" : (res.tier === "record" ? "复现录制包" : "精简场景包");
    const recNote = res.tier === "record"
      ? ("，时长 " + formatDurationSec(res.recordElapsedSec) + (res.recordAutoStopped ? " (超时自动停止)" : ""))
      : "";
    this.__resSizeLine.set(
      tierLabel + "，共 " + res.archiveMb + " MB，" + String(res.fileCount) + " 个文件" + recNote
    );
    this.__resGuardLine.set(
      "已完成隐私脱敏，跳过无关文件 " + String(res.skippedCount) +
      " 项，拦截受限项 " + String(res.symlinkRejected + res.deniedRejected) + " 项"
    );
    this.__resSanTotal.set(res.sanitizeTotal);
    this.__resSanDetail.set(formatSanitizeCountsSummary(res.sanitizeCounts));
    this.__resExcluded.set(res.excludedNotice);
    this.__resPreview.set(res.previewExcerpt);
    this.__previewExpanded.set(false);
    this.__progressMsg.set("导出完成：已保存至下载目录，可展开下方预览脱敏摘要并复制反馈模板");
  }

  private exportTierAsync(tier: LogTier): void {
    if (this.__busy.get()) return;
    this.__busy.set(true);
    this.__errorMsg.set("");
    this.__progressMsg.set(
      tier === "full"
        ? "正在收集、脱敏并打包全量日志包，请稍候..."
        : "正在收集、脱敏并打包精简场景包，请稍候..."
    );
    this.bridge.logExportAsync(tier).then((res) => {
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

  private currentTemplateText(): string {
    const att = this.__resArchiveName.get().length > 0
      ? (this.__resArchiveName.get() + " (" + this.__resArchivePath.get() + ")")
      : "请附上 Download/DijunLogs/ 下导出的脱敏日志包";
    return buildMinimalFeedbackTemplate(
      this.__romVersion.get(),
      this.__frequency.get() as ReproFrequency,
      this.__reproSteps.get(),
      att
    );
  }

  private copyTemplateToClipboard(): void {
    const text = this.currentTemplateText();
    try {
      const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, text);
      const sysPb = pasteboard.getSystemPasteboard();
      sysPb.setData(data).then(() => {
        if (!this.disposed) {
          this.__copyNotice.set("已复制反馈模板到剪贴板");
        }
      }).catch(() => {
        if (!this.disposed) {
          this.__copyNotice.set("剪贴板写入失败，请手动复制上方模板");
        }
      });
    } catch (_e) {
      this.__copyNotice.set("剪贴板暂不可用，请手动复制上方模板");
    }
  }

  initialRender(): void {
    const getDark = (): boolean => Boolean(this.__darkMode.get());

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor(th.pageBg);
    }, Column);

    /* Unified Fixed Top Safe-Area Header */
    renderTopBar(this, {
      getDark,
      getSafeTop: () => Number(this.__safeTopVp.get() || 0),
      getSafeLeft: () => Number(this.__safeLeftVp.get() || 0),
      getSafeRight: () => Number(this.__safeRightVp.get() || 0),
      getTitle: () => "问题反馈与日志",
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
      },
      rightAction: {
        getLabel: () => "返回总览",
        onClick: () => {
          try {
            if (hasRouterHistory()) {
              router.back();
            } else {
              router.replaceUrl({ url: "pages/Index" });
            }
          } catch (_e) {
            try {
              router.replaceUrl({ url: "pages/Index" });
            } catch (_e2) {
            }
          }
        }
      }
    });

    /* Clipped Scroll Body */
    this.observeComponentCreation2(() => {
      Scroll.create();
      Scroll.width("100%");
      Scroll.layoutWeight(1);
      Scroll.align(Alignment.TopStart);
      Scroll.clip(true);
      Scroll.scrollBar(BarState.Auto);
      Scroll.edgeEffect(EdgeEffect.Spring);
    }, Scroll);

    this.observeComponentCreation2(() => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.padding({
        left: PAGE_PAD_H + this.__safeLeftVp.get(),
        right: PAGE_PAD_H + this.__safeRightVp.get(),
        top: 12,
        bottom: this.__safeBottomVp.get() + 28
      });
    }, Column);

    /* Local Privacy Info Summary */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 4 });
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
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    /* ==================== Group 1: Native 3-Tier Radio Selector ==================== */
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
      Text.create("所有档位均自动执行 18 类本地隐私脱敏，自动排除短信、联系人、相册与个人应用私有数据。");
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
      Button.backgroundColor(busy ? th.disabledBg : th.accent);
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
      Button.backgroundColor(busy ? th.disabledBg : (active ? th.pillSoftBg : th.accent));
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
      Button.backgroundColor((!active || busy) ? th.disabledBg : th.accentOrange);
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

    /* ==================== Group 2: Export Result & Local Sanitize Preview ==================== */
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

    /* ==================== Group 3: Minimal Feedback Template ==================== */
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

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("仅包含 4 项必要信息，复制后连同下载目录中的脱敏日志包一并发送。");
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
      Row.create({ space: 8 });
      Row.flexShrink(0);
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    const freqs: ReproFrequency[] = ["必现", "偶现"];
    for (let f = 0; f < 2; ++f) {
      const fv = freqs[f];
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const sel = (this.__frequency.get() === fv);
        Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
        Button.flexShrink(0);
        Button.constraintSize({ minWidth: 64, minHeight: 34 });
        Button.padding({ left: 12, right: 12, top: 4, bottom: 4 });
        Button.backgroundColor(sel ? th.accent : th.pillSoftBg);
        Button.borderRadius(INNER_RADIUS);
        Button.onClick(() => { this.__frequency.set(fv); });
      }, Button);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const sel = (this.__frequency.get() === fv);
        Text.create(fv);
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(sel ? "#FFFFFF" : th.textPrimary);
        Text.textAlign(TextAlign.Center);
        Text.maxLines(1);
      }, Text);
      Text.pop();
      Button.pop();
    }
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
      Button.backgroundColor(th.accent);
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

    Column.pop(); /* End Scroll Content */
    Scroll.pop();
    Column.pop(); /* End Root */
  }
}

registerNamedRoute(() => new FeedbackLogPage(undefined, {}), "", {
  bundleName: "org.uniohos.device.services",
  moduleName: "entry",
  pagePath: "pages/FeedbackLogPage",
  pageFullPath: "entry/src/main/ets/pages/FeedbackLogPage",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
