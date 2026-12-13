/* SPDX-License-Identifier: Apache-2.0 */
import pasteboard from "@ohos:pasteboard";
import router from "@ohos:router";
import { getSafeTopVp, getSafeBottomVp, addSafeAreaListener, removeSafeAreaListener } from "../model/SafeAreaBus";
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

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Column: any;
declare const Row: any;
declare const Scroll: any;
declare const Text: any;
declare const TextInput: any;
declare const Button: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const Visibility: any;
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
  "最近关键 hilog 尾部、最近 faultlogger、当前 dmesg、pstore 与核心状态摘要",
  "开始录制 -> 复现问题 -> 停止并打包增量窗口日志 (硬超时 10 分钟自动停止防忘关，零常驻唤醒)",
  "完整 hilog、全部 faultlogger、完整 dmesg、全部 pstore、全量 selinux_audit 与子系统/sidecar 诊断日志"
];

function formatDurationSec(sec: number): string {
  const s = sec > 0 ? Math.floor(sec) : 0;
  const m = Math.floor(s / 60);
  const r = s % 60;
  const rs = r < 10 ? ("0" + String(r)) : String(r);
  return String(m) + " 分 " + rs + " 秒";
}

export class FeedbackLogPage extends ViewPU {
  private bridge: ControlBridge;
  private obsList: any[];
  private safeAreaListener: ((topVp: number, botVp: number) => void) | undefined = undefined;
  private disposed: boolean = false;

  private __safeTopVp: any;
  private __safeBottomVp: any;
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
    this.__selectedTier = this.mkObs("minimal");
    this.__romVersion = this.mkObs("HarmonyOS-NEXT-7.0-dijun-alpha");
    this.__busy = this.mkObs(false);
    this.__progressMsg = this.mkObs("就绪: 按需短命只读代理将在点击操作时唤醒，空闲 30 秒自动退出");
    this.__errorMsg = this.mkObs("");

    this.__estLoading = this.mkObs(false);
    this.__estText = this.mkObs("点击「全量日志包」或「预估体积」可实时计算打包前预估大小");
    this.__estWarn = this.mkObs("");

    this.__recActive = this.mkObs(false);
    this.__recAutoStopped = this.mkObs(false);
    this.__recStatusText = this.mkObs("当前未开始录制 (硬超时上限 10 分钟自动停止防忘关)");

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

    this.safeAreaListener = (topVp: number, botVp: number) => {
      if (!this.disposed) {
        this.__safeTopVp.set(topVp);
        this.__safeBottomVp.set(botVp);
      }
    };
    addSafeAreaListener(this.safeAreaListener);

    this.setInitiallyProvidedValue(params);
    this.finalizeConstruction();

    /* Non-blocking initial agent probe & record-session sync (never blocks constructor!) */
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
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    removeSafeAreaListener(this.safeAreaListener);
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
    this.__estText.set("正在只读扫描并预估 " + (tier === "full" ? "全量日志包" : "日志包") + " 体积...");
    this.__estWarn.set("");
    this.bridge.logEstimateAsync(tier).then((est) => {
      if (this.disposed) return;
      this.__estLoading.set(false);
      if (!est.ok) {
        this.__estText.set("预估失败 (rc=" + String(est.code) + "): " + (est.error || "日志代理不可用"));
        this.__estWarn.set("Fail-Closed: 请确认只读日志代理套接字已就绪");
        return;
      }
      this.__estText.set(
        "预估打包约 " + est.estMb + " MB (原始约 " + est.rawMb + " MB | 共 " +
        String(est.fileCount) + " 个文件 | Download 可用 " + est.freeMb + " MB)"
      );
      if (!est.enoughSpace) {
        this.__estWarn.set(
          "磁盘余量不足警告: 导出前至少需保留 " + est.minFreeMb + " MB 安全余量，当前将自动拒绝导出"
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
        this.__recStatusText.set("无法读取录制状态 (rc=" + String(st.code) + "): " + st.error);
        return;
      }
      this.__recActive.set(st.active);
      this.__recAutoStopped.set(st.autoStopped);
      if (!st.active) {
        this.__recStatusText.set("当前未开始录制 (硬超时上限 " + formatDurationSec(st.maxSec) + ")");
      } else if (st.autoStopped) {
        this.__recStatusText.set(
          "已达到 " + formatDurationSec(st.maxSec) + " 硬超时并自动封口，请点击「停止并打包」导出增量包"
        );
      } else {
        this.__recStatusText.set(
          "录制进行中: 已录制 " + formatDurationSec(st.elapsedSec) +
          " | 剩余 " + formatDurationSec(st.remainingSec) +
          " (基线 hilog=" + String(st.baselineHilog) + ", faultlog=" + String(st.baselineFault) + ")"
        );
      }
    }).catch(() => {});
  }

  private startRecordAsync(): void {
    if (this.__busy.get()) return;
    this.__busy.set(true);
    this.__errorMsg.set("");
    this.__progressMsg.set("正在采集复现录制基线快照 (hilog 游标 / faultlogger / dmesg / 核心状态)...");
    this.bridge.logStartRecordAsync().then((st) => {
      if (this.disposed) return;
      this.__busy.set(false);
      if (!st.ok) {
        this.__errorMsg.set("启动录制失败 (rc=" + String(st.code) + "): " + (st.error || "代理拒绝"));
        this.__progressMsg.set("启动录制未完成 (Fail-Closed)");
        return;
      }
      this.__recActive.set(true);
      this.__recAutoStopped.set(false);
      this.__recStatusText.set(
        "录制已开启: 请返回复现问题，完成后点击「停止并打包」 (上限 " + formatDurationSec(st.maxSec) + ")"
      );
      this.__progressMsg.set("基线快照已落盘，录制期间代理空闲自动退出 (零后台唤醒)");
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__errorMsg.set("启动录制调用异常");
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
        this.__recStatusText.set("已取消本次录制会话");
        this.__progressMsg.set("录制基线已清理");
      } else {
        this.__errorMsg.set("取消录制失败，请检查日志代理状态");
      }
    }).catch(() => {});
  }

  private applyExportResult(res: LogExportResult): void {
    if (!res.ok) {
      this.__errorMsg.set("导出失败 (rc=" + String(res.code) + "): " + (res.error || "代理拒绝请求"));
      this.__progressMsg.set("日志导出未完成 (Fail-Closed，未写入损坏文件)");
      return;
    }
    this.__errorMsg.set("");
    this.__romVersion.set(res.romVersion);
    this.__hasResult.set(true);
    this.__resArchiveName.set(res.archiveName);
    this.__resArchivePath.set(res.archivePath);
    const tierLabel = res.tier === "full" ? "全量日志包" : (res.tier === "record" ? "复现录制包" : "精简场景包");
    const recNote = res.tier === "record"
      ? (" | 窗口 " + formatDurationSec(res.recordElapsedSec) + (res.recordAutoStopped ? " (超时自动停止)" : ""))
      : "";
    this.__resSizeLine.set(
      tierLabel + " | 最终体积 " + res.archiveMb + " MB (" + String(res.archiveBytes) +
      " B) | 包含 " + String(res.fileCount) + " 个文件" + recNote
    );
    this.__resGuardLine.set(
      "安全校验: 已强制脱敏 | 跳过非白名单 " + String(res.skippedCount) +
      " | 拦截符号链接 " + String(res.symlinkRejected) +
      " | 拦截禁止目录 " + String(res.deniedRejected)
    );
    this.__resSanTotal.set(res.sanitizeTotal);
    this.__resSanDetail.set(formatSanitizeCountsSummary(res.sanitizeCounts));
    this.__resExcluded.set(res.excludedNotice);
    this.__resPreview.set(res.previewExcerpt);
    this.__previewExpanded.set(false);
    this.__progressMsg.set("导出完成: 已保存至 Download 目录，可预览脱敏摘要并复制反馈模板");
  }

  private exportTierAsync(tier: LogTier): void {
    if (this.__busy.get()) return;
    this.__busy.set(true);
    this.__errorMsg.set("");
    this.__progressMsg.set(
      tier === "full"
        ? "正在异步采集、强制脱敏并压缩全量日志包 (.gz 将先解压脱敏再打包)..."
        : "正在异步采集、强制脱敏并压缩精简场景包..."
    );
    this.bridge.logExportAsync(tier).then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.applyExportResult(res);
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__errorMsg.set("日志导出调用异常");
      }
    });
  }

  private stopAndPackRecordAsync(): void {
    if (this.__busy.get()) return;
    this.__busy.set(true);
    this.__errorMsg.set("");
    this.__progressMsg.set("正在对比录制基线、提取增量日志、强制脱敏并打包 .tar.gz...");
    this.bridge.logStopAndPackAsync().then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      if (res.ok) {
        this.__recActive.set(false);
        this.__recAutoStopped.set(false);
        this.__recStatusText.set("录制已结束并完成增量打包");
      }
      this.applyExportResult(res);
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__errorMsg.set("停止录制并打包异常");
      }
    });
  }

  private currentTemplateText(): string {
    const att = this.__resArchiveName.get().length > 0
      ? (this.__resArchiveName.get() + " (" + this.__resArchivePath.get() + ")")
      : "请附上 Download/DijunLogs/ 下导出的脱敏 .tar.gz";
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
          this.__copyNotice.set("已复制极简内部群反馈模板到剪贴板");
        }
      }).catch(() => {
        if (!this.disposed) {
          this.__copyNotice.set("剪贴板写入失败，请手动长按复制上方模板");
        }
      });
    } catch (_e) {
      this.__copyNotice.set("剪贴板接口不可用，请手动复制上方 4 行模板");
    }
  }

  initialRender(): void {
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor("#F1F3F5");
    }, Column);

    this.observeComponentCreation2(() => {
      Scroll.create();
      Scroll.width("100%");
      Scroll.layoutWeight(1);
    }, Scroll);

    this.observeComponentCreation2(() => {
      Column.create({ space: 14 });
      Column.width("100%");
      Column.padding({
        left: 16,
        right: 16,
        top: this.__safeTopVp.get(),
        bottom: this.__safeBottomVp.get() + 28
      });
    }, Column);

    /* ==================== Top Header + Back ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(18);
      Column.backgroundColor("#EAF2FF");
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Row.create({ space: 10 });
      Row.width("100%");
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      Text.create("问题反馈与日志");
      Text.fontSize(21);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel("返回高级设置");
      Button.height(32);
      Button.padding({ left: 12, right: 12 });
      Button.fontSize(12);
      Button.fontColor("#0A59F7");
      Button.backgroundColor("#FFFFFF");
      Button.borderRadius(16);
      Button.onClick(() => {
        try {
          const stackLen = Number(router.getLength());
          if (stackLen > 1) {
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
      });
    }, Button);
    Button.pop();
    Row.pop();

    this.observeComponentCreation2(() => {
      Text.create("100% 纯本地离线导出 | 三档全部强制自动脱敏 (无关闭开关) | 绝不联网上报");
      Text.fontSize(12);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#0A59F7");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("当前 ROM: " + this.__romVersion.get());
      Text.fontSize(12);
      Text.fontColor("#4A5568");
    }, Text);
    Text.pop();
    Column.pop();

    /* ==================== Card 1: 3-Tier Radio Selector ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("一、选择日志导出档位");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("所有档位均严格只读采集并强制执行 18 类本地隐私脱敏，自动排除短信、联系人、相册、三方私有数据与原始校准分区");
      Text.fontSize(12);
      Text.fontColor("#5A6577");
    }, Text);
    Text.pop();

    for (let i = 0; i < 3; ++i) {
      const tid = TIER_IDS[i];
      const title = TIER_TITLES[i];
      const desc = TIER_DESCS[i];
      this.observeComponentCreation2(() => {
        const active = (this.__selectedTier.get() === tid);
        Column.create({ space: 4 });
        Column.width("100%");
        Column.padding(12);
        Column.backgroundColor(active ? "#EAF2FF" : "#F7F8FA");
        Column.borderRadius(14);
        Column.border({ width: active ? 1.5 : 1, color: active ? "#0A59F7" : "#E1E5EB" });
        Column.alignItems(HorizontalAlign.Start);
        Column.onClick(() => { this.selectTier(tid); });
      }, Column);

      this.observeComponentCreation2(() => {
        const active = (this.__selectedTier.get() === tid);
        Text.create((active ? "[●] " : "[ ] ") + title);
        Text.fontSize(14);
        Text.fontWeight(FontWeight.Bold);
        Text.fontColor(active ? "#0A59F7" : "#182431");
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        Text.create(desc);
        Text.fontSize(12);
        Text.fontColor("#5A6577");
      }, Text);
      Text.pop();
      Column.pop();
    }

    /* Full tier live size estimate hint block */
    this.observeComponentCreation2(() => {
      Column.create({ space: 6 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor("#F5F7FA");
      Column.borderRadius(12);
      Column.visibility(this.__selectedTier.get() === "full" ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("全量日志体积预估: " + this.__estText.get());
      Text.fontSize(12);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const w = this.__estWarn.get();
      Text.create(w);
      Text.fontSize(12);
      Text.fontColor("#D93025");
      Text.visibility(w.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel(this.__estLoading.get() ? "预估中..." : "刷新全量体积预估");
      Button.height(32);
      Button.padding({ left: 14, right: 14 });
      Button.fontSize(12);
      Button.fontColor("#0A59F7");
      Button.backgroundColor("#E6F0FF");
      Button.borderRadius(16);
      Button.onClick(() => { this.refreshEstimateAsync("full"); });
    }, Button);
    Button.pop();
    Column.pop();

    /* Action buttons for minimal / full */
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.visibility(this.__selectedTier.get() !== "record" ? Visibility.Visible : Visibility.None);
    }, Row);

    this.observeComponentCreation2(() => {
      const t = this.__selectedTier.get() as LogTier;
      const busy = this.__busy.get();
      const label = busy
        ? "正在脱敏并打包..."
        : (t === "full" ? "导出全量脱敏日志包 (.tar.gz)" : "导出精简脱敏日志包 (.tar.gz)");
      Button.createWithLabel(label);
      Button.layoutWeight(1);
      Button.height(42);
      Button.fontSize(14);
      Button.fontWeight(FontWeight.Medium);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor(busy ? "#8B95A5" : "#0A59F7");
      Button.borderRadius(21);
      Button.onClick(() => { this.exportTierAsync(t); });
    }, Button);
    Button.pop();
    Row.pop();

    /* Action controls for record tier */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor("#F5F7FA");
      Column.borderRadius(12);
      Column.visibility(this.__selectedTier.get() === "record" ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create(this.__recStatusText.get());
      Text.fontSize(12);
      Text.fontColor(this.__recActive.get() ? "#0A59F7" : "#4A5568");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);

    this.observeComponentCreation2(() => {
      const active = this.__recActive.get();
      const busy = this.__busy.get();
      Button.createWithLabel(active ? "重新开始录制" : "开始录制");
      Button.layoutWeight(1);
      Button.height(38);
      Button.fontSize(13);
      Button.fontColor(active ? "#0A59F7" : "#FFFFFF");
      Button.backgroundColor(busy ? "#8B95A5" : (active ? "#E6F0FF" : "#0A59F7"));
      Button.borderRadius(19);
      Button.onClick(() => { this.startRecordAsync(); });
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      const active = this.__recActive.get();
      const busy = this.__busy.get();
      Button.createWithLabel(busy ? "打包中..." : "停止并打包");
      Button.layoutWeight(1);
      Button.height(38);
      Button.fontSize(13);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor((!active || busy) ? "#8B95A5" : "#D96B16");
      Button.borderRadius(19);
      Button.onClick(() => { this.stopAndPackRecordAsync(); });
    }, Button);
    Button.pop();
    Row.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);

    this.observeComponentCreation2(() => {
      Button.createWithLabel("刷新录制计时");
      Button.layoutWeight(1);
      Button.height(32);
      Button.fontSize(12);
      Button.fontColor("#182431");
      Button.backgroundColor("#E9EDF2");
      Button.borderRadius(16);
      Button.onClick(() => { this.refreshRecordStatusAsync(); });
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel("取消录制");
      Button.layoutWeight(1);
      Button.height(32);
      Button.fontSize(12);
      Button.fontColor("#D93025");
      Button.backgroundColor("#FDECEC");
      Button.borderRadius(16);
      Button.onClick(() => { this.cancelRecordAsync(); });
    }, Button);
    Button.pop();
    Row.pop();
    Column.pop();

    /* Progress & Fail-Closed Error Banner */
    this.observeComponentCreation2(() => {
      Text.create(this.__progressMsg.get());
      Text.fontSize(12);
      Text.fontColor("#4A5568");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const err = this.__errorMsg.get();
      Text.create(err);
      Text.fontSize(12);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#D93025");
      Text.visibility(err.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
    Column.pop();

    /* ==================== Card 2: Export Result & Local Sanitize Preview ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__hasResult.get() ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("二、导出结果与脱敏汇总");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("输出文件: " + this.__resArchiveName.get());
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#0A59F7");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("保存路径: " + this.__resArchivePath.get());
      Text.fontSize(12);
      Text.fontColor("#4A5568");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create(this.__resSizeLine.get());
      Text.fontSize(12);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create(this.__resGuardLine.get());
      Text.fontSize(12);
      Text.fontColor("#2E7D32");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("强制脱敏总命中: " + String(this.__resSanTotal.get()) + " 条");
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create(this.__resSanDetail.get());
      Text.fontSize(12);
      Text.fontColor("#4A5568");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const exp = this.__previewExpanded.get();
      Button.createWithLabel(exp ? "收起本地脱敏摘要预览" : "本地预览脱敏摘要");
      Button.width("100%");
      Button.height(36);
      Button.fontSize(13);
      Button.fontColor("#0A59F7");
      Button.backgroundColor("#E6F0FF");
      Button.borderRadius(18);
      Button.onClick(() => { this.__previewExpanded.set(!this.__previewExpanded.get()); });
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      Column.create({ space: 6 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor("#F5F7FA");
      Column.borderRadius(12);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__previewExpanded.get() ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create(this.__resExcluded.get());
      Text.fontSize(11);
      Text.fontColor("#2E7D32");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create(this.__resPreview.get());
      Text.fontSize(11);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();
    Column.pop();
    Column.pop();

    /* ==================== Card 3: Minimal Internal-Group Feedback Template ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("三、极简内部群反馈模板");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("仅包含 4 项必要信息，复制后手动连同 Download/DijunLogs/ 下的脱敏日志包发到内部测试群");
      Text.fontSize(12);
      Text.fontColor("#5A6577");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      Text.create("必现或偶现:");
      Text.fontSize(13);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    const freqs: ReproFrequency[] = ["必现", "偶现"];
    for (let f = 0; f < 2; ++f) {
      const fv = freqs[f];
      this.observeComponentCreation2(() => {
        const sel = (this.__frequency.get() === fv);
        Button.createWithLabel(fv);
        Button.height(32);
        Button.padding({ left: 18, right: 18 });
        Button.fontSize(12);
        Button.fontColor(sel ? "#FFFFFF" : "#182431");
        Button.backgroundColor(sel ? "#0A59F7" : "#E6F0FF");
        Button.borderRadius(16);
        Button.onClick(() => { this.__frequency.set(fv); });
      }, Button);
      Button.pop();
    }
    Row.pop();

    this.observeComponentCreation2(() => {
      /* Do NOT read __reproSteps.get() here so TextInput is not recreated on each keystroke (preserves IME composition) */
      TextInput.create({
        placeholder: "简短复现步骤 (例如: 1.打开应用 2.切换页面 3.出现异常)"
      });
      TextInput.width("100%");
      TextInput.height(42);
      TextInput.fontSize(13);
      TextInput.backgroundColor("#F5F7FA");
      TextInput.borderRadius(12);
      TextInput.onChange((val: string) => {
        this.__reproSteps.set(String(val || ""));
      });
    }, TextInput);
    TextInput.pop();

    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor("#F5F7FA");
      Column.borderRadius(12);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create(this.currentTemplateText());
      Text.fontSize(12);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();
    Column.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel("一键复制反馈模板");
      Button.width("100%");
      Button.height(40);
      Button.fontSize(14);
      Button.fontWeight(FontWeight.Medium);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor("#0A59F7");
      Button.borderRadius(20);
      Button.onClick(() => { this.copyTemplateToClipboard(); });
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      const note = this.__copyNotice.get();
      Text.create(note);
      Text.fontSize(12);
      Text.fontColor("#2E7D32");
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
  bundleName: "com.dijun.control",
  moduleName: "entry",
  pagePath: "pages/FeedbackLogPage",
  pageFullPath: "entry/src/main/ets/pages/FeedbackLogPage",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
