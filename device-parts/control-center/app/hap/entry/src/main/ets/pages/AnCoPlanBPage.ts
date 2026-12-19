/* SPDX-License-Identifier: Apache-2.0 */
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
  AnCoBridge,
  ANCO_ENABLE_PARAM_KEY,
  ANCO_GMS_MODE_PARAM_KEY,
  ANCO_MITEE_PAY_PARAM_KEY,
  ANCO_GMS_STAGE_ROOT,
  ANCO_SHARED_DIRS,
  ANCO_PRIVACY_HONEST_NOTE,
  ANCO_GMS_HONEST_NOTE,
  ANCO_GMS_SIG_CONFLICT_NOTE,
  ANCO_MITEE_PAY_COMPLIANCE_NOTE,
  formatFreezerStateLabel,
  formatGmsModeLabel,
  formatOverlayComboSummary,
  isCrossGmsSignatureSwitch,
  classifyGmsCertificate,
  formatFusionRunningStatusLabel
} from "../model/AnCoBridge";
import type {
  AnCoCombinedStatus,
  AnCoGmsMode,
  AnCoInstalledApk
} from "../model/AnCoBridge";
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
  renderDivider,
  renderToggleRow,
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
declare const WordBreak: any;
declare const Visibility: any;
declare const BarState: any;
declare const EdgeEffect: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

export class AnCoPlanBPage extends ViewPU {
  private bridge: AnCoBridge;
  private obsList: any[];
  private disposed: boolean = false;
  private statusSeq: number = 0;
  private appsSeq: number = 0;
  private gmsConfirmSeq: number = 0;
  private lastActiveGmsOverlayMode: AnCoGmsMode = "off";
  private lastContainerRunning: boolean = false;
  private safeAreaListener: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private hostEmbeddedListener: ((embedded: boolean) => void) | undefined = undefined;
  private darkModeListener: ((dark: boolean) => void) | undefined = undefined;

  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __hostEmbedded: any;
  private __darkMode: any;

  private __busy: any;
  private __noticeMsg: any;
  private __isError: any;
  private __controlSyncRev: any;

  /* Container enable & live telemetry */
  private __containerEnabled: any;
  private __fusionHeadline: any;
  private __fusionDetail: any;
  private __nativeHeadline: any;
  private __nativeDetail: any;
  private __freezerHeadline: any;
  private __freezerDetail: any;
  private __deepSleepWarn: any;
  private __techExpanded: any;
  private __techDetail: any;

  /* Stage 3 on-demand read-only GMS / microG overlay state + P1-12 pre-confirm transaction */
  private __gmsMode: any;
  private __gmsHeadline: any;
  private __gmsComboHealth: any;
  private __gmsPkgDetail: any;
  private __gmsSigConflictHint: any;
  private __gmsRestartHint: any;
  private __gmsErrorHint: any;
  private __gmsPendingConfirmVisible: any;
  private __gmsPendingFromMode: any;
  private __gmsPendingTargetMode: any;
  private __gmsPendingImpactSummary: any;
  private __gmsPendingQueryState: any;
  private __gmsNeedStartToApply: any;

  /* Stage 4 MiTEE hardware fingerprint payment state */
  private __miteePayEnabled: any;
  private __miteePayHeadline: any;
  private __miteePayDetail: any;

  /* APK sideload & uninstall state (TextInput values are NOT read inside TextInput.create!) */
  private __apkInputPath: any;
  private __apkPreviewPath: any;
  private __apkResultMsg: any;
  private __uninstallInputPkg: any;
  private __installedSummary: any;
  private __installedFirstPkg: any;
  private __installedFirstLabel: any;
  private __installedSecondPkg: any;
  private __installedSecondLabel: any;
  private __installedThirdPkg: any;
  private __installedThirdLabel: any;
  private __copyNotice: any;

  constructor(parent: any, params: any, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, undefined, elmtId, extraInfo);
    this.bridge = new AnCoBridge();
    this.obsList = [];

    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(getSafeLeftVp());
    this.__safeRightVp = this.mkObs(getSafeRightVp());
    this.__hostEmbedded = this.mkObs(getHostEmbedded());
    this.__darkMode = this.mkObs(getDarkMode());

    this.__busy = this.mkObs(false);
    this.__noticeMsg = this.mkObs("默认关闭且不常驻后台，支持按需启停、冻结省电与本地应用安装");
    this.__isError = this.mkObs(false);
    this.__controlSyncRev = this.mkObs(0);

    this.__containerEnabled = this.mkObs(this.bridge.readEnableParam() === "1");
    this.__fusionHeadline = this.mkObs("官方融合服务: 正在查询运行状态...");
    this.__fusionDetail = this.mkObs("将自动同步隐私协议版本并连接融合运行环境");
    this.__nativeHeadline = this.mkObs("容器运行态: 正在读取运行状态...");
    this.__nativeDetail = this.mkObs("等待同步容器状态与服务连接信息");
    this.__freezerHeadline = this.mkObs("省电与冻结: 正在读取状态...");
    this.__freezerDetail = this.mkObs("默认未激活，退后台 30 秒或熄屏后自动冻结省电");
    this.__deepSleepWarn = this.mkObs("");
    this.__techExpanded = this.mkObs(false);
    this.__techDetail = this.mkObs(
      "参数键: " + ANCO_ENABLE_PARAM_KEY + " | " + ANCO_GMS_MODE_PARAM_KEY + " | " + ANCO_MITEE_PAY_PARAM_KEY
    );

    const initGmsMode: AnCoGmsMode = this.bridge.readGmsModeParam();
    const initMiteePay: boolean = this.bridge.readMiteePayParam() === "1";
    this.__gmsMode = this.mkObs(initGmsMode);
    this.__gmsHeadline = this.mkObs("覆层状态: " + formatGmsModeLabel(initGmsMode) + " | 基础分区只读零改动");
    this.__gmsComboHealth = this.mkObs(
      "6 组合健康态: " + formatOverlayComboSummary(initGmsMode, initMiteePay) + " | 残余挂载 0"
    );
    this.__gmsPkgDetail = this.mkObs(
      "覆层包目录: " + ANCO_GMS_STAGE_ROOT + "/{microg,gms} (点击刷新覆层探测核验)"
    );
    this.__gmsSigConflictHint = this.mkObs("");
    this.__gmsRestartHint = this.mkObs("");
    this.__gmsErrorHint = this.mkObs("");
    this.__gmsPendingConfirmVisible = this.mkObs(false);
    this.__gmsPendingFromMode = this.mkObs("");
    this.__gmsPendingTargetMode = this.mkObs("");
    this.__gmsPendingImpactSummary = this.mkObs("");
    this.__gmsPendingQueryState = this.mkObs("idle");
    this.__gmsNeedStartToApply = this.mkObs(false);

    this.__miteePayEnabled = this.mkObs(initMiteePay);
    this.__miteePayHeadline = this.mkObs(
      "MiTEE 硬件指纹支付: " + (initMiteePay ? "已启用 (随容器按需启动)" : "已关闭 (默认不常驻)")
    );
    this.__miteePayDetail = this.mkObs(
      "当前组合: " + formatOverlayComboSummary(initGmsMode, initMiteePay)
    );

    this.__apkInputPath = this.mkObs("");
    this.__apkPreviewPath = this.mkObs("尚未选择文件 (支持从文件管理选择或输入下载目录下的 .apk 路径)");
    this.__apkResultMsg = this.mkObs("安装请求将提交至容器应用安装服务，完成后如实显示安装状态");
    this.__uninstallInputPkg = this.mkObs("");
    this.__installedSummary = this.mkObs("已安装安卓应用: 待查询 (点击刷新读取容器应用清单)");
    this.__installedFirstPkg = this.mkObs("");
    this.__installedFirstLabel = this.mkObs("");
    this.__installedSecondPkg = this.mkObs("");
    this.__installedSecondLabel = this.mkObs("");
    this.__installedThirdPkg = this.mkObs("");
    this.__installedThirdLabel = this.mkObs("");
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

    /* Non-blocking initial telemetry & app list probe (never blocks constructor!) */
    this.refreshStatusAsync();
    this.refreshInstalledApksAsync();
  }

  private mkObs(initVal: any): any {
    const p = new ObservedPropertySimplePU(initVal, this, "");
    this.obsList.push(p);
    return p;
  }

  private bumpControlSync(): void {
    if (!this.disposed) {
      this.__controlSyncRev.set(Number(this.__controlSyncRev.get() || 0) + 1);
    }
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

  private goBackToIndex(): void {
    try {
      const len = Number(router.getLength ? router.getLength() : 0);
      if (len > 1) {
        router.back();
        return;
      }
      router.replaceUrl({ url: "pages/Index" });
    } catch (_e) {
      requestHostBack();
    }
  }

  private applyStatusSnapshot(st: AnCoCombinedStatus): void {
    this.__containerEnabled.set(st.containerEnabledParam);

    const fs = st.fusionState;
    const techParts: string[] = [];
    if (fs && fs.available) {
      this.__fusionHeadline.set(
        "官方融合服务: " + formatFusionRunningStatusLabel(fs.runningStatus)
      );
      this.__fusionDetail.set(
        "隐私协议: " + fs.privacyVersion + (fs.privacyPersisted ? " (已保存)" : " (待同意)") +
        (fs.error.length > 0 ? (" | 提示: " + sanitizeUserMessage(fs.error, "状态读取异常")) : "")
      );
      techParts.push("envState=" + String(fs.envState) + " | 镜像 " + fs.presetVersion);
    } else if (fs && fs.probeSkippedIdle) {
      const pv = fs.privacyVersion || "1402";
      const iv = fs.presetVersion || "PHGSI-LGRP1-CHN 104.5.5.130DH(SP2)";
      this.__fusionHeadline.set("官方融合服务: 未启用 (按需连接)");
      this.__fusionDetail.set("隐私协议目标版本: " + pv + " (未主动探测后台服务)");
      techParts.push("预置镜像 " + iv + " | 按需休眠");
    } else {
      const pv = fs ? fs.privacyVersion : "1402";
      const iv = fs ? fs.presetVersion : "PHGSI-LGRP1-CHN 104.5.5.130DH(SP2)";
      this.__fusionHeadline.set("官方融合服务: 等待连接");
      this.__fusionDetail.set("隐私协议目标版本: " + pv);
      techParts.push("预置镜像 " + iv);
    }

    if (st.nativeStatus.present) {
      const n = st.nativeStatus;
      const runStr = n.running
        ? (n.frozen ? "运行中 (已冻结)" : (n.bootCompleted ? "运行中 (已就绪)" : "正在启动"))
        : "未运行 (待机)";
      this.__nativeHeadline.set("容器运行态: " + runStr);
      this.__nativeDetail.set(
        "桥接服务: " + (n.brokerRunning ? "在线" : "未启动") +
        " | 挂载项: " + String(n.ledgerMountCount)
      );
      techParts.push("PID " + String(n.containerPid) + " | 声明 " + String(n.brokersDeclared) + " | 来源 " + st.source);
    } else if (st.nativeStatusState === "invalid" || st.nativeStatusState === "oversized" ||
               st.nativeStatusState === "symlink") {
      this.__nativeHeadline.set("容器运行态: 状态文件异常");
      this.__nativeDetail.set("已安全拦截异常或损坏的状态文件");
      techParts.push("nativeStatus=" + st.nativeStatusState);
    } else {
      this.__nativeHeadline.set("容器运行态: 未启动 (默认不常驻后台)");
      this.__nativeDetail.set("开启下方总开关后即可按需启动安卓运行环境");
    }

    if (st.freezerStatus.present) {
      const f = st.freezerStatus;
      const latMs = (f.lastThawLatencyUs / 1000).toFixed(2);
      this.__freezerHeadline.set("省电与冻结: " + formatFreezerStateLabel(f.state));
      this.__freezerDetail.set(
        "冻结 " + String(f.freezeCount) + " 次 / 唤醒 " + String(f.thawCount) + " 次" +
        " | 最近唤醒 " + latMs + "ms"
      );
      techParts.push("进程 " + String(f.procCount) + " | 冻结后端 " + f.freezerBackend);
      if (f.deepSleepBlocked) {
        this.__deepSleepWarn.set(
          "省电提示: 检测到 " + String(f.activeBlockerCount) + " 个容器唤醒锁正在阻止休眠"
        );
      } else {
        this.__deepSleepWarn.set("");
      }
    } else if (st.freezerStatusState === "invalid" || st.freezerStatusState === "oversized" ||
               st.freezerStatusState === "symlink") {
      this.__freezerHeadline.set("省电与冻结: 状态文件异常");
      this.__freezerDetail.set("已安全忽略异常的冻结状态文件");
      this.__deepSleepWarn.set("");
    } else {
      this.__freezerHeadline.set("省电与冻结: 未激活 (无后台进程)");
      this.__freezerDetail.set(
        "后台自动冻结: " + (st.autoFreeze ? "已开启 (退后台 30 秒或熄屏即冻结)" : "已关闭")
      );
      this.__deepSleepWarn.set("");
    }

    /* Stage 3 & Stage 4 6-combo read-only overlay telemetry:
     * Bind UI controls strictly to persisted system parameter truth so stale
     * pre-restart status JSON never overwrites toggles or wipes restart hints. */
    const targetMode: AnCoGmsMode = st.gmsModeParamValue;
    const miteePayActive: boolean = st.miteePayEnabledParam;
    const liveContainerRunning: boolean = Boolean(
      (st.nativeStatus.present && st.nativeStatus.running) ||
      (st.fusionState && st.fusionState.available && st.fusionState.containerStarted)
    );
    this.lastContainerRunning = liveContainerRunning;
    if (liveContainerRunning) {
      this.__gmsNeedStartToApply.set(false);
    }
    this.__gmsMode.set(targetMode);
    this.__miteePayEnabled.set(miteePayActive);
    if (st.gmsOverlayStatus.present) {
      const g = st.gmsOverlayStatus;
      this.lastActiveGmsOverlayMode = (g.active || g.mountCount > 0 || g.mode !== "off") ? g.mode : "off";
      const pendingModeDiff: boolean = g.mode !== targetMode;
      const pendingS4Diff: boolean = g.s4PayEnabled !== miteePayActive;
      const pendingRestart: boolean = g.restartRequired || pendingModeDiff || pendingS4Diff;
      const mgTag = g.microgPkg.ready
        ? ("已就绪 (" + sanitizeUserMessage(g.microgPkg.version, "已校验") + ", " + String(g.microgPkg.fileCount) + " 项)")
        : (g.microgPkg.present ? ("校验未过: " + sanitizeUserMessage(g.microgPkg.error, "文件校验失败")) : "未放置包");
      const gmTag = g.gmsPkg.ready
        ? ("已就绪 (" + sanitizeUserMessage(g.gmsPkg.version, "已校验") + ", " + String(g.gmsPkg.fileCount) + " 项)")
        : (g.gmsPkg.present ? ("校验未过: " + sanitizeUserMessage(g.gmsPkg.error, "文件校验失败")) : "未放置包");
      const s4Tag = g.s4PayPkg.ready
        ? ("已就绪 (" + sanitizeUserMessage(g.s4PayPkg.version || g.s4Version || "", "只读镜像") + ")")
        : (g.s4PayPkg.present ? ("校验未过: " + sanitizeUserMessage(g.s4PayPkg.error, "文件校验失败")) : "待合流或未启用");
      const healthOk = !g.basePartitionDirty && !g.hostMountinfoLeaked &&
        g.residualMounts === 0 && g.residualLoops === 0 &&
        !g.keyboxInjected && !g.strongboxSpoofed && g.teeUntouched && g.drmHdcpUntouched;
      this.__gmsHeadline.set(
        "覆层状态: " + formatGmsModeLabel(targetMode) +
        (pendingModeDiff ? (" (已挂载: " + formatGmsModeLabel(g.mode) + ")") : "") +
        " | 挂载 " + String(g.mountCount) + " 项" +
        " | 常驻 " + String(g.residentDaemons) +
        " | 基础分区" + (g.basePartitionDirty ? "异常" : "只读零改动")
      );
      this.__gmsComboHealth.set(
        "6 组合健康态 [" + (healthOk ? "健康" : "需排查") + "]: 已挂载 " +
        formatOverlayComboSummary(g.mode, g.s4PayEnabled) +
        (pendingRestart ? (" -> 待生效 " + formatOverlayComboSummary(targetMode, miteePayActive)) : "") +
        " | 残余挂载 " + String(g.residualMounts)
      );
      this.__gmsPkgDetail.set(
        "microG: " + mgTag + " | GMS: " + gmTag + " | 目录: " + ANCO_GMS_STAGE_ROOT + "/{microg,gms}"
      );
      if (pendingRestart) {
        if (!liveContainerRunning && !st.containerEnabledParam && targetMode !== "off") {
          this.__gmsNeedStartToApply.set(true);
          if (String(this.__gmsRestartHint.get() || "").length === 0) {
            this.__gmsRestartHint.set(
              "覆层配置已更新，当前容器已关闭，请点击下方「启动容器以使覆层生效」(关闭态不响应重启容器)"
            );
          }
        } else if (String(this.__gmsRestartHint.get() || "").length === 0) {
          this.__gmsRestartHint.set(
            targetMode === "off" && !miteePayActive
              ? "已切回关闭态，请点击上方「重启容器」卸载旧覆层并恢复零常驻 (基础分区零改动)"
              : "覆层或支付配置已更新，请点击上方「重启容器」使只读覆层生效 (基础分区零改动)"
          );
        }
      } else {
        this.__gmsRestartHint.set("");
        this.__gmsNeedStartToApply.set(false);
      }
      this.__gmsErrorHint.set(g.lastError.length > 0 ? ("最近校验提示: " + sanitizeUserMessage(g.lastError, "请检查覆层配置")) : "");
      this.__miteePayHeadline.set(
        "MiTEE 硬件指纹支付: " +
        (miteePayActive ? "已启用 (随容器按需启动)" : "已关闭 (默认不常驻)") +
        (pendingS4Diff ? " [待重启生效]" : "")
      );
      this.__miteePayDetail.set(
        "当前组合: " + formatOverlayComboSummary(targetMode, miteePayActive) +
        " | 覆层镜像: " + s4Tag +
        " | 不伪造 Keybox 或 StrongBox，不触碰 DRM"
      );
      techParts.push("S4=" + (g.s4PayEnabled ? "1" : "0") + " | 残余 " + String(g.residualMounts));
    } else if (st.gmsOverlayStatusState === "invalid" || st.gmsOverlayStatusState === "oversized" ||
               st.gmsOverlayStatusState === "symlink") {
      this.__gmsHeadline.set("覆层状态: 状态文件异常");
      this.__gmsComboHealth.set(
        "6 组合健康态 [异常拦截]: " + formatOverlayComboSummary(st.gmsModeParamValue, miteePayActive)
      );
      this.__gmsPkgDetail.set("已安全拦截异常的覆层状态文件");
      this.__gmsRestartHint.set("");
      this.__gmsErrorHint.set("请点击「一键回滚关闭」恢复关闭态");
      this.__miteePayHeadline.set(
        "MiTEE 硬件指纹支付: " + (miteePayActive ? "已启用 (状态文件异常)" : "已关闭 (默认不常驻)")
      );
      this.__miteePayDetail.set("请先回滚排查覆层状态文件");
    } else {
      this.__gmsHeadline.set(
        "覆层状态: " + formatGmsModeLabel(st.gmsModeParamValue) + " | 挂载 0 项 | 基础分区只读零改动"
      );
      this.__gmsComboHealth.set(
        "6 组合健康态 [待机]: " + formatOverlayComboSummary(st.gmsModeParamValue, miteePayActive) +
        " | 残余挂载 0"
      );
      this.__gmsPkgDetail.set(
        "将覆层包放入 " + ANCO_GMS_STAGE_ROOT + "/{microg,gms} 后点击「刷新覆层探测」校验启用"
      );
      this.__gmsRestartHint.set("");
      this.__gmsErrorHint.set("");
      this.__miteePayHeadline.set(
        "MiTEE 硬件指纹支付: " + (miteePayActive ? "已启用 (随容器按需启动)" : "已关闭 (默认不常驻)")
      );
      this.__miteePayDetail.set(
        "当前组合: " + formatOverlayComboSummary(st.gmsModeParamValue, miteePayActive)
      );
    }
    techParts.push("开关参数 " + (st.containerEnabledParam ? "1" : "0") + "/" + st.gmsModeParamValue + "/" + (miteePayActive ? "1" : "0"));
    this.__techDetail.set(techParts.join(" | "));
  }

  private applyInstalledList(apps: AnCoInstalledApk[], dirAbsent: boolean, err: string): void {
    if (err.length > 0) {
      this.__installedSummary.set("已安装安卓应用: " + sanitizeUserMessage(err, "应用清单查询失败"));
    } else if (apps.length === 0) {
      this.__installedSummary.set(
        dirAbsent
          ? "已安装安卓应用: 0 个 (容器尚未安装第三方 APK)"
          : "已安装安卓应用: 0 个"
      );
    } else {
      this.__installedSummary.set("已安装安卓应用: 共 " + String(apps.length) + " 个 (快捷展示前 3 项)");
    }

    const slots: Array<[any, any]> = [
      [this.__installedFirstPkg, this.__installedFirstLabel],
      [this.__installedSecondPkg, this.__installedSecondLabel],
      [this.__installedThirdPkg, this.__installedThirdLabel]
    ];
    for (let i = 0; i < slots.length; ++i) {
      if (i < apps.length) {
        slots[i][0].set(apps[i].pkg);
        slots[i][1].set(apps[i].label + " (" + apps[i].pkg + ")");
      } else {
        slots[i][0].set("");
        slots[i][1].set("");
      }
    }
  }

  public refreshStatusAsync(forceProbeFusionSa: boolean = false): void {
    const seq = ++this.statusSeq;
    this.bridge.loadCombinedStatusAsync({ forceProbeFusionSa }).then((st) => {
      if (this.disposed || seq !== this.statusSeq) return;
      this.applyStatusSnapshot(st);
      if (!st.ok && st.error.length > 0) {
        this.__isError.set(true);
        this.__noticeMsg.set(sanitizeUserMessage(st.error, "刷新安卓方案状态失败"));
      }
    }).catch(() => {
      if (!this.disposed && seq === this.statusSeq) {
        this.__isError.set(true);
        this.__noticeMsg.set("刷新安卓方案状态异常");
      }
    });
  }

  public refreshInstalledApksAsync(): void {
    const seq = ++this.appsSeq;
    this.bridge.listInstalledApksAsync().then((res) => {
      if (this.disposed || seq !== this.appsSeq) return;
      this.applyInstalledList(res.apps, res.dirAbsent, res.ok ? "" : res.error);
    }).catch(() => {
      if (!this.disposed && seq === this.appsSeq) {
        this.applyInstalledList([], false, "应用清单查询异常");
      }
    });
  }

  private toggleContainerEnableAsync(): void {
    if (this.__busy.get()) return;
    const nextEnable = !this.__containerEnabled.get();
    ++this.statusSeq;
    this.__busy.set(true);
    this.__isError.set(false);
    this.__noticeMsg.set(nextEnable ? "正在开启原生安卓容器方案..." : "正在停止安卓容器方案并恢复零常驻...");
    this.bridge.setContainerEnableAsync(nextEnable).then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      this.__noticeMsg.set(
        sanitizeUserMessage(
          res.message,
          res.ok ? (nextEnable ? "已开启安卓方案" : "已关闭安卓方案") : "切换容器开关失败"
        )
      );
      if (res.ok) {
        this.__containerEnabled.set(nextEnable);
      } else {
        this.bumpControlSync();
      }
      this.refreshStatusAsync();
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.bumpControlSync();
        this.__noticeMsg.set("切换容器开关调用异常，已保持原状态");
      }
    });
  }

  private syncPrivacyAndPrepareAsync(): void {
    if (this.__busy.get()) return;
    ++this.statusSeq;
    this.__busy.set(true);
    this.__isError.set(false);
    this.__noticeMsg.set("正在同步隐私协议并准备融合环境...");
    this.bridge.acceptFusionPrivacyV2Async().then((privRes) => {
      if (this.disposed) return;
      if (!privRes.ok) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__noticeMsg.set(sanitizeUserMessage(privRes.message, "同步隐私协议失败"));
        this.refreshStatusAsync(true);
        return;
      }
      this.bridge.prepareFusionEnvAsync().then((prepRes) => {
        if (this.disposed) return;
        this.__busy.set(false);
        this.__isError.set(!prepRes.ok);
        const privText = sanitizeUserMessage(privRes.message, "隐私协议已同步");
        const prepText = sanitizeUserMessage(prepRes.message, prepRes.ok ? "融合环境已就绪" : "请稍后重试");
        this.__noticeMsg.set(
          prepRes.ok
            ? (privText + "；" + prepText)
            : (privText + "；环境准备失败: " + prepText)
        );
        this.refreshStatusAsync(true);
      }).catch(() => {
        if (!this.disposed) {
          this.__busy.set(false);
          this.__isError.set(true);
          this.__noticeMsg.set("准备官方融合环境异常");
        }
      });
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__noticeMsg.set("同步隐私协议调用异常");
      }
    });
  }

  private runContainerActionAsync(action: string, busyLabel: string): void {
    if (this.__busy.get()) return;
    ++this.statusSeq;
    this.__busy.set(true);
    this.__isError.set(false);
    this.__noticeMsg.set(busyLabel);
    this.bridge.runControlActionAsync(action).then((res) => {
      if (this.disposed) return;
      if (res.ok && action === "restart" && res.restartSubmitted && !res.newInstanceConfirmed) {
        this.__isError.set(false);
        this.__noticeMsg.set(
          "已提交原生重启请求 (原 PID " + String(res.previousPid || 0) + ")，正在核验新容器实例上线..."
        );
        this.bridge.confirmRestartNewInstanceAsync(
          res.previousContainerId || "",
          res.previousPid || 0,
          res.previousInstanceGen || 0,
          4,
          120
        ).then((chk) => {
          if (this.disposed) return;
          this.__busy.set(false);
          this.__isError.set(!chk.confirmed);
          this.__noticeMsg.set(sanitizeUserMessage(chk.message, chk.confirmed ? "新容器实例已上线" : "未能确认新容器实例上线"));
          this.refreshStatusAsync();
        }).catch(() => {
          if (!this.disposed) {
            this.__busy.set(false);
            this.__isError.set(true);
            this.__noticeMsg.set("已提交重启请求，核验新容器实例时异常");
            this.refreshStatusAsync();
          }
        });
        return;
      }
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      this.__noticeMsg.set(sanitizeUserMessage(res.message, res.ok ? "容器操作已完成" : "容器操作失败"));
      this.refreshStatusAsync();
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__noticeMsg.set("执行容器动作异常");
      }
    });
  }

  private startContainerForOverlayAsync(): void {
    if (this.__busy.get()) return;
    ++this.statusSeq;
    this.__busy.set(true);
    this.__isError.set(false);
    this.__noticeMsg.set("正在启动安卓方案以使新只读覆层生效...");
    this.bridge.setContainerEnableAsync(true).then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      this.__noticeMsg.set(sanitizeUserMessage(res.message, res.ok ? "已启动安卓方案" : "启动容器失败"));
      if (res.ok) {
        this.__containerEnabled.set(true);
        this.__gmsNeedStartToApply.set(false);
        this.__gmsRestartHint.set("");
      }
      this.refreshStatusAsync();
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__noticeMsg.set("启动容器使覆层生效异常");
      }
    });
  }

  private executeGmsModeSwitchAsync(
    effectivePrev: AnCoGmsMode,
    targetMode: AnCoGmsMode,
    crossSigSwitch: boolean,
    stopContainerFirst: boolean
  ): void {
    ++this.statusSeq;
    this.__busy.set(true);
    this.__isError.set(false);
    this.__gmsErrorHint.set("");
    this.__noticeMsg.set(
      stopContainerFirst
        ? "已获二次确认：正在停止容器并核验停服收敛后切换只读覆层至 [" + formatGmsModeLabel(targetMode) + "]..."
        : "正在校验并切换只读覆层至 [" + formatGmsModeLabel(targetMode) + "]..."
    );

    const runSwitch = (containerStoppedNow: boolean): void => {
      this.bridge.setGmsOverlayModeAsync(targetMode).then((res) => {
        if (this.disposed) return;
        this.__busy.set(false);
        this.__isError.set(!res.ok);
        const swMsg = sanitizeUserMessage(res.message, res.ok ? "覆层模式已切换" : "切换只读覆层失败");
        this.__noticeMsg.set(
          res.ok && crossSigSwitch
            ? (swMsg + "；提醒: " + ANCO_GMS_SIG_CONFLICT_NOTE)
            : swMsg
        );
        if (res.ok) {
          this.__gmsMode.set(targetMode);
          if (crossSigSwitch) {
            this.__gmsSigConflictHint.set(
              "签名冲突告警 (" + effectivePrev + " -> " + targetMode + "): " + ANCO_GMS_SIG_CONFLICT_NOTE
            );
          } else {
            this.__gmsSigConflictHint.set("");
          }
          if (targetMode === "off") {
            this.__gmsNeedStartToApply.set(false);
            this.__gmsRestartHint.set(
              containerStoppedNow
                ? "已切回关闭态并卸载旧覆层缓存 (当前容器已停止，零常驻、基础分区零改动)"
                : "已切回关闭态，请点击上方「重启容器」卸载旧覆层并恢复零常驻 (基础分区零改动)"
            );
          } else if (containerStoppedNow) {
            this.__gmsNeedStartToApply.set(true);
            this.__gmsRestartHint.set(
              "覆层已切至 [" + formatGmsModeLabel(targetMode) + "]，当前容器已关闭，请点击下方「启动容器以使覆层生效」(关闭态不响应重启容器)"
            );
          } else {
            this.__gmsNeedStartToApply.set(false);
            this.__gmsRestartHint.set("覆层模式已切换，请点击上方「重启容器」使只读覆层生效 (基础分区零改动)");
          }
          ++this.statusSeq;
          this.refreshStatusAsync();
        } else {
          this.__gmsErrorHint.set("切换已安全拦截: " + swMsg);
        }
      }).catch(() => {
        if (!this.disposed) {
          this.__busy.set(false);
          this.__isError.set(true);
          this.__gmsErrorHint.set("切换只读覆层调用异常");
          this.__noticeMsg.set("切换只读覆层调用异常");
        }
      });
    };

    if (!stopContainerFirst) {
      const stoppedNow = !Boolean(this.__containerEnabled.get()) && !this.lastContainerRunning;
      runSwitch(stoppedNow);
      return;
    }

    this.bridge.loadCombinedStatusAsync().then((st) => {
      if (this.disposed) return;
      if (!st.ok) {
        this.__busy.set(false);
        this.__isError.set(true);
        const msg = "检查容器运行态失败，已中止跨签名切换: " + sanitizeUserMessage(st.error, "无法读取运行状态");
        this.__gmsErrorHint.set(msg);
        this.__noticeMsg.set(msg);
        return;
      }
      const needStop = Boolean(
        this.__containerEnabled.get() ||
        st.containerEnabledParam ||
        (st.nativeStatus.present && st.nativeStatus.running) ||
        (st.fusionState && st.fusionState.available && st.fusionState.containerStarted)
      );
      if (!needStop) {
        this.lastContainerRunning = false;
        runSwitch(true);
        return;
      }
      this.bridge.setContainerEnableAsync(false).then((stopRes) => {
        if (this.disposed) return;
        if (!stopRes.ok) {
          this.__busy.set(false);
          this.__isError.set(true);
          const msg = "跨签名切换前置停服失败，已中止切换且未改动参数: " + sanitizeUserMessage(stopRes.message, "停止容器失败");
          this.__gmsErrorHint.set(msg);
          this.__noticeMsg.set(msg);
          return;
        }
        /* P1-12: Explicitly verify running == false convergence BEFORE invoking gms_*! */
        this.bridge.confirmContainerStoppedAsync(4, 50).then((convRes) => {
          if (this.disposed) return;
          if (!convRes.stopped) {
            this.__busy.set(false);
            this.__isError.set(true);
            const msg = "跨签名切换中止: " + sanitizeUserMessage(convRes.message, "容器尚未完全停止");
            this.__gmsErrorHint.set(msg);
            this.__noticeMsg.set(msg);
            return;
          }
          this.__containerEnabled.set(false);
          this.lastContainerRunning = false;
          runSwitch(true);
        }).catch(() => {
          if (!this.disposed) {
            this.__busy.set(false);
            this.__isError.set(true);
            this.__gmsErrorHint.set("核验容器停服收敛异常，已中止跨签名切换");
            this.__noticeMsg.set("核验容器停服收敛异常，已中止跨签名切换");
          }
        });
      }).catch(() => {
        if (!this.disposed) {
          this.__busy.set(false);
          this.__isError.set(true);
          this.__gmsErrorHint.set("跨签名切换前置停服异常，已中止切换");
          this.__noticeMsg.set("跨签名切换前置停服异常，已中止切换");
        }
      });
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__gmsErrorHint.set("检查容器运行态异常，已中止跨签名切换");
        this.__noticeMsg.set("检查容器运行态异常，已中止跨签名切换");
      }
    });
  }

  private beginCrossSigConfirmFlow(effectivePrev: AnCoGmsMode, targetMode: AnCoGmsMode): void {
    const cseq = ++this.gmsConfirmSeq;
    this.__gmsErrorHint.set("");
    this.__gmsPendingFromMode.set(effectivePrev);
    this.__gmsPendingTargetMode.set(targetMode);
    this.__gmsPendingQueryState.set("querying");
    const fromSig = effectivePrev === "microg" ? "microG 开源签名" : "Google 官方 GMS 签名";
    const toSig = targetMode === "microg" ? "microG 开源签名" : "Google 官方 GMS 签名";
    this.__gmsPendingImpactSummary.set(
      "检测到跨签名切档 (" + effectivePrev + " [" + fromSig + "] -> " + targetMode + " [" + toSig + "])，" +
      "正在异步核查当前活动覆层、已安装包及签名摘要（核查完成前禁止点击确认，绝不写入参数或清理数据）..."
    );
    this.__gmsPendingConfirmVisible.set(true);
    this.__isError.set(false);
    this.__noticeMsg.set("正在核查跨签名影响范围与签名摘要，请等待核查完成后再确认...");

    Promise.all([
      this.bridge.listInstalledApksAsync(),
      this.bridge.loadCombinedStatusAsync()
    ]).then(([listRes, stRes]) => {
      if (this.disposed || cseq !== this.gmsConfirmSeq || !this.__gmsPendingConfirmVisible.get()) return;
      if (!listRes.ok || listRes.dirReadError || !listRes.listComplete ||
          listRes.truncated || listRes.identityConflict || !stRes.ok) {
        this.__gmsPendingQueryState.set("failed");
        let errPart = "";
        if (!stRes.ok) {
          errPart = "运行态查询失败: " + sanitizeUserMessage(stRes.error, "无法读取运行状态");
        } else if (!listRes.ok || listRes.dirReadError) {
          errPart = "安装清单拒读或查询失败: " + sanitizeUserMessage(listRes.error, "无法读取应用清单");
        } else if (listRes.identityConflict) {
          errPart = "检测到同包签名身份冲突，无法可靠认定证书归属";
        } else if (listRes.truncated) {
          errPart = "已安装应用清单被截断，无法完整核验跨签名风险";
        } else {
          errPart = "安装清单存在损坏或不可读记录，无法完整核验跨签名风险";
        }
        this.__gmsPendingImpactSummary.set(
          "跨签名核查失败 (" + effectivePrev + " -> " + targetMode + "): " + errPart +
          "。已安全锁定确认按钮，请取消切换或重试核查。"
        );
        this.__isError.set(true);
        this.__noticeMsg.set("跨签名核查失败，已锁定确认切换按钮");
        return;
      }

      const apps = listRes.apps;
      const gmsRelated: string[] = [];
      const sigVerified: string[] = [];
      let missingSigMeta = 0;
      for (let i = 0; i < apps.length; ++i) {
        const a = apps[i];
        const pkg = a.pkg;
        const isGmsPkg = pkg.indexOf("com.google.") === 0 || pkg === "com.android.vending" ||
          pkg.indexOf("org.microg.") === 0;
        if (!isGmsPkg) continue;
        gmsRelated.push(pkg);
        const identity = a.identityConflict ? "unknown" : classifyGmsCertificate(pkg, a.signSha256);
        if (identity === "unknown" || identity !== effectivePrev) {
          missingSigMeta += 1;
        } else {
          sigVerified.push(pkg + "[" + identity + ", sha256=" + a.signSha256.substring(0, 12) + "]");
        }
      }
      if (missingSigMeta > 0) {
        this.__gmsPendingQueryState.set("failed");
        this.__gmsPendingImpactSummary.set("签名待核验/高风险跨签，拒绝切换。指纹未知或与当前覆层不符，关联包 " + gmsRelated.join(", "));
        this.__isError.set(true);
        this.__noticeMsg.set("未能核验已安装关联包的证书身份，已锁定切换");
        return;
      }
      const sigAuditHint = sigVerified.length > 0 ? "签名摘要核验: " + sigVerified.join(", ") : "没有待核验的关联更新包";
      const activeModeNote = (stRes.gmsOverlayStatus.present && stRes.gmsOverlayStatus.mode !== "off")
        ? ("当前活动覆层=" + stRes.gmsOverlayStatus.mode + "，持久参数=" + stRes.gmsModeParamValue + "。")
        : "";
      const runningHint = (stRes.nativeStatus.present && stRes.nativeStatus.running) || stRes.containerEnabledParam
        ? "当前容器处于开启/运行态，确认后将先停服并核验 running=false 收敛后再切换覆层"
        : "当前容器未运行，确认后将直接切换只读覆层并提示启动容器生效";
      const pkgHint = "已检出 " + String(apps.length) + " 个第三方应用" +
        (gmsRelated.length > 0 ? ("，含签名敏感关联包: " + gmsRelated.join(", ")) : "，暂未检出额外用户态 Google/microG 更新包");

      this.__gmsPendingQueryState.set("ready");
      this.__gmsPendingImpactSummary.set(
        "跨签名切换二次确认 (" + effectivePrev + " [" + fromSig + "] -> " + targetMode + " [" + toSig + "]): " +
        activeModeNote + pkgHint + "；" + sigAuditHint + "。" + runningHint +
        "。受影响范围包括 com.google.android.gms / GSF / Play 账户授权及关联缓存，未经确认绝不写入参数或清理任何数据。"
      );
      this.__isError.set(false);
      this.__noticeMsg.set("跨签名核查完成: 请核对下方签名与影响范围后点击「确认停服并切换」或「取消切换」");
    }).catch(() => {
      if (this.disposed || cseq !== this.gmsConfirmSeq || !this.__gmsPendingConfirmVisible.get()) return;
      this.__gmsPendingQueryState.set("failed");
      this.__gmsPendingImpactSummary.set(
        "跨签名核查异常 (" + effectivePrev + " -> " + targetMode + "): 无法读取实时包清单或活动覆层状态，" +
        "已安全锁定确认按钮，请点击取消后排查。"
      );
      this.__isError.set(true);
      this.__noticeMsg.set("跨签名核查异常，已锁定确认切换按钮");
    });
  }

  private selectGmsModeAsync(targetMode: AnCoGmsMode): void {
    if (this.__busy.get()) return;
    const uiPrev: AnCoGmsMode = (this.__gmsMode.get() === "microg" || this.__gmsMode.get() === "gms")
      ? this.__gmsMode.get()
      : "off";
    const paramPrev: AnCoGmsMode = this.bridge.readGmsModeParam();
    const activePrev: AnCoGmsMode = this.lastActiveGmsOverlayMode;

    let effectivePrev: AnCoGmsMode = uiPrev;
    if (isCrossGmsSignatureSwitch(activePrev, targetMode)) {
      effectivePrev = activePrev;
    } else if (isCrossGmsSignatureSwitch(uiPrev, targetMode)) {
      effectivePrev = uiPrev;
    } else if (isCrossGmsSignatureSwitch(paramPrev, targetMode)) {
      effectivePrev = paramPrev;
    }
    const crossSigSwitch: boolean = isCrossGmsSignatureSwitch(effectivePrev, targetMode);

    /* P1-12: Pre-confirmation transaction for microg <-> gms cross-signature switches!
     * Inspect BOTH persisted param AND live active overlay mode before committing! */
    if (crossSigSwitch) {
      this.beginCrossSigConfirmFlow(effectivePrev, targetMode);
      return;
    }

    /* When switching to microg/gms from an apparent off state, ALWAYS probe live combined status
     * first so param=off && active=microg -> gms NEVER bypasses cross-signature intercept! */
    if (targetMode === "microg" || targetMode === "gms") {
      ++this.statusSeq;
      this.__busy.set(true);
      this.__isError.set(false);
      this.__noticeMsg.set("正在核对当前活动覆层状态...");
      this.bridge.loadCombinedStatusAsync().then((st) => {
        if (this.disposed) return;
        this.__busy.set(false);
        if (!st.ok) {
          this.__isError.set(true);
          const msg = "核对当前活动覆层状态失败，已中止切换: " + sanitizeUserMessage(st.error, "无法读取运行状态");
          this.__gmsErrorHint.set(msg);
          this.__noticeMsg.set(msg);
          return;
        }
        const liveActive: AnCoGmsMode = (st.gmsOverlayStatus.present &&
          (st.gmsOverlayStatus.active || st.gmsOverlayStatus.mountCount > 0 || st.gmsOverlayStatus.mode !== "off"))
          ? st.gmsOverlayStatus.mode
          : "off";
        this.lastActiveGmsOverlayMode = liveActive;
        this.lastContainerRunning = Boolean(
          (st.nativeStatus.present && st.nativeStatus.running) ||
          (st.fusionState && st.fusionState.available && st.fusionState.containerStarted)
        );
        if (isCrossGmsSignatureSwitch(liveActive, targetMode)) {
          this.beginCrossSigConfirmFlow(liveActive, targetMode);
          return;
        }
        if (isCrossGmsSignatureSwitch(st.gmsModeParamValue, targetMode)) {
          this.beginCrossSigConfirmFlow(st.gmsModeParamValue, targetMode);
          return;
        }
        this.gmsConfirmSeq += 1;
        this.__gmsPendingConfirmVisible.set(false);
        this.__gmsPendingQueryState.set("idle");
        this.__gmsPendingFromMode.set("");
        this.__gmsPendingTargetMode.set("");
        this.__gmsPendingImpactSummary.set("");
        this.executeGmsModeSwitchAsync(effectivePrev, targetMode, false, false);
      }).catch(() => {
        if (!this.disposed) {
          this.__busy.set(false);
          this.__isError.set(true);
          this.__gmsErrorHint.set("核对当前活动覆层状态异常，已中止切换");
          this.__noticeMsg.set("核对当前活动覆层状态异常，已中止切换");
        }
      });
      return;
    }

    this.gmsConfirmSeq += 1;
    this.__gmsPendingConfirmVisible.set(false);
    this.__gmsPendingQueryState.set("idle");
    this.__gmsPendingFromMode.set("");
    this.__gmsPendingTargetMode.set("");
    this.__gmsPendingImpactSummary.set("");
    this.executeGmsModeSwitchAsync(effectivePrev, targetMode, false, false);
  }

  private cancelCrossSigGmsSwitch(): void {
    this.gmsConfirmSeq += 1;
    this.__gmsPendingConfirmVisible.set(false);
    this.__gmsPendingQueryState.set("idle");
    this.__gmsPendingFromMode.set("");
    this.__gmsPendingTargetMode.set("");
    this.__gmsPendingImpactSummary.set("");
    this.__isError.set(false);
    this.__noticeMsg.set("已取消跨签名覆层切换，当前覆层参数与用户数据均未改动");
  }

  private confirmCrossSigGmsSwitchAsync(): void {
    if (this.__busy.get()) return;
    if (!this.__gmsPendingConfirmVisible.get()) return;
    /* P1-12: Strictly reject confirmation while async pre-query is still pending or failed! */
    const qState = String(this.__gmsPendingQueryState.get() || "idle");
    if (qState !== "ready") {
      this.__isError.set(true);
      this.__noticeMsg.set(
        qState === "querying"
          ? "跨签名包清单与签名核查尚未完成，请稍后再确认"
          : "跨签名核查未通过或已失败，无法执行切换，请先取消"
      );
      return;
    }
    const prevRaw = String(this.__gmsPendingFromMode.get() || "");
    const nextRaw = String(this.__gmsPendingTargetMode.get() || "");
    if ((prevRaw !== "microg" && prevRaw !== "gms") ||
        (nextRaw !== "microg" && nextRaw !== "gms") ||
        prevRaw === nextRaw) {
      this.cancelCrossSigGmsSwitch();
      return;
    }
    const prevMode: AnCoGmsMode = prevRaw;
    const nextMode: AnCoGmsMode = nextRaw;
    this.gmsConfirmSeq += 1;
    this.__gmsPendingConfirmVisible.set(false);
    this.__gmsPendingQueryState.set("idle");
    this.__gmsPendingFromMode.set("");
    this.__gmsPendingTargetMode.set("");
    this.__gmsPendingImpactSummary.set("");
    this.executeGmsModeSwitchAsync(prevMode, nextMode, true, true);
  }

  private toggleMiteePayEnableAsync(): void {
    if (this.__busy.get()) return;
    const nextEnable: boolean = !Boolean(this.__miteePayEnabled.get());
    ++this.statusSeq;
    this.__busy.set(true);
    this.__isError.set(false);
    this.__noticeMsg.set(
      nextEnable
        ? "正在开启 MiTEE 硬件指纹支付按需通道..."
        : "正在关闭 MiTEE 硬件指纹支付并恢复零常驻..."
    );
    this.bridge.setMiteePayEnableAsync(nextEnable).then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      this.__noticeMsg.set(
        sanitizeUserMessage(
          res.message,
          res.ok ? (nextEnable ? "已启用 MiTEE 硬件指纹支付" : "已关闭 MiTEE 硬件指纹支付") : "切换指纹支付开关失败"
        )
      );
      if (res.ok) {
        this.__miteePayEnabled.set(nextEnable);
        this.__gmsRestartHint.set(
          nextEnable
            ? "已启用 MiTEE 硬件指纹支付，请点击上方「重启容器」使支付只读覆层生效"
            : "已关闭 MiTEE 硬件指纹支付，请点击上方「重启容器」卸除支付覆层并恢复零常驻"
        );
        ++this.statusSeq;
        this.refreshStatusAsync();
      } else {
        this.bumpControlSync();
      }
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.bumpControlSync();
        this.__noticeMsg.set("切换 MiTEE 硬件指纹支付开关异常");
      }
    });
  }

  private probeGmsOverlayAsync(): void {
    if (this.__busy.get()) return;
    ++this.statusSeq;
    this.__busy.set(true);
    this.__isError.set(false);
    this.__noticeMsg.set("正在探测并校验覆层包目录中的安装包...");
    this.bridge.probeGmsOverlayAsync().then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      this.__noticeMsg.set(res.ok ? "覆层包探测完成，已刷新就绪状态" : sanitizeUserMessage(res.message, "覆层包探测失败"));
      this.refreshStatusAsync();
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__noticeMsg.set("探测覆层包异常");
      }
    });
  }

  private rollbackGmsOverlayAsync(): void {
    if (this.__busy.get()) return;
    ++this.statusSeq;
    this.__busy.set(true);
    this.__isError.set(false);
    this.__gmsErrorHint.set("");
    this.__noticeMsg.set("正在一键回滚覆层至关闭态并清空隔离缓存...");
    this.bridge.rollbackGmsOverlayAsync().then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      const rbMsg = sanitizeUserMessage(res.message, res.ok ? "覆层已回滚至关闭态" : "覆层回滚失败");
      this.__noticeMsg.set(rbMsg);
      if (res.ok) {
        this.__gmsMode.set("off");
        this.__gmsSigConflictHint.set("");
        this.__gmsRestartHint.set("已回滚至关闭态 (零常驻、基础分区零改动)，重启容器后彻底清零覆层");
      } else {
        this.__gmsErrorHint.set("回滚失败: " + rbMsg);
      }
      ++this.statusSeq;
      this.refreshStatusAsync();
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__noticeMsg.set("覆层回滚调用异常");
      }
    });
  }

  private pickApkAsync(): void {
    if (this.__busy.get()) return;
    this.__busy.set(true);
    this.bridge.pickLocalApkUriAsync().then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      if (res.ok) {
        this.__apkInputPath.set(res.normalizedPath);
        this.__apkPreviewPath.set("已选 APK: " + res.normalizedPath);
        this.__apkResultMsg.set("路径检查通过，点击下方按钮校验并安装");
        this.__isError.set(false);
      } else {
        this.__apkResultMsg.set(sanitizeUserMessage(res.error, "未选择安装包文件"));
        this.__isError.set(res.code !== -125);
      }
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__apkResultMsg.set("选择本地 APK 异常");
      }
    });
  }

  private installCurrentApkAsync(): void {
    if (this.__busy.get()) return;
    const rawPath = String(this.__apkInputPath.get() || "").trim();
    const chk = this.bridge.validateApkPath(rawPath);
    if (!chk.ok) {
      this.__isError.set(true);
      const chkErr = sanitizeUserMessage(chk.error, "路径不合法");
      this.__apkResultMsg.set("文件路径不安全，已拦截: " + chkErr);
      this.__noticeMsg.set("APK 路径校验未通过: " + chkErr);
      return;
    }
    this.__apkPreviewPath.set("待装 APK: " + chk.normalizedPath);
    this.__busy.set(true);
    this.__isError.set(false);
    this.__apkResultMsg.set("正在校验安装包完整性并提交安装...");

    this.bridge.installApkAsync(chk.normalizedPath).then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      const instMsg = sanitizeUserMessage(res.message, res.ok ? "安装完成" : "安装未完成");
      this.__apkResultMsg.set(instMsg);
      this.__noticeMsg.set(instMsg);
      if (res.ok) {
        this.refreshInstalledApksAsync();
      }
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__apkResultMsg.set("安装 APK 时出现异常");
      }
    });
  }

  private uninstallPackageAsync(pkgName: string): void {
    if (this.__busy.get()) return;
    const target = String(pkgName || "").trim();
    this.__busy.set(true);
    this.__isError.set(false);
    this.__apkResultMsg.set("正在卸载 " + target + " 并清理桌面快捷方式...");
    this.bridge.uninstallApkAsync(target).then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      const uninstMsg = sanitizeUserMessage(res.message, res.ok ? "卸载完成" : "卸载未完成");
      this.__apkResultMsg.set(uninstMsg);
      this.__noticeMsg.set(uninstMsg);
      if (res.ok) {
        this.refreshInstalledApksAsync();
      }
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__apkResultMsg.set("卸载 Android 应用时出现异常");
      }
    });
  }

  private copySharedDir(pathText: string): void {
    try {
      const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, pathText);
      const sysPb = pasteboard.getSystemPasteboard();
      sysPb.setData(data).then(() => {
        if (!this.disposed) {
          this.__copyNotice.set("已复制路径: " + pathText);
        }
      }).catch(() => {
        if (!this.disposed) {
          this.__copyNotice.set("剪贴板写入失败，请手动查看上方路径");
        }
      });
    } catch (_e) {
      this.__copyNotice.set("当前环境不支持剪贴板写入");
    }
  }

  private renderInstalledRow(pkgObs: any, labelObs: any): void {
    const getDark = (): boolean => Boolean(this.__darkMode.get());
    this.observeComponentCreation2(() => {
      const hasItem = String(pkgObs.get() || "").length > 0;
      Column.create();
      Column.width("100%");
      Column.visibility(hasItem ? Visibility.Visible : Visibility.None);
    }, Column);
    renderDivider(this, getDark, 0, 0);
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.padding({ top: 8, bottom: 8 });
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(labelObs.get() || ""));
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.flexShrink(0);
      Button.constraintSize({ minWidth: 64, minHeight: 32 });
      Button.padding({ left: 10, right: 10, top: 4, bottom: 4 });
      Button.backgroundColor(th.dangerBg);
      Button.borderRadius(16);
      Button.onClick(() => {
        const p = String(pkgObs.get() || "");
        if (p.length > 0) this.uninstallPackageAsync(p);
      });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("卸载");
      Text.fontSize(13);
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

  initialRender(): void {
    const getDark = (): boolean => Boolean(this.__darkMode.get());
    const getSyncRev = (): number => Number(this.__controlSyncRev.get() || 0);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor(th.pageBg);
    }, Column);

    /* Compact Fixed Safe-Area Header (stays <= 100vp even at 1.75x!) */
    renderTopBar(this, {
      getDark,
      getSafeTop: () => Number(this.__safeTopVp.get() || 0),
      getSafeLeft: () => Number(this.__safeLeftVp.get() || 0),
      getSafeRight: () => Number(this.__safeRightVp.get() || 0),
      getTitle: () => "安卓方案",
      getShowBack: () => true,
      onBack: () => { this.goBackToIndex(); }
    });

    /* Clipped Scroll Viewport */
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
        bottom: this.__safeBottomVp.get() + 24
      });
    }, Column);

    /* ==================== Top Segmented Tab Switcher ==================== */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create();
      Column.width("100%");
      Column.padding(10);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
    }, Column);

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 6, right: 6, top: 6, bottom: 6 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.goBackToIndex(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("硬件与系统");
      Text.width("100%");
      Text.fontSize(12.5);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 6, right: 6, top: 6, bottom: 6 });
      Button.backgroundColor(th.accent);
      Button.borderRadius(18);
      Button.onClick(() => { this.refreshStatusAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      Text.create("安卓方案");
      Text.width("100%");
      Text.fontSize(12.5);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#FFFFFF");
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    Row.pop();
    Column.pop();

    /* Status Notice Banner */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const err = Boolean(this.__isError.get());
      Column.create();
      Column.width("100%");
      Column.padding({ left: 14, right: 14, top: 10, bottom: 10 });
      Column.backgroundColor(err ? th.dangerBg : th.bannerBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const err = Boolean(this.__isError.get());
      Text.create(String(this.__noticeMsg.get()));
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(err ? th.dangerText : th.accent);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    /* ==================== Card 1: Live Runtime & Freezer/Deep-Sleep Telemetry ==================== */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("一、运行状态与省电冻结");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding(10);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__fusionHeadline.get()));
      Text.width("100%");
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__fusionDetail.get()));
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding(10);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__nativeHeadline.get()));
      Text.width("100%");
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__nativeDetail.get()));
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding(10);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__freezerHeadline.get()));
      Text.width("100%");
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__freezerDetail.get()));
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const warn = String(this.__deepSleepWarn.get() || "");
      Text.create(warn);
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.dangerText);
      Text.visibility(warn.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
    Column.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.width("100%");
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 12, right: 12, top: 7, bottom: 7 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.refreshStatusAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("刷新容器与深睡状态");
      Text.width("100%");
      Text.fontSize(13);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
    renderDivider(this, getDark, 0, 0);
    renderNavRow(this, {
      getDark,
      padH: 0,
      padV: 6,
      title: () => (this.__techExpanded.get() ? "收起技术诊断信息" : "查看技术诊断信息"),
      trailingSymbolId: () => (this.__techExpanded.get() ? SYS_SYMBOL.chevron_up : SYS_SYMBOL.chevron_down),
      onClick: () => { this.__techExpanded.set(!this.__techExpanded.get()); }
    });
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding(10);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__techExpanded.get() ? Visibility.Visible : Visibility.None);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__techDetail.get() || ""));
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    Column.pop();

    /* ==================== Card 2: One-Tap Enable & Instant Controls ==================== */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("二、容器总开关与瞬时控制");
      Text.width("100%");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      padH: 0,
      padV: 6,
      title: "启用原生安卓容器方案",
      subtitle: "默认关闭且不常驻后台",
      getIsOn: () => Boolean(this.__containerEnabled.get()),
      getEnabled: () => !Boolean(this.__busy.get()),
      onToggle: () => { this.toggleContainerEnableAsync(); }
    });
    renderDivider(this, getDark, 0, 0);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.width("100%");
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 12, right: 12, top: 7, bottom: 7 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.syncPrivacyAndPrepareAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("同步隐私协议并准备融合环境");
      Text.width("100%");
      Text.fontSize(12.5);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    /* Three instant actions: Force Freeze | Instant Thaw | Restart Container */
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 38 });
      Button.padding({ left: 4, right: 4, top: 8, bottom: 8 });
      Button.backgroundColor(th.accent);
      Button.borderRadius(19);
      Button.onClick(() => { this.runContainerActionAsync("freeze", "正在冻结安卓容器以节省电量..."); });
    }, Button);
    this.observeComponentCreation2(() => {
      Text.create("强制冻结");
      Text.width("100%");
      Text.fontSize(12);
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
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 38 });
      Button.padding({ left: 4, right: 4, top: 8, bottom: 8 });
      Button.backgroundColor(th.accentGreen);
      Button.borderRadius(19);
      Button.onClick(() => { this.runContainerActionAsync("thaw", "正在唤醒安卓容器..."); });
    }, Button);
    this.observeComponentCreation2(() => {
      Text.create("瞬时解冻");
      Text.width("100%");
      Text.fontSize(12);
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
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 38 });
      Button.padding({ left: 4, right: 4, top: 8, bottom: 8 });
      Button.backgroundColor(th.accentOrange);
      Button.borderRadius(19);
      Button.onClick(() => { this.runContainerActionAsync("restart", "正在提交重启容器请求..."); });
    }, Button);
    this.observeComponentCreation2(() => {
      Text.create("重启容器");
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#FFFFFF");
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    Row.pop();
    Column.pop();

    /* ==================== Card 3: Stage 3 On-Demand Read-Only GMS / microG Overlay ==================== */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("三、GMS / microG 按需只读覆层");
      Text.width("100%");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("三档互斥切换，只读叠加不改动基础分区，关闭即不常驻后台");
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Tri-State Segmented Selector: Off | microG | GMS */
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    const gmsModes: Array<{ mode: AnCoGmsMode; label: string }> = [
      { mode: "off", label: "关闭 (零常驻)" },
      { mode: "microg", label: "microG 轻量" },
      { mode: "gms", label: "GMS 完整" }
    ];
    for (let gi = 0; gi < gmsModes.length; ++gi) {
      const gmItem = gmsModes[gi];
      this.observeComponentCreation2(() => {
        const th = getThemePalette(this.__darkMode.get());
        const active = String(this.__gmsMode.get()) === gmItem.mode;
        Button.createWithChild({ type: ButtonType.Normal });
        Button.layoutWeight(1);
        Button.flexShrink(1);
        Button.constraintSize({ minWidth: 0, minHeight: 38 });
        Button.padding({ left: 4, right: 4, top: 6, bottom: 6 });
        Button.backgroundColor(active ? th.accent : th.pillSoftBg);
        Button.borderRadius(19);
        Button.onClick(() => { this.selectGmsModeAsync(gmItem.mode); });
      }, Button);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(this.__darkMode.get());
        const active = String(this.__gmsMode.get()) === gmItem.mode;
        Text.create(gmItem.label);
        Text.width("100%");
        Text.fontSize(12);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(active ? "#FFFFFF" : th.textPrimary);
        Text.textAlign(TextAlign.Center);
        Text.maxLines(2);
        Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      }, Text);
      Text.pop();
      Button.pop();
    }
    Row.pop();

    /* P1-12 Pre-confirmation Transaction Box for microg <-> gms Cross-Signature Switch */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const vis = Boolean(this.__gmsPendingConfirmVisible.get());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor(th.dangerBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(vis ? Visibility.Visible : Visibility.None);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("跨签名切档二次确认 (microG <-> GMS)");
      Text.width("100%");
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.dangerText);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__gmsPendingImpactSummary.get() || ""));
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const qState = String(this.__gmsPendingQueryState.get() || "idle");
      const ready = qState === "ready";
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 6, right: 6, top: 6, bottom: 6 });
      Button.backgroundColor(ready ? th.dangerText : th.toggleOffBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.confirmCrossSigGmsSwitchAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const qState = String(this.__gmsPendingQueryState.get() || "idle");
      const lbl = qState === "ready"
        ? "确认停服并切换"
        : (qState === "querying" ? "核查中..." : "核查失败");
      Text.create(lbl);
      Text.width("100%");
      Text.fontSize(12);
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
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 6, right: 6, top: 6, bottom: 6 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.cancelCrossSigGmsSwitch(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("取消切换");
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
    Row.pop();
    Column.pop();

    /* Overlay Probe Telemetry Box */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding(10);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__gmsHeadline.get()));
      Text.width("100%");
      Text.fontSize(12.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__gmsComboHealth.get()));
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__gmsPkgDetail.get()));
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const sh = String(this.__gmsSigConflictHint.get() || "");
      Text.create(sh);
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.dangerText);
      Text.visibility(sh.length > 0 ? Visibility.Visible : Visibility.None);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const rh = String(this.__gmsRestartHint.get() || "");
      Text.create(rh);
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accentOrange);
      Text.visibility(rh.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const eh = String(this.__gmsErrorHint.get() || "");
      Text.create(eh);
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.dangerText);
      Text.visibility(eh.length > 0 ? Visibility.Visible : Visibility.None);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    /* P1-12: One-tap start container action when overlay switched while container is stopped */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const showStart = Boolean(this.__gmsNeedStartToApply.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.width("100%");
      Button.constraintSize({ minHeight: 38 });
      Button.padding({ left: 12, right: 12, top: 7, bottom: 7 });
      Button.backgroundColor(th.accent);
      Button.borderRadius(19);
      Button.visibility(showStart ? Visibility.Visible : Visibility.None);
      Button.onClick(() => { this.startContainerForOverlayAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      Text.create("启动容器以使覆层生效");
      Text.width("100%");
      Text.fontSize(12.5);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#FFFFFF");
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    /* Probe & One-Click Rollback Row */
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 8, right: 8, top: 6, bottom: 6 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.probeGmsOverlayAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("刷新覆层探测");
      Text.width("100%");
      Text.fontSize(12.5);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 8, right: 8, top: 6, bottom: 6 });
      Button.backgroundColor(th.dangerBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.rollbackGmsOverlayAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("一键回滚关闭");
      Text.width("100%");
      Text.fontSize(12.5);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.dangerText);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
    Row.pop();

    /* Fail-Closed Compliance Box for GMS/microG */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding(10);
      Column.backgroundColor(th.bannerBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("覆层合规与安全说明");
      Text.width("100%");
      Text.fontSize(12.5);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(ANCO_GMS_HONEST_NOTE + "。");
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("跨挡位切换提示: " + ANCO_GMS_SIG_CONFLICT_NOTE + "。");
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accentOrange);
    }, Text);
    Text.pop();
    Column.pop();
    Column.pop();

    /* ==================== Card 3B: Stage 4 MiTEE Hardware Fingerprint Payment ==================== */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("MiTEE 硬件指纹支付 (按需合规透传)");
      Text.width("100%");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      padH: 0,
      padV: 6,
      title: "启用 MiTEE 硬件指纹支付",
      subtitle: "默认关闭且不常驻后台，独立于上述服务覆层设置",
      getIsOn: () => Boolean(this.__miteePayEnabled.get()),
      getEnabled: () => !Boolean(this.__busy.get()),
      onToggle: () => { this.toggleMiteePayEnableAsync(); }
    });
    renderDivider(this, getDark, 0, 0);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding(10);
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__miteePayHeadline.get()));
      Text.width("100%");
      Text.fontSize(12.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__miteePayDetail.get()));
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding(10);
      Column.backgroundColor(th.bannerBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("MiTEE 硬件指纹支付透明合规声明");
      Text.width("100%");
      Text.fontSize(12.5);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(ANCO_MITEE_PAY_COMPLIANCE_NOTE + "。");
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
    }, Text);
    Text.pop();
    Column.pop();
    Column.pop();

    /* ==================== Card 4: Local APK Sideload & Uninstall ==================== */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("四、本地 APK 安装与卸载");
      Text.width("100%");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("自动校验文件路径安全性与安装包完整性，安装完成后等待桌面同步图标");
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(th.textSecondary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.width("100%");
      Button.constraintSize({ minHeight: 38 });
      Button.padding({ left: 12, right: 12, top: 8, bottom: 8 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(19);
      Button.onClick(() => { this.pickApkAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("从文件管理选择本地 .apk 文件");
      Text.width("100%");
      Text.fontSize(13);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      /* IME-safe TextInput: NEVER read __apkInputPath.get() inside TextInput.create! */
      const th = getThemePalette(this.__darkMode.get());
      TextInput.create({
        placeholder: "/storage/Users/currentUser/Download/demo.apk"
      });
      TextInput.width("100%");
      TextInput.height(42);
      TextInput.fontSize(13);
      TextInput.fontColor(th.textPrimary);
      TextInput.placeholderColor(th.textMuted);
      TextInput.backgroundColor(th.surfaceBg);
      TextInput.borderRadius(INNER_RADIUS);
      TextInput.onChange((val: string) => {
        const s = String(val || "");
        this.__apkInputPath.set(s);
        this.__apkPreviewPath.set(s.length > 0 ? ("当前输入: " + s) : "尚未选择文件");
      });
    }, TextInput);
    /* Leaf component in .130 SP10 ArkUI: intentionally NO TextInput.pop() */

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__apkPreviewPath.get()));
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.width("100%");
      Button.constraintSize({ minHeight: 40 });
      Button.padding({ left: 12, right: 12, top: 8, bottom: 8 });
      Button.backgroundColor(th.accent);
      Button.borderRadius(20);
      Button.onClick(() => { this.installCurrentApkAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const busy = Boolean(this.__busy.get());
      Text.create(busy ? "正在校验与处理中..." : "校验并安装 APK (待宿主桌面核验)");
      Text.width("100%");
      Text.fontSize(13.5);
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
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__apkResultMsg.get()));
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(this.__isError.get() ? th.dangerText : th.successText);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Installed Android Apps + Manual Package Uninstall */
    renderDivider(this, getDark, 0, 0);
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.padding({ top: 6 });
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(String(this.__installedSummary.get()));
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(12.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.flexShrink(0);
      Button.constraintSize({ minWidth: 68, minHeight: 30 });
      Button.padding({ left: 10, right: 10, top: 4, bottom: 4 });
      Button.backgroundColor(th.neutralBtnBg);
      Button.borderRadius(15);
      Button.onClick(() => { this.refreshInstalledApksAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("刷新列表");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();
    Row.pop();

    this.renderInstalledRow(this.__installedFirstPkg, this.__installedFirstLabel);
    this.renderInstalledRow(this.__installedSecondPkg, this.__installedSecondLabel);
    this.renderInstalledRow(this.__installedThirdPkg, this.__installedThirdLabel);

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      /* IME-safe TextInput: NEVER read __uninstallInputPkg.get() inside TextInput.create! */
      const th = getThemePalette(this.__darkMode.get());
      TextInput.create({
        placeholder: "输入包名卸载 (如 com.example.app)"
      });
      TextInput.layoutWeight(1);
      TextInput.flexShrink(1);
      TextInput.height(40);
      TextInput.fontSize(12.5);
      TextInput.fontColor(th.textPrimary);
      TextInput.placeholderColor(th.textMuted);
      TextInput.backgroundColor(th.surfaceBg);
      TextInput.borderRadius(INNER_RADIUS);
      TextInput.onChange((val: string) => {
        this.__uninstallInputPkg.set(String(val || ""));
      });
    }, TextInput);
    /* Leaf component in .130 SP10 ArkUI: intentionally NO TextInput.pop() */

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.flexShrink(0);
      Button.constraintSize({ minWidth: 80, minHeight: 38 });
      Button.padding({ left: 10, right: 10, top: 6, bottom: 6 });
      Button.backgroundColor(th.dangerBg);
      Button.borderRadius(19);
      Button.onClick(() => {
        this.uninstallPackageAsync(String(this.__uninstallInputPkg.get() || ""));
      });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("卸载包名");
      Text.fontSize(12.5);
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

    /* ==================== Card 4: xbind_server Shared Dirs & Privacy/Security Honesty ==================== */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("五、双向互通目录与隐私安全说明");
      Text.width("100%");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    for (let i = 0; i < ANCO_SHARED_DIRS.length; ++i) {
      const dirItem = ANCO_SHARED_DIRS[i];
      this.observeComponentCreation2(() => {
        const th = getThemePalette(this.__darkMode.get());
        Column.create({ space: 4 });
        Column.width("100%");
        Column.padding(10);
        Column.backgroundColor(th.surfaceBg);
        Column.borderRadius(INNER_RADIUS);
        Column.alignItems(HorizontalAlign.Start);
      }, Column);

      this.observeComponentCreation2(() => {
        const th = getThemePalette(this.__darkMode.get());
        Text.create(dirItem.title);
        Text.width("100%");
        Text.fontSize(13);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.textPrimary);
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        const th = getThemePalette(this.__darkMode.get());
        Text.create(dirItem.hostPath);
        Text.width("100%");
        Text.fontSize(11.5);
        Text.fontColor(th.accent);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        const th = getThemePalette(this.__darkMode.get());
        Text.create(dirItem.desc);
        Text.width("100%");
        Text.fontSize(11.5);
        Text.fontColor(th.textSecondary);
      }, Text);
      Text.pop();
      Column.pop();
    }

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Button.createWithChild({ type: ButtonType.Normal });
      Button.width("100%");
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 12, right: 12, top: 7, bottom: 7 });
      Button.backgroundColor(th.pillSoftBg);
      Button.borderRadius(18);
      Button.onClick(() => { this.copySharedDir("/storage/Users/currentUser/Download"); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("复制下载互通目录路径");
      Text.width("100%");
      Text.fontSize(13);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      const cn = String(this.__copyNotice.get() || "");
      Text.create(cn);
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.successText);
      Text.visibility(cn.length > 0 ? Visibility.Visible : Visibility.None);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Explicit Honesty Disclosure Card */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Column.create({ space: 6 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor(th.bannerBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create("隐私与安全诚实说明");
      Text.width("100%");
      Text.fontSize(13.5);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(ANCO_PRIVACY_HONEST_NOTE + "。");
      Text.width("100%");
      Text.fontSize(12.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accentOrange);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(
        "1. 默认关闭且不常驻后台，未手动开启时不启动安卓后台进程；" +
        "2. 冻结与省电检测仅只读查看，不会修改系统电源锁；" +
        "3. 本地安装会自动校验文件安全与完整性，且禁止卸载系统核心应用。"
      );
      Text.width("100%");
      Text.fontSize(11.5);
      Text.fontColor(th.textSecondary);
    }, Text);
    Text.pop();
    Column.pop();
    Column.pop();

    Column.pop(); /* End Scroll Content Column */
    Scroll.pop();
    Column.pop(); /* End Root Column */
  }
}

registerNamedRoute(() => new AnCoPlanBPage(undefined, {}), "", {
  bundleName: "org.uniohos.device.services",
  moduleName: "entry",
  pagePath: "pages/AnCoPlanBPage",
  pageFullPath: "entry/src/main/ets/pages/AnCoPlanBPage",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
