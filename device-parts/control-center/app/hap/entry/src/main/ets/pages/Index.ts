/* SPDX-License-Identifier: Apache-2.0 */
import router from "@ohos:router";
import { getSafeTopVp, getSafeBottomVp, addSafeAreaListener, removeSafeAreaListener } from "../model/SafeAreaBus";
import { ControlBridge } from "../model/ControlBridge";
import type { ControlCenterState } from "../model/ControlBridge";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Column: any;
declare const Row: any;
declare const Scroll: any;
declare const Text: any;
declare const Button: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

const PERF_LABELS: string[] = ["省电续航", "日常均衡", "高帧游戏", "极客满血"];
const REFRESH_LABELS: string[] = ["1-120Hz 自适应", "全局 120Hz", "标准 60Hz"];
const GPU_LABELS: string[] = ["双擎自适应", "原生硬加速", "兼容稳态渲染"];
const EDGE_LABELS: string[] = ["关闭", "轻度防误触", "标准曲面防误触", "强效防误触"];
const LIMIT_VALS: number[] = [80, 85, 90, 95, 100];
const CAP_W_VALS: number[] = [30, 45, 67, 90];
const HAP_PRESET_NAMES: string[] = [
  "清脆标准", "机械段落", "温润水滴", "钟表棘轮", "静谧微振", "强劲竞技"
];
const HAP_PRESET_PARAMS: number[][] = [
  /* tap, kbd, ring, clabDms, f0TrimHz */
  [52, 46, 58, 60, 0],
  [60, 56, 62, 48, 3],
  [40, 36, 50, 78, -3],
  [56, 52, 60, 50, 2],
  [28, 24, 38, 65, -2],
  [64, 60, 64, 45, 4]
];
const HOTSPOT_LABELS: string[] = ["5GHz 高兼容", "6GHz 极速频段", "无线桥接中继"];
const PURITY_LABELS: string[] = [
  "系统诊断云上传静默",
  "广告追踪标识归零锁",
  "云端风险扫描静默",
  "应用安装云查验静默",
  "网址与输入法云同步静默",
  "开屏与竞价推荐净化"
];

export class Index extends ViewPU {
  private bridge: ControlBridge;
  private obsList: any[];
  private safeAreaListener: ((topVp: number, botVp: number) => void) | undefined = undefined;

  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __bannerNote: any;

  /* Group 1 */
  private __perfMode: any;
  private __refreshMode: any;
  private __gpuMode: any;
  private __aod5s: any;
  private __forceAodOff: any;
  private __dt2w: any;
  private __gameTouch: any;
  private __edgeLevel: any;

  /* Group 2 */
  private __chargeLimit: any;
  private __bypass80: any;
  private __ppsUnlock: any;
  private __powerCapW: any;
  private __nightGuard: any;
  private __reverse10w: any;
  private __battSummary: any;

  /* Group 3 */
  private __hapPreset: any;
  private __tapPct: any;
  private __kbdPct: any;
  private __ringPct: any;
  private __clabDms: any;
  private __f0TrimHz: any;
  private __vocal200: any;
  private __spatialAudio: any;
  private __usbDacBp: any;
  private __torchGear: any;
  private __torchMa: any;

  /* Group 4 */
  private __fpBlind: any;
  private __stealthOn: any;
  private __purityMask: any;
  private __hotspotBand: any;
  private __callerId: any;
  private __callRec: any;
  private __offlineNlp: any;
  private __esimWakeSeq: any;

  /* Group 5 */
  private __ancoFreeze: any;
  private __emergSwap: any;
  private __wirelessCast: any;
  private __usbEjectSeq: any;
  private __usbHdc: any;
  private __wirelessDebug: any;
  private __usbNcm: any;
  private __rebootTarget: any;

  constructor(parent: any, params: any, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, undefined, elmtId, extraInfo);
    this.bridge = new ControlBridge();
    this.obsList = [];

    const st = this.bridge.loadState();
    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__bannerNote = this.mkObs("桌面零独立图标 | 系统设置原生内嵌 | 零常驻后台守护");

    this.__perfMode = this.mkObs(st.perfMode);
    this.__refreshMode = this.mkObs(st.refreshMode);
    this.__gpuMode = this.mkObs(st.gpuMode);
    this.__aod5s = this.mkObs(st.aod5s);
    this.__forceAodOff = this.mkObs(st.forceAodOff);
    this.__dt2w = this.mkObs(st.dt2w);
    this.__gameTouch = this.mkObs(st.gameTouch);
    this.__edgeLevel = this.mkObs(st.edgeLevel);

    this.__chargeLimit = this.mkObs(st.chargeLimit);
    this.__bypass80 = this.mkObs(st.bypass80);
    this.__ppsUnlock = this.mkObs(st.ppsUnlock);
    this.__powerCapW = this.mkObs(st.powerCapW);
    this.__nightGuard = this.mkObs(st.nightGuard);
    this.__reverse10w = this.mkObs(st.reverse10w);
    this.__battSummary = this.mkObs(this.formatBattSummary(st));

    this.__hapPreset = this.mkObs(st.hapPreset);
    this.__tapPct = this.mkObs(st.tapPct);
    this.__kbdPct = this.mkObs(st.kbdPct);
    this.__ringPct = this.mkObs(st.ringPct);
    this.__clabDms = this.mkObs(st.clabDms);
    this.__f0TrimHz = this.mkObs(st.f0TrimHz);
    this.__vocal200 = this.mkObs(st.vocal200);
    this.__spatialAudio = this.mkObs(st.spatialAudio);
    this.__usbDacBp = this.mkObs(st.usbDacBp);
    this.__torchGear = this.mkObs(st.torchGear);
    this.__torchMa = this.mkObs(st.torchMa);

    this.__fpBlind = this.mkObs(st.fpBlind);
    this.__stealthOn = this.mkObs(st.stealthOn);
    this.__purityMask = this.mkObs(st.purityMask);
    this.__hotspotBand = this.mkObs(st.hotspotBand);
    this.__callerId = this.mkObs(st.callerId);
    this.__callRec = this.mkObs(st.callRec);
    this.__offlineNlp = this.mkObs(st.offlineNlp);
    this.__esimWakeSeq = this.mkObs(st.esimWakeSeq);

    this.__ancoFreeze = this.mkObs(st.ancoFreeze);
    this.__emergSwap = this.mkObs(st.emergSwap);
    this.__wirelessCast = this.mkObs(st.wirelessCast);
    this.__usbEjectSeq = this.mkObs(st.usbEjectSeq);
    this.__usbHdc = this.mkObs(st.usbHdc);
    this.__wirelessDebug = this.mkObs(st.wirelessDebug);
    this.__usbNcm = this.mkObs(st.usbNcm);
    this.__rebootTarget = this.mkObs(st.rebootTarget);

    this.safeAreaListener = (topVp: number, botVp: number) => {
      this.__safeTopVp.set(topVp);
      this.__safeBottomVp.set(botVp);
    };
    addSafeAreaListener(this.safeAreaListener);
    this.bridge.setFailClosedHook((err: string) => {
      this.__bannerNote.set("操作已拒绝 (Fail-Closed): " + err);
    });

    this.setInitiallyProvidedValue(params);
    this.finalizeConstruction();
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
    removeSafeAreaListener(this.safeAreaListener);
  }

  aboutToBeDeleted(): void {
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

  private snapshotFromObs(): ControlCenterState {
    const s = this.bridge.loadState();
    s.perfMode = this.__perfMode.get();
    s.refreshMode = this.__refreshMode.get();
    s.gpuMode = this.__gpuMode.get();
    s.aod5s = this.__aod5s.get();
    s.forceAodOff = this.__forceAodOff.get();
    s.dt2w = this.__dt2w.get();
    s.gameTouch = this.__gameTouch.get();
    s.edgeLevel = this.__edgeLevel.get();

    s.chargeLimit = this.__chargeLimit.get();
    s.bypass80 = this.__bypass80.get();
    s.ppsUnlock = this.__ppsUnlock.get();
    s.powerCapW = this.__powerCapW.get();
    s.nightGuard = this.__nightGuard.get();
    s.reverse10w = this.__reverse10w.get();

    s.hapPreset = this.__hapPreset.get();
    s.tapPct = this.__tapPct.get();
    s.kbdPct = this.__kbdPct.get();
    s.ringPct = this.__ringPct.get();
    s.clabDms = this.__clabDms.get();
    s.f0TrimHz = this.__f0TrimHz.get();
    s.vocal200 = this.__vocal200.get();
    s.spatialAudio = this.__spatialAudio.get();
    s.usbDacBp = this.__usbDacBp.get();
    s.torchGear = this.__torchGear.get();

    s.fpBlind = this.__fpBlind.get();
    s.stealthOn = this.__stealthOn.get();
    s.purityMask = this.__purityMask.get();
    s.hotspotBand = this.__hotspotBand.get();
    s.callerId = this.__callerId.get();
    s.callRec = this.__callRec.get();
    s.offlineNlp = this.__offlineNlp.get();

    s.ancoFreeze = this.__ancoFreeze.get();
    s.emergSwap = this.__emergSwap.get();
    s.wirelessCast = this.__wirelessCast.get();
    s.usbHdc = this.__usbHdc.get();
    s.wirelessDebug = this.__wirelessDebug.get();
    s.usbNcm = this.__usbNcm.get();
    return s;
  }

  private formatBattSummary(st: ControlCenterState): string {
    const socText = st.guardOnline ? (String(st.battPct) + "%") : "待读取";
    const tempText = st.guardOnline ? ((st.battTempDeciC / 10.0).toFixed(1) + " C") : "--";
    let modeText = "100% 充满模式";
    if (!st.guardOnline) {
      modeText = "守护未连通 (目标 " + String(st.chargeLimit) + "%)";
    } else if (st.bypassActiveLive) {
      modeText = String(st.chargeLimit) + "% 旁路停充生效中 (" + st.smartChgHex + ")";
    } else if (st.bypassArmedLive) {
      modeText = String(st.chargeLimit) + "% 旁路护机已布防 (" + st.smartChgHex + ")";
    }
    return "实时电量 " + socText + " | " + modeText + " | 温度 " + tempText + " | 健康度 " + String(st.battHealthPct) + "%";
  }

  private refreshFromNative(note: string): void {
    const st = this.bridge.loadState();
    this.__perfMode.set(st.perfMode);
    this.__refreshMode.set(st.refreshMode);
    this.__gpuMode.set(st.gpuMode);
    this.__aod5s.set(st.aod5s);
    this.__forceAodOff.set(st.forceAodOff);
    this.__dt2w.set(st.dt2w);
    this.__gameTouch.set(st.gameTouch);
    this.__edgeLevel.set(st.edgeLevel);

    this.__chargeLimit.set(st.chargeLimit);
    this.__bypass80.set(st.bypass80);
    this.__ppsUnlock.set(st.ppsUnlock);
    this.__powerCapW.set(st.powerCapW);
    this.__nightGuard.set(st.nightGuard);
    this.__reverse10w.set(st.reverse10w);
    this.__battSummary.set(this.formatBattSummary(st));

    this.__hapPreset.set(st.hapPreset);
    this.__tapPct.set(st.tapPct);
    this.__kbdPct.set(st.kbdPct);
    this.__ringPct.set(st.ringPct);
    this.__clabDms.set(st.clabDms);
    this.__f0TrimHz.set(st.f0TrimHz);
    this.__vocal200.set(st.vocal200);
    this.__spatialAudio.set(st.spatialAudio);
    this.__usbDacBp.set(st.usbDacBp);
    this.__torchGear.set(st.torchGear);
    this.__torchMa.set(st.torchMa);

    this.__fpBlind.set(st.fpBlind);
    this.__stealthOn.set(st.stealthOn);
    this.__purityMask.set(st.purityMask);
    this.__hotspotBand.set(st.hotspotBand);
    this.__callerId.set(st.callerId);
    this.__callRec.set(st.callRec);
    this.__offlineNlp.set(st.offlineNlp);
    this.__esimWakeSeq.set(st.esimWakeSeq);

    this.__ancoFreeze.set(st.ancoFreeze);
    this.__emergSwap.set(st.emergSwap);
    this.__wirelessCast.set(st.wirelessCast);
    this.__usbEjectSeq.set(st.usbEjectSeq);
    this.__usbHdc.set(st.usbHdc);
    this.__wirelessDebug.set(st.wirelessDebug);
    this.__usbNcm.set(st.usbNcm);
    this.__rebootTarget.set(st.rebootTarget);
    this.__bannerNote.set(note);
  }

  private renderSectionHeader(title: string, desc: string): void {
    this.observeComponentCreation2(() => {
      Column.create({ space: 4 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create(title);
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#182431");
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

  private renderToggleRow(label: string, enabled: boolean, onTap: () => void): void {
    this.observeComponentCreation2(() => {
      Row.create();
      Row.width("100%");
      Row.padding({ top: 5, bottom: 5 });
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      Text.create(label);
      Text.fontSize(14);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel(enabled ? "已开启" : "已关闭");
      Button.height(32);
      Button.padding({ left: 14, right: 14 });
      Button.fontSize(12);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor(enabled ? "#0A59F7" : "#8B95A5");
      Button.borderRadius(16);
      Button.onClick(onTap);
    }, Button);
    Button.pop();

    Row.pop();
  }

  private renderStepperRow(label: string, valText: string, onDec: () => void, onInc: () => void): void {
    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
      Row.padding({ top: 4, bottom: 4 });
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      Text.create(label + ": " + valText);
      Text.fontSize(13);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
    }, Row);

    this.observeComponentCreation2(() => {
      Button.createWithLabel("-");
      Button.width(34);
      Button.height(30);
      Button.fontSize(14);
      Button.fontColor("#182431");
      Button.backgroundColor("#E6F0FF");
      Button.borderRadius(15);
      Button.onClick(onDec);
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel("+");
      Button.width(34);
      Button.height(30);
      Button.fontSize(14);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor("#0A59F7");
      Button.borderRadius(15);
      Button.onClick(onInc);
    }, Button);
    Button.pop();

    Row.pop();
    Row.pop();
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
        bottom: this.__safeBottomVp.get() + 24
      });
    }, Column);

    /* Top Header Card */
    this.observeComponentCreation2(() => {
      Column.create({ space: 6 });
      Column.width("100%");
      Column.padding(18);
      Column.backgroundColor("#EAF2FF");
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("玄戒高级设置");
      Text.fontSize(22);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create(this.__bannerNote.get());
      Text.fontSize(12);
      Text.fontColor("#0A59F7");
    }, Text);
    Text.pop();
    Column.pop();

    /* ==================== Priority Entry: Problem Feedback & Sanitized Logs ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.renderSectionHeader(
      "问题反馈与日志",
      "精简场景包 / 复现录制包 / 全量日志包 (纯本地强制脱敏 | 零联网上报 | 极简群反馈模板)"
    );
    this.observeComponentCreation2(() => {
      Button.createWithLabel("进入问题反馈与日志");
      Button.width("100%");
      Button.height(40);
      Button.fontSize(14);
      Button.fontWeight(FontWeight.Medium);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor("#0A59F7");
      Button.borderRadius(20);
      Button.onClick(() => {
        try {
          router.pushUrl({ url: "pages/FeedbackLogPage" });
        } catch (_e) {
          this.__bannerNote.set("页面跳转失败，请通过系统设置子项「问题反馈与日志」直接进入");
        }
      });
    }, Button);
    Button.pop();
    Column.pop();

    /* ==================== Group 1: Performance, Display, Touch & AOD ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
    }, Column);
    const wallStr = this.__perfMode.get() >= 3 ? "47.0C 极客温控上限"
      : (this.__perfMode.get() === 2 ? "44.5C 游戏温控联动旁路" : "40.5C 日常清凉温控墙");
    this.renderSectionHeader(
      "一、性能调度、显示光感与触控体感",
      PERF_LABELS[this.__perfMode.get()] + " (" + wallStr + ") | " + REFRESH_LABELS[this.__refreshMode.get()]
    );

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);
    for (let pm = 0; pm < 4; ++pm) {
      const idx = pm;
      this.observeComponentCreation2(() => {
        Button.createWithLabel(PERF_LABELS[idx]);
        Button.layoutWeight(1);
        Button.height(34);
        Button.fontSize(12);
        Button.fontColor(this.__perfMode.get() === idx ? "#FFFFFF" : "#182431");
        Button.backgroundColor(this.__perfMode.get() === idx ? "#0A59F7" : "#E6F0FF");
        Button.borderRadius(17);
        Button.onClick(() => {
          const s = this.snapshotFromObs();
          s.perfMode = idx;
          if (this.bridge.saveGroup1(s)) this.refreshFromNative("已切换性能温控挡位: " + PERF_LABELS[idx]);
        });
      }, Button);
      Button.pop();
    }
    Row.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);
    for (let rm = 0; rm < 3; ++rm) {
      const ridx = rm;
      this.observeComponentCreation2(() => {
        Button.createWithLabel(REFRESH_LABELS[ridx]);
        Button.layoutWeight(1);
        Button.height(34);
        Button.fontSize(12);
        Button.fontColor(this.__refreshMode.get() === ridx ? "#FFFFFF" : "#182431");
        Button.backgroundColor(this.__refreshMode.get() === ridx ? "#0A59F7" : "#F3F6FA");
        Button.borderRadius(17);
        Button.onClick(() => {
          const s = this.snapshotFromObs();
          s.refreshMode = ridx;
          if (this.bridge.saveGroup1(s)) this.refreshFromNative("已切换刷新率策略: " + REFRESH_LABELS[ridx]);
        });
      }, Button);
      Button.pop();
    }
    Row.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);
    for (let gm = 0; gm < 3; ++gm) {
      const gidx = gm;
      this.observeComponentCreation2(() => {
        Button.createWithLabel(GPU_LABELS[gidx]);
        Button.layoutWeight(1);
        Button.height(34);
        Button.fontSize(12);
        Button.fontColor(this.__gpuMode.get() === gidx ? "#FFFFFF" : "#182431");
        Button.backgroundColor(this.__gpuMode.get() === gidx ? "#00A870" : "#F3F6FA");
        Button.borderRadius(17);
        Button.onClick(() => {
          const s = this.snapshotFromObs();
          s.gpuMode = gidx;
          if (this.bridge.saveGroup1(s)) this.refreshFromNative("图形渲染引擎已设为: " + GPU_LABELS[gidx]);
        });
      }, Button);
      Button.pop();
    }
    Row.pop();

    this.renderToggleRow("息屏轻触 5 秒超低功耗微亮显", this.__aod5s.get(), () => {
      const s = this.snapshotFromObs();
      s.aod5s = !s.aod5s;
      if (this.bridge.saveGroup1(s)) this.refreshFromNative("已更新息屏轻触 5 秒微亮显设置");
    });
    this.renderToggleRow("压测护屏强制锁定全黑息屏", this.__forceAodOff.get(), () => {
      const s = this.snapshotFromObs();
      s.forceAodOff = !s.forceAodOff;
      if (this.bridge.saveGroup1(s)) this.refreshFromNative("已更新强制全黑护屏锁状态");
    });
    this.renderToggleRow("息屏双击唤醒与锁屏空白双击息屏", this.__dt2w.get(), () => {
      const s = this.snapshotFromObs();
      s.dt2w = !s.dt2w;
      if (this.bridge.saveGroup1(s)) this.refreshFromNative("已更新双击亮息屏分工设置");
    });
    this.renderToggleRow("游戏超感触控高采样率与快充抗噪", this.__gameTouch.get(), () => {
      const s = this.snapshotFromObs();
      s.gameTouch = !s.gameTouch;
      if (this.bridge.saveGroup1(s)) this.refreshFromNative("已更新超感触控采样与抗噪配置");
    });
    this.renderStepperRow(
      "双曲屏边缘防误触挡位",
      EDGE_LABELS[this.__edgeLevel.get()],
      () => {
        const s = this.snapshotFromObs();
        s.edgeLevel = s.edgeLevel > 0 ? (s.edgeLevel - 1) : 0;
        if (this.bridge.saveGroup1(s)) this.refreshFromNative("已调低边缘防误触宽度");
      },
      () => {
        const s = this.snapshotFromObs();
        s.edgeLevel = s.edgeLevel < 3 ? (s.edgeLevel + 1) : 3;
        if (this.bridge.saveGroup1(s)) this.refreshFromNative("已调高边缘防误触宽度");
      }
    );
    Column.pop();

    /* ==================== Group 2: Charging, PPS & Bypass ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
    }, Column);
    this.renderSectionHeader("二、满血快充、智能旁路供电与电池健康", this.__battSummary.get());

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);
    for (let li = 0; li < LIMIT_VALS.length; ++li) {
      const lv = LIMIT_VALS[li];
      this.observeComponentCreation2(() => {
        Button.createWithLabel("上限" + String(lv) + "%");
        Button.layoutWeight(1);
        Button.height(34);
        Button.fontSize(12);
        Button.fontColor(this.__chargeLimit.get() === lv ? "#FFFFFF" : "#182431");
        Button.backgroundColor(this.__chargeLimit.get() === lv ? "#0A59F7" : "#F3F6FA");
        Button.borderRadius(17);
        Button.onClick(() => {
          const s = this.snapshotFromObs();
          s.chargeLimit = lv;
          s.bypass80 = (lv < 100);
          if (this.bridge.saveGroup2(s)) this.refreshFromNative("充电上限已设为 " + String(lv) + "%");
        });
      }, Button);
      Button.pop();
    }
    Row.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);
    for (let wi = 0; wi < CAP_W_VALS.length; ++wi) {
      const wv = CAP_W_VALS[wi];
      this.observeComponentCreation2(() => {
        Button.createWithLabel(String(wv) + "W 功率挡");
        Button.layoutWeight(1);
        Button.height(34);
        Button.fontSize(12);
        Button.fontColor(this.__powerCapW.get() === wv ? "#FFFFFF" : "#182431");
        Button.backgroundColor(this.__powerCapW.get() === wv ? "#00A870" : "#E6F0FF");
        Button.borderRadius(17);
        Button.onClick(() => {
          const s = this.snapshotFromObs();
          s.powerCapW = wv;
          if (this.bridge.saveGroup2(s)) this.refreshFromNative("快充功率上限已设为 " + String(wv) + "W");
        });
      }, Button);
      Button.pop();
    }
    Row.pop();

    this.renderToggleRow("公版 PPS 高功率电荷泵解锁与满容量释放", this.__ppsUnlock.get(), () => {
      const s = this.snapshotFromObs();
      s.ppsUnlock = !s.ppsUnlock;
      if (this.bridge.saveGroup2(s)) this.refreshFromNative("已更新公版 PPS 快充与容量释放策略");
    });
    this.renderToggleRow("达上限及重载游戏自动零电流旁路直供", this.__bypass80.get(), () => {
      const s = this.snapshotFromObs();
      s.bypass80 = !s.bypass80;
      if (this.bridge.saveGroup2(s)) this.refreshFromNative("已更新旁路直供护航开关");
    });
    this.renderToggleRow("夜间智能温控慢充保护", this.__nightGuard.get(), () => {
      const s = this.snapshotFromObs();
      s.nightGuard = !s.nightGuard;
      if (this.bridge.saveGroup2(s)) this.refreshFromNative("已更新夜间智能温控设置");
    });
    this.renderToggleRow("10W 反向应急供电输出", this.__reverse10w.get(), () => {
      const s = this.snapshotFromObs();
      s.reverse10w = !s.reverse10w;
      if (this.bridge.saveGroup2(s)) this.refreshFromNative("已更新 10W 反向应急供电状态");
    });
    Column.pop();

    /* ==================== Group 3: Haptics Studio, Audio & Torch ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
    }, Column);
    const clabMsStr = (this.__clabDms.get() / 10.0).toFixed(1);
    this.renderSectionHeader(
      "三、触感工坊、双扬声学与五挡补光灯",
      "预设: " + HAP_PRESET_NAMES[this.__hapPreset.get()] + " | 急停阻尼 " + clabMsStr + "ms | 补光 " + String(this.__torchMa.get()) + "mA"
    );

    for (let rowIdx = 0; rowIdx < 2; ++rowIdx) {
      this.observeComponentCreation2(() => {
        Row.create({ space: 6 });
        Row.width("100%");
      }, Row);
      for (let colIdx = 0; colIdx < 3; ++colIdx) {
        const pidx = rowIdx * 3 + colIdx;
        this.observeComponentCreation2(() => {
          Button.createWithLabel(HAP_PRESET_NAMES[pidx]);
          Button.layoutWeight(1);
          Button.height(34);
          Button.fontSize(12);
          Button.fontColor(this.__hapPreset.get() === pidx ? "#FFFFFF" : "#182431");
          Button.backgroundColor(this.__hapPreset.get() === pidx ? "#0A59F7" : "#E6F0FF");
          Button.borderRadius(17);
          Button.onClick(() => {
            const s = this.snapshotFromObs();
            const pr = HAP_PRESET_PARAMS[pidx];
            s.hapPreset = pidx;
            s.tapPct = pr[0];
            s.kbdPct = pr[1];
            s.ringPct = pr[2];
            s.clabDms = pr[3];
            s.f0TrimHz = pr[4];
            if (this.bridge.saveGroup3(s)) {
              this.refreshFromNative("已应用触感工坊预设: " + HAP_PRESET_NAMES[pidx]);
            }
          });
        }, Button);
        Button.pop();
      }
      Row.pop();
    }

    this.renderStepperRow(
      "旋钮1 点按振感强度 (安全上限 64%)",
      String(this.__tapPct.get()) + "%",
      () => {
        const s = this.snapshotFromObs();
        s.tapPct = s.tapPct >= 4 ? (s.tapPct - 4) : 0;
        if (this.bridge.saveGroup3(s)) this.refreshFromNative("已微调点按振感强度");
      },
      () => {
        const s = this.snapshotFromObs();
        s.tapPct = s.tapPct <= 60 ? (s.tapPct + 4) : 64;
        if (this.bridge.saveGroup3(s)) this.refreshFromNative("已微调点按振感强度");
      }
    );
    this.renderStepperRow(
      "旋钮2 键盘打字段落感 (安全上限 64%)",
      String(this.__kbdPct.get()) + "%",
      () => {
        const s = this.snapshotFromObs();
        s.kbdPct = s.kbdPct >= 4 ? (s.kbdPct - 4) : 0;
        if (this.bridge.saveGroup3(s)) this.refreshFromNative("已微调键盘振感强度");
      },
      () => {
        const s = this.snapshotFromObs();
        s.kbdPct = s.kbdPct <= 60 ? (s.kbdPct + 4) : 64;
        if (this.bridge.saveGroup3(s)) this.refreshFromNative("已微调键盘振感强度");
      }
    );
    this.renderStepperRow(
      "旋钮3 闭环急停收敛时间 (护机下限 4.5ms)",
      (this.__clabDms.get() / 10.0).toFixed(1) + " ms",
      () => {
        const s = this.snapshotFromObs();
        s.clabDms = s.clabDms >= 50 ? (s.clabDms - 5) : 45;
        if (this.bridge.saveGroup3(s)) this.refreshFromNative("已收紧闭环急停阻尼时间");
      },
      () => {
        const s = this.snapshotFromObs();
        s.clabDms = s.clabDms <= 115 ? (s.clabDms + 5) : 120;
        if (this.bridge.saveGroup3(s)) this.refreshFromNative("已放缓闭环余振衰减时间");
      }
    );
    this.renderStepperRow(
      "旋钮4 谐振频率偏好微调",
      (this.__f0TrimHz.get() >= 0 ? "+" : "") + String(this.__f0TrimHz.get()) + " Hz",
      () => {
        const s = this.snapshotFromObs();
        s.f0TrimHz = s.f0TrimHz > -8 ? (s.f0TrimHz - 1) : -8;
        if (this.bridge.saveGroup3(s)) this.refreshFromNative("已向低频醇厚方向微调");
      },
      () => {
        const s = this.snapshotFromObs();
        s.f0TrimHz = s.f0TrimHz < 8 ? (s.f0TrimHz + 1) : 8;
        if (this.bridge.saveGroup3(s)) this.refreshFromNative("已向高频清脆方向微调");
      }
    );

    this.renderToggleRow("对称双扬声器 200% 大音量人声增强", this.__vocal200.get(), () => {
      const s = this.snapshotFromObs();
      s.vocal200 = !s.vocal200;
      if (this.bridge.saveGroup3(s)) this.refreshFromNative("已更新双扬声器 200% 人声增强");
    });
    this.renderToggleRow("全景空间环绕音效", this.__spatialAudio.get(), () => {
      const s = this.snapshotFromObs();
      s.spatialAudio = !s.spatialAudio;
      if (this.bridge.saveGroup3(s)) this.refreshFromNative("已更新全景空间环绕音效");
    });
    this.renderToggleRow("外接声卡原生采样率无损独占直通", this.__usbDacBp.get(), () => {
      const s = this.snapshotFromObs();
      s.usbDacBp = !s.usbDacBp;
      if (this.bridge.saveGroup3(s)) this.refreshFromNative("已更新外接声卡无损独占直通");
    });

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);
    for (let tg = 0; tg <= 5; ++tg) {
      const g = tg;
      this.observeComponentCreation2(() => {
        Button.createWithLabel(g === 0 ? "关灯" : (String(g) + "挡"));
        Button.layoutWeight(1);
        Button.height(34);
        Button.fontSize(12);
        Button.fontColor(this.__torchGear.get() === g ? "#FFFFFF" : "#182431");
        Button.backgroundColor(this.__torchGear.get() === g ? "#00A870" : "#F3F6FA");
        Button.borderRadius(17);
        Button.onClick(() => {
          const s = this.snapshotFromObs();
          s.torchGear = g;
          if (this.bridge.saveGroup3(s)) this.refreshFromNative("补光灯已设为 " + String(g) + " 挡");
        });
      }, Button);
      Button.pop();
    }
    Row.pop();
    Column.pop();

    /* ==================== Group 4: Ultrasonic FP, Purity & Comms ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
    }, Column);
    this.renderSectionHeader(
      "四、超声波指纹、零广告净化与全网通信",
      "6 项隐私与去广告净化出厂默认全开 | 热点频段: " + HOTSPOT_LABELS[this.__hotspotBand.get()]
    );

    this.renderToggleRow("3D 超声波息屏极速盲解 (低电自动转亮屏省电)", this.__fpBlind.get(), () => {
      const s = this.snapshotFromObs();
      s.fpBlind = !s.fpBlind;
      if (this.bridge.saveGroup4(s, false)) this.refreshFromNative("已更新超声波指纹盲解策略");
    });
    this.renderToggleRow("金融与政务运行环境无痕加固", this.__stealthOn.get(), () => {
      const s = this.snapshotFromObs();
      s.stealthOn = !s.stealthOn;
      if (this.bridge.saveGroup4(s, false)) this.refreshFromNative("已更新运行环境无痕加固策略");
    });

    for (let pi = 0; pi < 6; ++pi) {
      const bit = 1 << pi;
      const isOn = (this.__purityMask.get() & bit) !== 0;
      const labelTxt = PURITY_LABELS[pi];
      this.renderToggleRow(labelTxt, isOn, () => {
        const s = this.snapshotFromObs();
        s.purityMask = (s.purityMask ^ bit) & 63;
        if (this.bridge.saveGroup4(s, false)) {
          this.refreshFromNative("已更新纯净规则: " + labelTxt);
        }
      });
    }

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);
    for (let hb = 0; hb < 3; ++hb) {
      const hidx = hb;
      this.observeComponentCreation2(() => {
        Button.createWithLabel(HOTSPOT_LABELS[hidx]);
        Button.layoutWeight(1);
        Button.height(34);
        Button.fontSize(12);
        Button.fontColor(this.__hotspotBand.get() === hidx ? "#FFFFFF" : "#182431");
        Button.backgroundColor(this.__hotspotBand.get() === hidx ? "#0A59F7" : "#F3F6FA");
        Button.borderRadius(17);
        Button.onClick(() => {
          const s = this.snapshotFromObs();
          s.hotspotBand = hidx;
          if (this.bridge.saveGroup4(s, false)) {
            this.refreshFromNative("个人热点频段已设为: " + HOTSPOT_LABELS[hidx]);
          }
        });
      }, Button);
      Button.pop();
    }
    Row.pop();

    this.renderToggleRow("离线来电归属地与黄页防骚扰识别", this.__callerId.get(), () => {
      const s = this.snapshotFromObs();
      s.callerId = !s.callerId;
      if (this.bridge.saveGroup4(s, false)) this.refreshFromNative("已更新离线来电归属地识别");
    });
    this.renderToggleRow("硬件级双向无提示音通话内录就绪", this.__callRec.get(), () => {
      const s = this.snapshotFromObs();
      s.callRec = !s.callRec;
      if (this.bridge.saveGroup4(s, false)) this.refreshFromNative("已更新双向无提示音通话内录开关");
    });
    this.renderToggleRow("气压海拔融合离线快速辅助定位", this.__offlineNlp.get(), () => {
      const s = this.snapshotFromObs();
      s.offlineNlp = !s.offlineNlp;
      if (this.bridge.saveGroup4(s, false)) this.refreshFromNative("已更新离线快速辅助定位开关");
    });

    this.observeComponentCreation2(() => {
      Button.createWithLabel("按需唤醒数字移动卡写号管理 (空闲 60 秒自动退出 #" + String(this.__esimWakeSeq.get()) + ")");
      Button.width("100%");
      Button.height(36);
      Button.fontSize(12);
      Button.fontColor("#0A59F7");
      Button.backgroundColor("#E6F0FF");
      Button.borderRadius(18);
      Button.onClick(() => {
        const s = this.snapshotFromObs();
        if (this.bridge.saveGroup4(s, true)) {
          this.refreshFromNative("已按需唤醒数字移动卡管理通道");
        }
      });
    }, Button);
    Button.pop();
    Column.pop();

    /* ==================== Group 5: Keepalive, Storage & Smooth Reboot ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
    }, Column);
    this.renderSectionHeader(
      "五、大内存零磨损保活、外置存储与恢复引导",
      "下次引导状态: " + (this.__rebootTarget.get() === 0 ? "正常进入鸿蒙主系统" : ("一次性恢复引导 #" + String(this.__rebootTarget.get())))
    );

    this.renderToggleRow("卓易兼容应用退后台自动冻结省电 (闹钟提醒豁免)", this.__ancoFreeze.get(), () => {
      const s = this.snapshotFromObs();
      s.ancoFreeze = !s.ancoFreeze;
      if (this.bridge.saveGroup5(s, false)) this.refreshFromNative("已更新兼容应用后台自动冻结策略");
    });
    this.renderToggleRow("紧急防内存溢出闪存交换兜底 (默认关闭保零磨损)", this.__emergSwap.get(), () => {
      const s = this.snapshotFromObs();
      s.emergSwap = !s.emergSwap;
      if (this.bridge.saveGroup5(s, false)) this.refreshFromNative("已更新紧急闪存交换兜底开关");
    });
    this.renderToggleRow("无线投屏协同发现", this.__wirelessCast.get(), () => {
      const s = this.snapshotFromObs();
      s.wirelessCast = !s.wirelessCast;
      if (this.bridge.saveGroup5(s, false)) this.refreshFromNative("已更新无线投屏状态");
    });
    this.renderToggleRow("USB 免驱有线网络共享", this.__usbNcm.get(), () => {
      const s = this.snapshotFromObs();
      s.usbNcm = !s.usbNcm;
      if (this.bridge.saveGroup5(s, false)) this.refreshFromNative("已更新免驱有线网络共享设置");
    });
    this.renderToggleRow("USB 有线调试连接", this.__usbHdc.get(), () => {
      const s = this.snapshotFromObs();
      s.usbHdc = !s.usbHdc;
      if (this.bridge.saveGroup5(s, false)) this.refreshFromNative("已更新有线调试连接设置");
    });
    this.renderToggleRow("局域网无线调试通道", this.__wirelessDebug.get(), () => {
      const s = this.snapshotFromObs();
      s.wirelessDebug = !s.wirelessDebug;
      if (this.bridge.saveGroup5(s, false)) this.refreshFromNative("已更新无线调试通道设置");
    });

    this.observeComponentCreation2(() => {
      Button.createWithLabel("安全弹出外置高速移动固态硬盘 (已执行 " + String(this.__usbEjectSeq.get()) + " 次)");
      Button.width("100%");
      Button.height(38);
      Button.fontSize(13);
      Button.fontColor("#0A59F7");
      Button.backgroundColor("#E6F0FF");
      Button.borderRadius(19);
      Button.onClick(() => {
        const s = this.snapshotFromObs();
        if (this.bridge.saveGroup5(s, true)) {
          this.refreshFromNative("已发出缓存落盘与外置存储安全卸载通知");
        }
      });
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 10 });
      Row.width("100%");
    }, Row);

    this.observeComponentCreation2(() => {
      Button.createWithLabel("重启至鸿蒙恢复中心");
      Button.layoutWeight(1);
      Button.height(40);
      Button.fontSize(13);
      Button.fontWeight(FontWeight.Medium);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor("#0A59F7");
      Button.borderRadius(20);
      Button.onClick(() => {
        if (this.bridge.armRebootTarget(1, "")) {
          this.refreshFromNative("已写入一次性恢复中心指令，重启后生效");
        } else {
          this.__bannerNote.set("拒绝写入重启指令: " + (this.bridge.getLastError() || "需特权代理 (Fail-Closed)"));
        }
      });
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel("重启至高速刷写模式");
      Button.layoutWeight(1);
      Button.height(40);
      Button.fontSize(13);
      Button.fontWeight(FontWeight.Medium);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor("#D96B16");
      Button.borderRadius(20);
      Button.onClick(() => {
        if (this.bridge.armRebootTarget(2, "")) {
          this.refreshFromNative("已写入一次性高速刷写指令，重启后生效");
        } else {
          this.__bannerNote.set("拒绝写入刷写指令: " + (this.bridge.getLastError() || "需特权代理 (Fail-Closed)"));
        }
      });
    }, Button);
    Button.pop();

    Row.pop();
    Column.pop();

    Column.pop(); /* End Scroll Content Column */
    Scroll.pop();
    Column.pop(); /* End Root Column */
  }
}

registerNamedRoute(() => new Index(undefined, {}), "", {
  bundleName: "com.dijun.control",
  moduleName: "entry",
  pagePath: "pages/Index",
  pageFullPath: "entry/src/main/ets/pages/Index",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
