/* SPDX-License-Identifier: Apache-2.0
 * Index.ts - Native HarmonyOS 7.0 6-section Device Services UI (org.uniohos.device.services).
 *
 * Strictly zero 0-consumer shell switches, zero desktop launcher icon,
 * zero 200% speaker distortion toggle, zero GPU engine user toggle,
 * zero manual game touch / fast-charge anti-noise / stress black-screen lock,
 * zero donor-duplicate switches.
 */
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
import type { ThemePalette } from "../model/SafeAreaBus";
import {
  getActiveSection,
  navigateToSection,
  handleSectionBack,
  addSectionListener,
  removeSectionListener
} from "../model/SectionBus";
import type { SettingsSectionId } from "../model/SectionBus";
import {
  ControlBridge,
  dax3UiToDsp,
  AH_FIELD_HAPTICS,
  AH_FIELD_AUDIO,
  PRIV_FIELD_PURITY,
  PRIV_FIELD_NLP
} from "../model/ControlBridge";
import type { ControlCenterState } from "../model/ControlBridge";
import {
  formatGmsModeLabel,
  formatFreezerStateLabel,
  formatFusionRunningStatusLabel
} from "../model/AnCoBridge";
import type { AnCoCombinedStatus } from "../model/AnCoBridge";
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
  renderToggleRow,
  renderNavRow,
  renderSliderRow
} from "../model/NativeUiKit";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Column: any;
declare const Row: any;
declare const Scroll: any;
declare const Text: any;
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

const EDGE_LABELS: string[] = ["关闭", "轻度防误触", "标准曲面防误触", "强效防误触"];
const CAP_W_VALS: number[] = [30, 45, 67, 90];
const SPATIAL_DAP_LABELS: string[] = ["关闭", "动态", "影院", "音乐", "语音"];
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

interface PurityItemMeta {
  title: string;
  subtitle?: string;
}

const PURITY_ITEMS: PurityItemMeta[] = [
  { title: "系统诊断数据上传拦截" },
  { title: "广告追踪标识归零", subtitle: "关闭个性化广告标识符" },
  { title: "云端风险扫描静默" },
  { title: "应用安装云端查验静默" },
  { title: "网址与输入法云同步静默" },
  { title: "开屏与竞价广告拦截" }
];

interface SectionMeta {
  id: SettingsSectionId;
  title: string;
  subtitle: string;
  symbolId: number;
  getIconBg: (th: ThemePalette) => string;
  getIconFg: (th: ThemePalette) => string;
}

const SECTION_METAS: SectionMeta[] = [
  {
    id: "battery",
    title: "快充与旁路供电",
    subtitle: "充电上限、日常与游戏独立旁路供电、功率限制与 10W 无线反充",
    symbolId: SYS_SYMBOL.bolt_fill,
    getIconBg: (th) => th.iconGreenBg,
    getIconFg: (th) => th.iconGreenFg
  },
  {
    id: "audio_haptics",
    title: "音频与触感增强",
    subtitle: "USB 音频无损直通、空间音效全景声、空间音频与马达进阶调节",
    symbolId: SYS_SYMBOL.speaker_wave_3_fill,
    getIconBg: (th) => th.iconPurpleBg,
    getIconFg: (th) => th.iconPurpleFg
  },
  {
    id: "touch_assist",
    title: "边缘防误触与触控",
    subtitle: "4 档边缘防误触、湿手触控与手套模式 (已同步至关怀和无障碍)",
    symbolId: SYS_SYMBOL.hand_point_up_tap_fill,
    getIconBg: (th) => th.iconTealBg,
    getIconFg: (th) => th.iconTealFg
  },
  {
    id: "privacy_purify",
    title: "隐私净化",
    subtitle: "6 项隐私与广告拦截开关及纯离线定位模式",
    symbolId: SYS_SYMBOL.lock_shield_fill,
    getIconBg: (th) => th.iconBlueBg,
    getIconFg: (th) => th.iconBlueFg
  },
  {
    id: "android_compat",
    title: "安卓兼容环境",
    subtitle: "安卓方案运行状态、服务覆层与硬件加速",
    symbolId: SYS_SYMBOL.square_grid_2x2,
    getIconBg: (th) => th.iconIndigoBg,
    getIconFg: (th) => th.iconIndigoFg
  },
  {
    id: "system_tools",
    title: "系统工具与高级重启",
    subtitle: "高级电源菜单、手电筒调光、脱敏日志与游戏触控状态",
    symbolId: SYS_SYMBOL.wrench_and_screwdriver,
    getIconBg: (th) => th.iconOrangeBg,
    getIconFg: (th) => th.iconOrangeFg
  }
];

function sectionTitleOf(sec: SettingsSectionId): string {
  for (let i = 0; i < SECTION_METAS.length; ++i) {
    if (SECTION_METAS[i].id === sec) return SECTION_METAS[i].title;
  }
  return "设备增强服务";
}

function powerCapToIndex(watt: number): number {
  let best = 0;
  let bestDiff = Math.abs(CAP_W_VALS[0] - watt);
  for (let i = 1; i < CAP_W_VALS.length; ++i) {
    const d = Math.abs(CAP_W_VALS[i] - watt);
    if (d < bestDiff) {
      bestDiff = d;
      best = i;
    }
  }
  return best;
}

export class Index extends ViewPU {
  private bridge: ControlBridge;
  private obsList: any[];
  private disposed: boolean = false;
  private ancoStatusSeq: number = 0;
  private safeAreaListener: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private hostEmbeddedListener: ((embedded: boolean) => void) | undefined = undefined;
  private darkModeListener: ((dark: boolean) => void) | undefined = undefined;
  private sectionListener: ((sec: SettingsSectionId) => void) | undefined = undefined;

  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __hostEmbedded: any;
  private __darkMode: any;
  private __activeSection: any;
  private __bannerNote: any;
  private __bannerIsError: any;

  /* Live drag preview for sliders (kept separate from committed observables to avoid thumb jitter) */
  private __draftSliderKey: any;
  private __draftSliderVal: any;
  /* Bumped on rejected/failed writes so ViewPU re-invokes Toggle/Slider.create to snap back visually. */
  private __controlSyncRev: any;

  /* Section 1: battery */
  private __chargeLimit: any;
  private __normalBypassEnable: any;
  private __gameBypassEnable: any;
  private __gameBypassSocMin: any;
  private __ppsUnlock: any;
  private __powerCapW: any;
  private __nightGuard: any;
  private __reverse10w: any;
  private __battSummary: any;

  /* Section 2: audio_haptics */
  private __usbDacBp: any;
  private __spatial_dapDax3: any;
  private __a2hSync: any;
  private __btSpatialEnable: any;
  private __btHeadTrackerEnable: any;
  private __btRecenterSeq: any;
  private __audioBackendSummary: any;
  private __motorExpanded: any;
  private __hapPreset: any;
  private __tapPct: any;
  private __kbdPct: any;
  private __ringPct: any;
  private __clabDms: any;
  private __f0TrimHz: any;

  /* Section 3: touch_assist */
  private __edgeLevel: any;
  private __wetTouch: any;
  private __gloveFilm: any;

  /* Section 4: privacy_purify */
  private __purityMask: any;
  private __offlineNlp: any;
  private __legacyGnssOrphan: any;

  /* Section 5: android_compat */
  private __ancoLiveEnabled: any;
  private __ancoActionBusy: any;
  private __ancoRuntimeSummary: any;
  private __ancoOverlaySummary: any;
  private __ancoTechExpanded: any;
  private __ancoTechDetail: any;

  /* Section 6: system_tools */
  private __torchLevel: any;
  private __torchMa: any;
  private __gameBridgeSummary: any;

  constructor(parent: any, params: any, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, undefined, elmtId, extraInfo);
    this.bridge = new ControlBridge();
    this.obsList = [];

    const st = this.bridge.loadState();
    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(getSafeLeftVp());
    this.__safeRightVp = this.mkObs(getSafeRightVp());
    this.__hostEmbedded = this.mkObs(getHostEmbedded());
    this.__darkMode = this.mkObs(getDarkMode());
    this.__activeSection = this.mkObs(getActiveSection());
    this.__bannerNote = this.mkObs("");
    this.__bannerIsError = this.mkObs(false);
    this.__draftSliderKey = this.mkObs("");
    this.__draftSliderVal = this.mkObs(0);
    this.__controlSyncRev = this.mkObs(0);

    this.__chargeLimit = this.mkObs(st.chargeLimit);
    this.__normalBypassEnable = this.mkObs(st.normalBypassEnable);
    this.__gameBypassEnable = this.mkObs(st.gameBypassEnable);
    this.__gameBypassSocMin = this.mkObs(st.gameBypassSocMin);
    this.__ppsUnlock = this.mkObs(st.ppsUnlock);
    this.__powerCapW = this.mkObs(st.powerCapW);
    this.__nightGuard = this.mkObs(st.nightGuard);
    this.__reverse10w = this.mkObs(st.reverse10w);
    this.__battSummary = this.mkObs(this.formatBattSummary(st));

    this.__usbDacBp = this.mkObs(st.usbDacBp);
    this.__spatial_dapDax3 = this.mkObs(st.spatial_dapDax3Profile);
    this.__a2hSync = this.mkObs(st.a2hSync);
    this.__btSpatialEnable = this.mkObs(st.btSpatialAudioEnable);
    this.__btHeadTrackerEnable = this.mkObs(st.btSpatialAudioEnable && st.btHeadTrackerEnable);
    this.__btRecenterSeq = this.mkObs(st.btHeadTrackerRecenterSeq);
    this.__audioBackendSummary = this.mkObs(this.formatAudioBackendSummary(st));
    this.__motorExpanded = this.mkObs(false);
    this.__hapPreset = this.mkObs(st.hapPreset);
    this.__tapPct = this.mkObs(st.tapPct);
    this.__kbdPct = this.mkObs(st.kbdPct);
    this.__ringPct = this.mkObs(st.ringPct);
    this.__clabDms = this.mkObs(st.clabDms);
    this.__f0TrimHz = this.mkObs(st.f0TrimHz);

    this.__edgeLevel = this.mkObs(st.edgeLevel);
    this.__wetTouch = this.mkObs(st.wetTouch);
    this.__gloveFilm = this.mkObs(st.gloveFilm);

    this.__purityMask = this.mkObs(st.purityMask);
    this.__offlineNlp = this.mkObs(st.offlineNlp);
    this.__legacyGnssOrphan = this.mkObs(st.legacyGnssNlpOrphan);

    const ancoBr = this.bridge.getAnCoFusionBridge();
    const initAnCoOn = ancoBr.readEnableParam() === "1";
    const initGmsMode = ancoBr.readGmsModeParam();
    const initMiteePay = ancoBr.readMiteePayParam() === "1";
    this.__ancoLiveEnabled = this.mkObs(initAnCoOn);
    this.__ancoActionBusy = this.mkObs(false);
    this.__ancoRuntimeSummary = this.mkObs(
      "实时运行态: " + (initAnCoOn ? "已开启，正在同步实时状态..." : "未启动 (默认不常驻后台)")
    );
    this.__ancoOverlaySummary = this.mkObs(
      "覆层档位: " + formatGmsModeLabel(initGmsMode) +
      " | 指纹支付: " + (initMiteePay ? "已开启" : "已关闭")
    );
    this.__ancoTechExpanded = this.mkObs(false);
    this.__ancoTechDetail = this.mkObs("等待同步运行态详情");

    this.__torchLevel = this.mkObs(st.torchLevel);
    this.__torchMa = this.mkObs(st.torchMa);
    this.__gameBridgeSummary = this.mkObs(this.formatGameBridgeSummary(st));

    this.safeAreaListener = (topVp: number, botVp: number, leftVp: number = 0, rightVp: number = 0) => {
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

    this.sectionListener = (sec: SettingsSectionId) => {
      if (!this.disposed) {
        this.__activeSection.set(sec);
        this.__bannerNote.set("");
        this.__bannerIsError.set(false);
        this.__draftSliderKey.set("");
      }
      if (sec === "android_compat") {
        this.refreshAnCoLiveStatusAsync();
      }
    };
    addSectionListener(this.sectionListener);

    this.bridge.setFailClosedHook((err: string) => {
      if (!this.disposed) {
        this.bumpControlSync();
        this.__bannerIsError.set(true);
        this.__bannerNote.set("操作未通过安全校验，未修改设置: " + sanitizeUserMessage(err, "请求被拒绝"));
      }
    });

    this.setInitiallyProvidedValue(params);
    this.finalizeConstruction();
    this.refreshAnCoLiveStatusAsync();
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
    removeSectionListener(this.sectionListener);
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    removeSafeAreaListener(this.safeAreaListener);
    removeHostEmbeddedListener(this.hostEmbeddedListener);
    removeDarkModeListener(this.darkModeListener);
    removeSectionListener(this.sectionListener);
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    SubscriberManager.Get().delete(this.id__());
    this.aboutToBeDeletedInternal();
  }

  onBackPress(): boolean {
    return handleSectionBack();
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  isMotorStudioExpanded(): boolean {
    return Boolean(this.__motorExpanded.get());
  }

  private isSectionVisible(sec: SettingsSectionId): boolean {
    const cur: SettingsSectionId = this.__activeSection.get();
    return cur === sec;
  }

  private setNotice(msg: string, isError: boolean = false): void {
    if (!this.disposed) {
      this.__bannerIsError.set(isError);
      this.__bannerNote.set(msg);
    }
  }

  private bumpControlSync(): void {
    if (!this.disposed) {
      this.__controlSyncRev.set(Number(this.__controlSyncRev.get() || 0) + 1);
    }
  }

  private sliderDisplayVal(key: string, committed: number): number {
    return String(this.__draftSliderKey.get()) === key ? Number(this.__draftSliderVal.get()) : committed;
  }

  private sliderSetDraft(key: string, val: number): void {
    if (!this.disposed) {
      this.__draftSliderKey.set(key);
      this.__draftSliderVal.set(val);
    }
  }

  private sliderClearDraft(key: string): void {
    if (!this.disposed && String(this.__draftSliderKey.get()) === key) {
      this.__draftSliderKey.set("");
    }
  }

  private formatBattSummary(st: ControlCenterState): string {
    const socText = st.guardOnline ? (String(st.battPct) + "%") : "读取中";
    const tempText = st.guardOnline ? ((st.battTempDeciC / 10.0).toFixed(1) + " °C") : "--";
    let modeText = "100% 充满模式";
    if (!st.guardOnline) {
      modeText = "充电保护待连接 (目标 " + String(st.chargeLimit) + "%)";
    } else if (st.bypassActiveLive) {
      modeText = String(st.chargeLimit) + "% 旁路供电生效中";
    } else if (st.bypassArmedLive) {
      modeText = String(st.chargeLimit) + "% 充电保护已就绪";
    }
    const healthText = (st.guardOnline && st.battHealthPct > 0 && st.battHealthPct <= 100)
      ? (String(st.battHealthPct) + "%")
      : "--";
    return "电量 " + socText + " | " + modeText + " | 温度 " + tempText + " | 健康度 " + healthText;
  }

  private formatGameBridgeSummary(st: ControlCenterState): string {
    if (!st.gameBridgeActive) {
      return "游戏触控增强待命，进入游戏时由系统自动触发 (当前 135Hz)";
    }
    return "游戏触控增强生效中，当前报点率 " + String(st.gameBridgeRateHz) + "Hz";
  }

  private formatAudioBackendSummary(st: ControlCenterState): string {
    const uiIdx = (st.spatial_dapDax3Profile >= 0 && st.spatial_dapDax3Profile < SPATIAL_DAP_LABELS.length)
      ? st.spatial_dapDax3Profile
      : 0;
    const base = "空间音效全景声: " + SPATIAL_DAP_LABELS[uiIdx] +
      " | 空间音频: " + (st.btSpatialAudioEnable ? "开" : "关") +
      " | 头部追踪: " + ((st.btSpatialAudioEnable && st.btHeadTrackerEnable) ? "开" : "关");
    if (!st.audioBackendConfirmed) {
      return base + " | 等待音频服务确认同步";
    }
    const ackIdx = (st.audioBackendSpatialDapDax3Profile >= 0 && st.audioBackendSpatialDapDax3Profile < SPATIAL_DAP_LABELS.length)
      ? st.audioBackendSpatialDapDax3Profile
      : 0;
    return base + " | 已同步 (空间音效 " + SPATIAL_DAP_LABELS[ackIdx] + ")";
  }

  private snapshotFromObs(): ControlCenterState {
    const s = this.bridge.loadState();
    s.chargeLimit = this.__chargeLimit.get();
    s.normalBypassEnable = this.__normalBypassEnable.get();
    s.bypass80 = s.normalBypassEnable;
    s.gameBypassEnable = this.__gameBypassEnable.get();
    s.gameBypassSocMin = this.__gameBypassSocMin.get();
    s.ppsUnlock = this.__ppsUnlock.get();
    s.powerCapW = this.__powerCapW.get();
    s.nightGuard = this.__nightGuard.get();
    s.reverse10w = this.__reverse10w.get();

    s.usbDacBp = this.__usbDacBp.get();
    s.spatial_dapDax3Profile = this.__spatial_dapDax3.get();
    s.spatial_dapDax3DspProfile = dax3UiToDsp(s.spatial_dapDax3Profile);
    s.a2hSync = this.__a2hSync.get();
    s.btSpatialAudioEnable = this.__btSpatialEnable.get();
    s.btHeadTrackerEnable = s.btSpatialAudioEnable ? this.__btHeadTrackerEnable.get() : false;
    s.btHeadTrackerRecenterSeq = this.__btRecenterSeq.get();
    s.hapPreset = this.__hapPreset.get();
    s.tapPct = this.__tapPct.get();
    s.kbdPct = this.__kbdPct.get();
    s.ringPct = this.__ringPct.get();
    s.clabDms = this.__clabDms.get();
    s.f0TrimHz = this.__f0TrimHz.get();

    s.edgeLevel = this.__edgeLevel.get();
    s.wetTouch = this.__wetTouch.get();
    s.gloveFilm = this.__gloveFilm.get();

    s.purityMask = this.__purityMask.get();
    s.offlineNlp = this.__offlineNlp.get();

    s.ancoEnabled = Boolean(this.__ancoLiveEnabled.get());
    s.gmsOverlayRo = false;
    s.ancoHwAccel = false;

    s.powerMenuAdvanced = false;
    s.physicalPowerKeyStock = true;
    return s;
  }

  private applyAnCoLiveSummary(st: AnCoCombinedStatus): void {
    const liveOn = Boolean(
      st.containerEnabledParam ||
      (st.nativeStatus.present && st.nativeStatus.running) ||
      (st.fusionState && st.fusionState.available && st.fusionState.containerStarted)
    );
    this.__ancoLiveEnabled.set(liveOn);

    let runDesc = "未启动 (默认不常驻后台)";
    let pidText = "未分配";
    if (st.nativeStatus.present) {
      const n = st.nativeStatus;
      pidText = String(n.containerPid);
      runDesc = n.running
        ? (n.frozen ? "运行中 (已冻结省电)" : (n.bootCompleted ? "运行中 (已就绪)" : "正在启动"))
        : "未运行 (待机)";
    } else if (st.fusionState && st.fusionState.available) {
      runDesc = formatFusionRunningStatusLabel(st.fusionState.runningStatus);
    } else if (st.containerEnabledParam) {
      runDesc = "已请求开启，等待运行状态返回";
    }

    const frzDesc = st.freezerStatus.present
      ? formatFreezerStateLabel(st.freezerStatus.state)
      : "未激活";
    this.__ancoRuntimeSummary.set("实时运行态: " + runDesc + " | 省电冻结: " + frzDesc);

    const gmsLive = st.gmsOverlayStatus.present
      ? formatGmsModeLabel(st.gmsOverlayStatus.mode) +
        (st.gmsOverlayStatus.mode !== st.gmsModeParamValue ? (" -> 待重启 " + formatGmsModeLabel(st.gmsModeParamValue)) : "")
      : formatGmsModeLabel(st.gmsModeParamValue);
    this.__ancoOverlaySummary.set(
      "覆层档位: " + gmsLive +
      " | 指纹支付: " + (st.miteePayEnabledParam ? "已开启" : "已关闭")
    );
    this.__ancoTechDetail.set(
      "容器进程 PID " + pidText + " | 硬件加速由系统只读配置统一管控"
    );
  }

  public refreshAnCoLiveStatusAsync(): void {
    const seq = ++this.ancoStatusSeq;
    const ancoBr = this.bridge.getAnCoFusionBridge();
    ancoBr.loadCombinedStatusAsync().then((st) => {
      if (this.disposed || seq !== this.ancoStatusSeq) return;
      this.applyAnCoLiveSummary(st);
    }).catch(() => {
      if (!this.disposed && seq === this.ancoStatusSeq) {
        this.__ancoRuntimeSummary.set("实时运行态: 状态读取失败，请进入详细管理查看");
      }
    });
  }

  private toggleAnCoLiveAsync(): void {
    if (this.__ancoActionBusy.get()) return;
    const prevEnabled = Boolean(this.__ancoLiveEnabled.get());
    const nextEnabled = !prevEnabled;
    ++this.ancoStatusSeq;
    this.__ancoActionBusy.set(true);
    this.setNotice(nextEnabled ? "正在启动安卓方案..." : "正在停止安卓方案...", false);
    this.bridge.getAnCoFusionBridge().setContainerEnableAsync(nextEnabled).then((res) => {
      if (this.disposed) return;
      this.__ancoActionBusy.set(false);
      if (res.ok) {
        this.__ancoLiveEnabled.set(nextEnabled);
        this.setNotice(
          sanitizeUserMessage(
            res.message,
            nextEnabled ? "已开启安卓方案" : "已关闭安卓方案"
          ),
          false
        );
      } else {
        this.__ancoLiveEnabled.set(prevEnabled);
        this.bumpControlSync();
        this.setNotice("操作未成功，状态已回弹: " + sanitizeUserMessage(res.message, "请求被拒绝"), true);
      }
      this.refreshAnCoLiveStatusAsync();
    }).catch(() => {
      if (!this.disposed) {
        this.__ancoActionBusy.set(false);
        this.__ancoLiveEnabled.set(prevEnabled);
        this.bumpControlSync();
        this.setNotice("控制请求异常，状态已回弹", true);
      }
    });
  }

  private refreshFromNative(note: string): void {
    const st = this.bridge.loadState();
    this.__chargeLimit.set(st.chargeLimit);
    this.__normalBypassEnable.set(st.normalBypassEnable);
    this.__gameBypassEnable.set(st.gameBypassEnable);
    this.__gameBypassSocMin.set(st.gameBypassSocMin);
    this.__ppsUnlock.set(st.ppsUnlock);
    this.__powerCapW.set(st.powerCapW);
    this.__nightGuard.set(st.nightGuard);
    this.__reverse10w.set(st.reverse10w);
    this.__battSummary.set(this.formatBattSummary(st));

    this.__usbDacBp.set(st.usbDacBp);
    this.__spatial_dapDax3.set(st.spatial_dapDax3Profile);
    this.__a2hSync.set(st.a2hSync);
    this.__btSpatialEnable.set(st.btSpatialAudioEnable);
    this.__btHeadTrackerEnable.set(st.btSpatialAudioEnable && st.btHeadTrackerEnable);
    this.__btRecenterSeq.set(st.btHeadTrackerRecenterSeq);
    this.__audioBackendSummary.set(this.formatAudioBackendSummary(st));
    this.__hapPreset.set(st.hapPreset);
    this.__tapPct.set(st.tapPct);
    this.__kbdPct.set(st.kbdPct);
    this.__ringPct.set(st.ringPct);
    this.__clabDms.set(st.clabDms);
    this.__f0TrimHz.set(st.f0TrimHz);

    this.__edgeLevel.set(st.edgeLevel);
    this.__wetTouch.set(st.wetTouch);
    this.__gloveFilm.set(st.gloveFilm);

    this.__purityMask.set(st.purityMask);
    this.__offlineNlp.set(st.offlineNlp);
    this.__legacyGnssOrphan.set(st.legacyGnssNlpOrphan);

    this.__torchLevel.set(st.torchLevel);
    this.__torchMa.set(st.torchMa);
    this.__gameBridgeSummary.set(this.formatGameBridgeSummary(st));
    this.__draftSliderKey.set("");
    this.setNotice(note, false);
  }

  private renderSegmentButton(
    getDark: () => boolean,
    label: string,
    isSelected: () => boolean,
    onTap: () => void
  ): void {
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const active = isSelected();
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 36 });
      Button.padding({ left: 2, right: 2, top: 4, bottom: 4 });
      Button.backgroundColor(active ? th.accent : th.pillInactiveBg);
      Button.borderRadius(INNER_RADIUS);
      Button.onClick(onTap);
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const active = isSelected();
      Text.create(label);
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(active ? FontWeight.Medium : 400);
      Text.fontColor(active ? "#FFFFFF" : th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
  }

  private renderFooterNote(getDark: () => boolean, text: string | (() => string), isWarn: boolean = false): void {
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(typeof text === "function" ? text() : text);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(isWarn ? th.warningText : th.textSecondary);
      Text.padding({ left: 12, right: 12 });
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
  }

  private pushRouteSafe(url: string, fallbackNote: string): void {
    try {
      router.pushUrl({ url });
    } catch (_e) {
      this.setNotice(fallbackNote, true);
    }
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

    /* ==================== Fixed Top Navigation Bar (outside Scroll) ==================== */
    renderTopBar(this, {
      getDark,
      getSafeTop: () => Number(this.__safeTopVp.get() || 0),
      getSafeLeft: () => Number(this.__safeLeftVp.get() || 0),
      getSafeRight: () => Number(this.__safeRightVp.get() || 0),
      getTitle: () => sectionTitleOf(this.__activeSection.get()),
      getTitleSize: () => (this.__activeSection.get() !== "hub" ? 18 : 20),
      getShowBack: () => (this.__activeSection.get() !== "hub") || Boolean(this.__hostEmbedded.get()),
      onBack: () => {
        if (!handleSectionBack()) {
          requestHostBack();
        }
      },
      rightAction: {
        getLabel: () => "分类总览",
        getVisible: () => this.__activeSection.get() !== "hub",
        onClick: () => { navigateToSection("hub"); }
      }
    });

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

    /* Conditional transient feedback banner (hidden when empty) */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const note = String(this.__bannerNote.get() || "");
      const isErr = Boolean(this.__bannerIsError.get());
      Column.create();
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 10, bottom: 10 });
      Column.backgroundColor(isErr ? th.dangerBg : th.bannerBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(note.length > 0 ? Visibility.Visible : Visibility.None);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const isErr = Boolean(this.__bannerIsError.get());
      Text.create(String(this.__bannerNote.get() || ""));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(isErr ? th.dangerText : th.accent);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    /* ==================== Hub View (Native Grouped Settings Card) ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.visibility(this.__activeSection.get() === "hub" ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.clip(true);
    }, Column);

    for (let si = 0; si < SECTION_METAS.length; ++si) {
      const meta = SECTION_METAS[si];
      if (si > 0) {
        renderDivider(this, getDark, 64, 16);
      }
      renderNavRow(this, {
        getDark,
        symbolId: meta.symbolId,
        getIconBg: meta.getIconBg,
        getIconFg: meta.getIconFg,
        title: meta.title,
        subtitle: meta.subtitle,
        onClick: () => { navigateToSection(meta.id); }
      });
    }
    Column.pop();

    this.renderFooterNote(getDark, "「边缘防误触与触控」已同时接入「设置 -> 关怀和无障碍 -> 触控辅助」，其余分类均在此统一管理。");
    Column.pop();

    /* ==================== Section 1: battery ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.visibility(this.isSectionVisible("battery") ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__battSummary.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    renderGroupHeader(this, getDark, "充电上限与功率");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
    }, Column);

    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "日常充电上限",
      subtitle: "设为低于 100% 时将自动开启日常上限旁路供电",
      min: 80,
      max: 100,
      step: 5,
      showSteps: true,
      getValue: () => Number(this.__chargeLimit.get()),
      getDisplayValue: () => this.sliderDisplayVal("charge_limit", Number(this.__chargeLimit.get())),
      formatValue: (v) => String(v) + "%",
      onPreview: (v) => { this.sliderSetDraft("charge_limit", v); },
      onClearPreview: () => { this.sliderClearDraft("charge_limit"); },
      onCommit: (lv) => {
        const s = this.snapshotFromObs();
        s.chargeLimit = lv;
        s.normalBypassEnable = (lv < 100);
        s.bypass80 = s.normalBypassEnable;
        if (this.bridge.saveBattery(s)) this.refreshFromNative("日常充电上限已设为 " + String(lv) + "%");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);

    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "快充功率上限",
      subtitle: "可选 30W / 45W / 67W / 90W",
      min: 0,
      max: CAP_W_VALS.length - 1,
      step: 1,
      showSteps: true,
      getValue: () => powerCapToIndex(Number(this.__powerCapW.get())),
      getDisplayValue: () => this.sliderDisplayVal("power_cap", powerCapToIndex(Number(this.__powerCapW.get()))),
      formatValue: (idx) => String(CAP_W_VALS[Math.max(0, Math.min(CAP_W_VALS.length - 1, Math.round(idx)))]) + "W",
      getSelectedColor: (th) => th.accentGreen,
      onPreview: (v) => { this.sliderSetDraft("power_cap", v); },
      onClearPreview: () => { this.sliderClearDraft("power_cap"); },
      onCommit: (idx) => {
        const wv = CAP_W_VALS[Math.max(0, Math.min(CAP_W_VALS.length - 1, Math.round(idx)))];
        const s = this.snapshotFromObs();
        s.powerCapW = wv;
        if (this.bridge.saveBattery(s)) this.refreshFromNative("快充功率上限已设为 " + String(wv) + "W");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "公版快充协议解锁",
      subtitle: "放开通用 PPS 快充功率与满容量充电",
      getIsOn: () => Boolean(this.__ppsUnlock.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.ppsUnlock = next;
        if (this.bridge.saveBattery(s)) this.refreshFromNative("已更新公版快充策略");
        else this.bumpControlSync();
      }
    });
    Column.pop();

    renderGroupHeader(this, getDark, "旁路供电");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
    }, Column);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "日常电量上限旁路供电",
      subtitle: "达到设定充电上限后直接由电源供电，减少电池循环",
      getIsOn: () => Boolean(this.__normalBypassEnable.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.normalBypassEnable = next;
        s.bypass80 = next;
        if (next && s.chargeLimit >= 100) s.chargeLimit = 80;
        if (this.bridge.saveBattery(s)) this.refreshFromNative("已更新日常旁路供电开关");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "游戏场景独立旁路供电",
      subtitle: "运行游戏时独立启用旁路供电，不影响日常充电上限",
      getIsOn: () => Boolean(this.__gameBypassEnable.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.gameBypassEnable = next;
        if (this.bridge.saveBattery(s)) this.refreshFromNative("已更新游戏场景旁路供电开关");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);

    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "游戏旁路起始电量阈值",
      subtitle: "电量达到此值且连接充电器时启用 (20% 至 95%)",
      min: 20,
      max: 95,
      step: 5,
      getValue: () => Number(this.__gameBypassSocMin.get()),
      getDisplayValue: () => this.sliderDisplayVal("game_soc", Number(this.__gameBypassSocMin.get())),
      formatValue: (v) => String(v) + "%",
      onPreview: (v) => { this.sliderSetDraft("game_soc", v); },
      onClearPreview: () => { this.sliderClearDraft("game_soc"); },
      onCommit: (v) => {
        const s = this.snapshotFromObs();
        s.gameBypassSocMin = v;
        if (this.bridge.saveBattery(s)) this.refreshFromNative("游戏旁路起始电量已设为 " + String(v) + "%");
        else this.bumpControlSync();
      }
    });
    Column.pop();

    renderGroupHeader(this, getDark, "电池保护与反充");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
    }, Column);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "夜间智能温控慢充",
      subtitle: "夜间充电时自动降低发热以延缓电池老化",
      getIsOn: () => Boolean(this.__nightGuard.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.nightGuard = next;
        if (this.bridge.saveBattery(s)) this.refreshFromNative("已更新夜间智能温控慢充");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "10W 无线反向应急充电",
      subtitle: "为其他支持无线充电的设备提供最高 10W 充电",
      getIsOn: () => Boolean(this.__reverse10w.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.reverse10w = next;
        if (this.bridge.saveBattery(s)) this.refreshFromNative("已更新无线反向充电状态");
        else this.bumpControlSync();
      }
    });
    Column.pop();
    Column.pop();

    /* ==================== Section 2: audio_haptics ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.visibility(this.isSectionVisible("audio_haptics") ? Visibility.Visible : Visibility.None);
    }, Column);

    renderGroupHeader(this, getDark, "音频增强");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.clip(true);
    }, Column);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "USB 音频无损直通",
      subtitle: "外接 USB 音频解码设备时启用独占无损输出",
      getIsOn: () => Boolean(this.__usbDacBp.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.usbDacBp = next;
        if (this.bridge.saveAudioHaptics(s, AH_FIELD_AUDIO)) {
          this.refreshFromNative("已更新 USB 音频无损直通状态");
        } else {
          this.bumpControlSync();
        }
      }
    });
    renderDivider(this, getDark);

    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("空间音效全景声模式");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const di = Number(this.__spatial_dapDax3.get());
      const dLabel = (di >= 0 && di < SPATIAL_DAP_LABELS.length) ? SPATIAL_DAP_LABELS[di] : SPATIAL_DAP_LABELS[0];
      Text.create("当前: " + dLabel + "，保持 0.0 dB 原声电平");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);
    for (let di = 0; di < SPATIAL_DAP_LABELS.length; ++di) {
      const didx = di;
      this.renderSegmentButton(
        getDark,
        SPATIAL_DAP_LABELS[didx],
        () => this.__spatial_dapDax3.get() === didx,
        () => {
          const s = this.snapshotFromObs();
          s.spatial_dapDax3Profile = didx;
          if (this.bridge.saveAudioHaptics(s, AH_FIELD_AUDIO)) {
            this.refreshFromNative("空间音效全景声已设为: " + SPATIAL_DAP_LABELS[didx]);
          }
        }
      );
    }
    Row.pop();
    Column.pop();
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "音振协同",
      subtitle: "随音频节奏同步输出细腻触感反馈",
      getIsOn: () => Boolean(this.__a2hSync.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.a2hSync = next;
        if (this.bridge.saveAudioHaptics(s, AH_FIELD_AUDIO)) {
          this.refreshFromNative("已更新音振协同状态");
        } else {
          this.bumpControlSync();
        }
      }
    });
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "蓝牙空间音频",
      subtitle: "开启后支持兼容蓝牙耳机的立体声场效果",
      getIsOn: () => Boolean(this.__btSpatialEnable.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.btSpatialAudioEnable = next;
        if (!next) {
          s.btHeadTrackerEnable = false;
        }
        if (this.bridge.saveAudioHaptics(s, AH_FIELD_AUDIO)) {
          this.refreshFromNative(next ? "已开启蓝牙空间音频" : "已关闭蓝牙空间音频并同步关闭头部追踪");
        } else {
          this.bumpControlSync();
        }
      }
    });
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "蓝牙动态头部追踪",
      subtitle: () => (this.__btSpatialEnable.get() ? "随头部转动实时调整声场方向" : "需先开启蓝牙空间音频"),
      getIsOn: () => Boolean(this.__btHeadTrackerEnable.get()),
      getEnabled: () => Boolean(this.__btSpatialEnable.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        if (!s.btSpatialAudioEnable) {
          s.btHeadTrackerEnable = false;
          this.bumpControlSync();
          this.setNotice("请先开启蓝牙空间音频后再启用头部追踪", true);
          return;
        }
        s.btHeadTrackerEnable = next;
        if (this.bridge.saveAudioHaptics(s, AH_FIELD_AUDIO)) {
          this.refreshFromNative(next ? "已开启蓝牙头部追踪" : "已关闭蓝牙头部追踪");
        } else {
          this.bumpControlSync();
        }
      }
    });
    renderDivider(this, getDark);

    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 10, bottom: 12 });
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const active = Boolean(this.__btSpatialEnable.get() && this.__btHeadTrackerEnable.get());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: active });
      Button.width("100%");
      Button.constraintSize({ minHeight: 40 });
      Button.padding({ left: 12, right: 12, top: 8, bottom: 8 });
      Button.backgroundColor(active ? th.pillSoftBg : th.disabledBg);
      Button.borderRadius(INNER_RADIUS);
      Button.onClick(() => {
        const s = this.snapshotFromObs();
        if (!s.btSpatialAudioEnable || !s.btHeadTrackerEnable) {
          this.setNotice("需同时开启蓝牙空间音频与头部追踪才可重新居中", true);
          return;
        }
        s.btHeadTrackerRecenterSeq = (s.btHeadTrackerRecenterSeq | 0) + 1;
        if (this.bridge.saveAudioHaptics(s, AH_FIELD_AUDIO)) {
          this.refreshFromNative("已发送头部追踪居中指令 (#" + String(s.btHeadTrackerRecenterSeq) + ")");
        }
      });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const active = Boolean(this.__btSpatialEnable.get() && this.__btHeadTrackerEnable.get());
      Text.create("头部追踪重新居中 (#" + String(this.__btRecenterSeq.get()) + ")");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(active ? th.accent : th.disabledText);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();
    Column.pop();
    Column.pop();

    this.renderFooterNote(getDark, () => String(this.__audioBackendSummary.get()));

    renderGroupHeader(this, getDark, "触感与马达");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.clip(true);
    }, Column);

    renderNavRow(this, {
      getDark,
      title: "X 轴马达进阶调节",
      subtitle: () => (this.__motorExpanded.get() ? "点击收起自定义参数" : "自定义振感风格、强度与阻尼"),
      trailingSymbolId: () => (this.__motorExpanded.get() ? SYS_SYMBOL.chevron_up : SYS_SYMBOL.chevron_down),
      onClick: () => { this.__motorExpanded.set(!this.__motorExpanded.get()); }
    });

    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.visibility(this.__motorExpanded.get() ? Visibility.Visible : Visibility.None);
    }, Column);

    renderDivider(this, getDark);
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("振感风格预设");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textSecondary);
    }, Text);
    Text.pop();

    for (let rowIdx = 0; rowIdx < 2; ++rowIdx) {
      this.observeComponentCreation2(() => {
        Row.create({ space: 6 });
        Row.width("100%");
      }, Row);
      for (let colIdx = 0; colIdx < 3; ++colIdx) {
        const pidx = rowIdx * 3 + colIdx;
        this.renderSegmentButton(
          getDark,
          HAP_PRESET_NAMES[pidx],
          () => this.__hapPreset.get() === pidx,
          () => {
            const s = this.snapshotFromObs();
            const pr = HAP_PRESET_PARAMS[pidx];
            s.hapPreset = pidx;
            s.tapPct = pr[0];
            s.kbdPct = pr[1];
            s.ringPct = pr[2];
            s.clabDms = pr[3];
            s.f0TrimHz = pr[4];
            if (this.bridge.saveAudioHaptics(s, AH_FIELD_HAPTICS)) {
              this.refreshFromNative("已应用振感预设: " + HAP_PRESET_NAMES[pidx]);
            }
          }
        );
      }
      Row.pop();
    }
    Column.pop();

    renderDivider(this, getDark);
    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "点按振感强度",
      min: 0,
      max: 64,
      step: 4,
      getValue: () => Number(this.__tapPct.get()),
      getDisplayValue: () => this.sliderDisplayVal("tap_pct", Number(this.__tapPct.get())),
      formatValue: (v) => String(v) + "%",
      onPreview: (v) => { this.sliderSetDraft("tap_pct", v); },
      onClearPreview: () => { this.sliderClearDraft("tap_pct"); },
      onCommit: (v) => {
        const s = this.snapshotFromObs();
        s.tapPct = v;
        if (this.bridge.saveAudioHaptics(s, AH_FIELD_HAPTICS)) this.refreshFromNative("已调整点按振感强度");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);
    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "键盘打字振感",
      min: 0,
      max: 64,
      step: 4,
      getValue: () => Number(this.__kbdPct.get()),
      getDisplayValue: () => this.sliderDisplayVal("kbd_pct", Number(this.__kbdPct.get())),
      formatValue: (v) => String(v) + "%",
      onPreview: (v) => { this.sliderSetDraft("kbd_pct", v); },
      onClearPreview: () => { this.sliderClearDraft("kbd_pct"); },
      onCommit: (v) => {
        const s = this.snapshotFromObs();
        s.kbdPct = v;
        if (this.bridge.saveAudioHaptics(s, AH_FIELD_HAPTICS)) this.refreshFromNative("已调整键盘打字振感");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);
    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "急停阻尼时间",
      min: 45,
      max: 120,
      step: 5,
      getValue: () => Number(this.__clabDms.get()),
      getDisplayValue: () => this.sliderDisplayVal("clab_dms", Number(this.__clabDms.get())),
      formatValue: (v) => (v / 10.0).toFixed(1) + " ms",
      onPreview: (v) => { this.sliderSetDraft("clab_dms", v); },
      onClearPreview: () => { this.sliderClearDraft("clab_dms"); },
      onCommit: (v) => {
        const s = this.snapshotFromObs();
        s.clabDms = v;
        if (this.bridge.saveAudioHaptics(s, AH_FIELD_HAPTICS)) this.refreshFromNative("已调整急停阻尼时间");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);
    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "谐振频点微调",
      min: -8,
      max: 8,
      step: 1,
      getValue: () => Number(this.__f0TrimHz.get()),
      getDisplayValue: () => this.sliderDisplayVal("f0_trim", Number(this.__f0TrimHz.get())),
      formatValue: (v) => (v > 0 ? "+" : "") + String(v) + " Hz",
      onPreview: (v) => { this.sliderSetDraft("f0_trim", v); },
      onClearPreview: () => { this.sliderClearDraft("f0_trim"); },
      onCommit: (v) => {
        const s = this.snapshotFromObs();
        s.f0TrimHz = v;
        if (this.bridge.saveAudioHaptics(s, AH_FIELD_HAPTICS)) this.refreshFromNative("已微调谐振频点");
        else this.bumpControlSync();
      }
    });
    Column.pop();
    Column.pop();
    Column.pop();

    /* ==================== Section 3: touch_assist ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.visibility(this.isSectionVisible("touch_assist") ? Visibility.Visible : Visibility.None);
    }, Column);

    renderGroupHeader(this, getDark, "触控与防误触");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
    }, Column);

    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "边缘防误触档位",
      min: 0,
      max: 3,
      step: 1,
      showSteps: true,
      getValue: () => Number(this.__edgeLevel.get()),
      getDisplayValue: () => this.sliderDisplayVal("edge_level", Number(this.__edgeLevel.get())),
      formatValue: (v) => EDGE_LABELS[Math.max(0, Math.min(3, Math.round(v)))] || "关闭",
      onPreview: (v) => { this.sliderSetDraft("edge_level", v); },
      onClearPreview: () => { this.sliderClearDraft("edge_level"); },
      onCommit: (v) => {
        const s = this.snapshotFromObs();
        s.edgeLevel = v;
        if (this.bridge.saveTouchAssist(s)) {
          this.refreshFromNative("边缘防误触已设为: " + (EDGE_LABELS[v] || "关闭"));
        } else {
          this.bumpControlSync();
        }
      }
    });
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "湿手触控增强",
      subtitle: "减少手部或屏幕有水渍时的误操作与漂移",
      getIsOn: () => Boolean(this.__wetTouch.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.wetTouch = next;
        if (this.bridge.saveTouchAssist(s)) this.refreshFromNative("已更新湿手触控增强状态");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "手套与厚膜模式",
      subtitle: "提升佩戴手套或贴厚钢化膜时的触控灵敏度",
      getIsOn: () => Boolean(this.__gloveFilm.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.gloveFilm = next;
        if (this.bridge.saveTouchAssist(s)) this.refreshFromNative("已更新手套与厚膜模式");
        else this.bumpControlSync();
      }
    });
    Column.pop();

    this.renderFooterNote(getDark, "此功能已同步接入系统「设置 -> 关怀和无障碍 -> 触控辅助」，便于日常快速进入。");
    Column.pop();

    /* ==================== Section 4: privacy_purify ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.visibility(this.isSectionVisible("privacy_purify") ? Visibility.Visible : Visibility.None);
    }, Column);

    renderGroupHeader(this, getDark, "网络与隐私防护");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
    }, Column);

    for (let mi = 0; mi < PURITY_ITEMS.length; ++mi) {
      const bit = 1 << mi;
      const item = PURITY_ITEMS[mi];
      if (mi > 0) {
        renderDivider(this, getDark);
      }
      renderToggleRow(this, {
        getDark,
        getSyncRev,
        title: item.title,
        subtitle: item.subtitle,
        getIsOn: () => (this.__purityMask.get() & bit) !== 0,
        onToggle: (next) => {
          const s = this.snapshotFromObs();
          s.purityMask = next ? ((s.purityMask | bit) & 63) : ((s.purityMask & ~bit) & 63);
          const pres = this.bridge.savePrivacyPurifyEx(s, PRIV_FIELD_PURITY);
          if (pres.ok) {
            let msg = "隐私设置已保存并生效";
            if (!pres.privacyApplied) {
              msg = "设置已保存，但网络规则应用失败，已保持原有规则";
            } else if (pres.privacyDegraded) {
              msg = "设置已保存，部分规则已按基础模式生效";
            }
            this.refreshFromNative(msg);
          } else {
            this.bumpControlSync();
          }
        }
      });
    }
    Column.pop();

    renderGroupHeader(this, getDark, "定位隐私");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
    }, Column);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "纯离线定位模式",
      subtitle: "默认关闭，开启后仅使用本地定位能力，避免联网查询位置",
      getIsOn: () => Boolean(this.__offlineNlp.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.offlineNlp = next;
        if (this.bridge.savePrivacyPurify(s, PRIV_FIELD_NLP)) {
          this.refreshFromNative(next ? "已开启纯离线定位模式" : "已恢复标准网络定位服务");
        } else {
          this.bumpControlSync();
        }
      }
    });
    Column.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("提示: 检测到旧版残留定位配置，切换一次离线定位开关即可自动清理。");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.warningText);
      Text.padding({ left: 12, right: 12 });
      Text.wordBreak(wordBreakSafe());
      Text.visibility(this.__legacyGnssOrphan.get() ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    this.renderFooterNote(getDark, "开关仅在修改时生效，不常驻后台，默认保护系统日志与应用安装服务。");
    Column.pop();

    /* ==================== Section 5: android_compat ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.visibility(this.isSectionVisible("android_compat") ? Visibility.Visible : Visibility.None);
    }, Column);

    renderGroupHeader(this, getDark, "运行状态与开关");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.clip(true);
    }, Column);

    this.observeComponentCreation2(() => {
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__ancoRuntimeSummary.get()));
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
      Text.create(String(this.__ancoOverlaySummary.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "安卓方案运行总开关",
      subtitle: "默认关闭且不常驻后台，开启后可运行安卓应用",
      getIsOn: () => Boolean(this.__ancoLiveEnabled.get()),
      getEnabled: () => !Boolean(this.__ancoActionBusy.get()),
      onToggle: () => { this.toggleAnCoLiveAsync(); }
    });
    renderDivider(this, getDark);

    renderNavRow(this, {
      getDark,
      title: "安卓容器详细管理",
      subtitle: "管理冻结省电、服务覆层、安装与卸载应用",
      onClick: () => { this.pushRouteSafe("pages/AnCoPlanBPage", "打开安卓容器详细管理失败"); }
    });
    renderDivider(this, getDark);

    renderNavRow(this, {
      getDark,
      title: "技术详情",
      trailingSymbolId: () => (this.__ancoTechExpanded.get() ? SYS_SYMBOL.chevron_up : SYS_SYMBOL.chevron_down),
      onClick: () => { this.__ancoTechExpanded.set(!this.__ancoTechExpanded.get()); }
    });

    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 4, bottom: 12 });
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__ancoTechExpanded.get() ? Visibility.Visible : Visibility.None);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__ancoTechDetail.get()));
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();
    Column.pop();
    Column.pop();

    /* ==================== Section 6: system_tools ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.visibility(this.isSectionVisible("system_tools") ? Visibility.Visible : Visibility.None);
    }, Column);

    renderGroupHeader(this, getDark, "常用工具");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.clip(true);
    }, Column);

    renderNavRow(this, {
      getDark,
      symbolId: SYS_SYMBOL.power,
      getIconBg: (th) => th.iconRedBg,
      getIconFg: (th) => th.iconRedFg,
      title: "高级电源菜单",
      subtitle: "关机、重启或进入恢复、刷写与引导模式",
      onClick: () => { this.pushRouteSafe("pages/PowerDialog", "打开高级电源菜单失败"); }
    });
    renderDivider(this, getDark, 64, 16);

    renderNavRow(this, {
      getDark,
      symbolId: SYS_SYMBOL.flashlight_on_fill,
      getIconBg: (th) => th.iconOrangeBg,
      getIconFg: (th) => th.iconOrangeFg,
      title: "手电筒无级调光",
      subtitle: "调节手电筒亮度与色温",
      trailingText: () => String(this.__torchMa.get()) + " mA",
      onClick: () => { this.pushRouteSafe("pages/QuickTile", "打开手电筒调光面板失败"); }
    });
    renderDivider(this, getDark, 64, 16);

    renderNavRow(this, {
      getDark,
      symbolId: SYS_SYMBOL.doc_text,
      getIconBg: (th) => th.iconBlueBg,
      getIconFg: (th) => th.iconBlueFg,
      title: "问题反馈与诊断日志",
      subtitle: "本地脱敏导出诊断日志并复制反馈模板",
      onClick: () => { this.pushRouteSafe("pages/FeedbackLogPage", "打开问题反馈与日志页面失败"); }
    });
    Column.pop();

    this.renderFooterNote(getDark, "物理电源键永久保留原厂关机菜单，高级重启仅在此入口中操作。");
    this.renderFooterNote(getDark, () => String(this.__gameBridgeSummary.get()));
    Column.pop();

    Column.pop(); /* End Scroll Content */
    Scroll.pop();
    Column.pop(); /* End Root */
  }
}

registerNamedRoute(() => new Index(undefined, {}), "", {
  bundleName: "org.uniohos.device.services",
  moduleName: "entry",
  pagePath: "pages/Index",
  pageFullPath: "entry/src/main/ets/pages/Index",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
