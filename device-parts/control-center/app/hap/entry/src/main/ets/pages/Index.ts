/* SPDX-License-Identifier: Apache-2.0
 * Index.ts - Native HarmonyOS 7.0 7-section Device Services UI (org.paeoniaos.device.services).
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
  NAV_ICON_DIVIDER_INDENT,
  rawfileResource,
  wordBreakSafe,
  sanitizeUserMessage,
  renderTopBar,
  renderGroupHeader,
  renderDivider,
  renderToggleRow,
  renderNavRow,
  renderSegmentedControl,
  renderFloatingToast,
  renderSliderRow
} from "../model/NativeUiKit";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Stack: any;
declare const Column: any;
declare const Row: any;
declare const Scroll: any;
declare const Image: any;
declare const ImageFit: any;
declare const Text: any;
declare const Button: any;
declare const ButtonType: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const Alignment: any;
declare const FlexAlign: any;
declare const GradientDirection: any;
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

const EDGE_LABELS: string[] = ["关闭", "轻度防误触", "标准曲面防误触", "强效防误触"];
const CAP_W_VALS: number[] = [30, 45, 67, 90];
const SPATIAL_DAP_LABELS: string[] = ["关闭", "动态", "影院", "音乐", "语音"];
const COLOR_MODE_LABELS: string[] = ["专业原色", "生动", "鲜艳", "sRGB"];
const COLOR_MODE_DESCS: string[] = [
  "遵循 CIE 2015 逐片出厂校准，真实还原自然色彩",
  "适度提升画面通透感与层次，兼顾日常观感",
  "释放面板广色域鲜明饱和表现，适合影音娱乐",
  "精准收敛至标准 sRGB 色域，适合平面与网页校色"
];
const GIR_OPTION_LABELS: string[] = ["关闭", "低亮度自动", "始终开启"];
const GIR_OPTION_VALS: number[] = [0, 2, 1];
const CIE2015_LABELS: string[] = ["标准暖白 (D65)", "清透冷白 (D75)"];
interface GalleryAssetMeta {
  key: string;
  shortLabel: string;
  title: string;
  rawfile: string;
}
const DISPLAY_GALLERY_ITEMS: GalleryAssetMeta[] = [
  { key: "portrait", shortLabel: "人像", title: "自然肤色人像", rawfile: "display_gallery/portrait_skin.png" },
  { key: "chart", shortLabel: "色卡", title: "广色域花叶色卡", rawfile: "display_gallery/p3_botanical_chart.png" },
  { key: "gray", shortLabel: "灰阶", title: "21 阶中性灰阶", rawfile: "display_gallery/grayscale_21step.png" }
];
const DISPLAY_GALLERY_HEIGHT_VP: number = 196;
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
  integratedInSettings?: boolean;
}

interface SectionGroupMeta {
  title: string;
  items: SectionMeta[];
}

const SECTION_METAS: SectionMeta[] = [
  {
    id: "display_color",
    title: "小米屏幕多屏同色",
    subtitle: "色彩模式、白点与护眼校准",
    symbolId: SYS_SYMBOL.sun_max_fill,
    getIconBg: (th) => th.iconOrangeBg,
    getIconFg: (th) => th.iconOrangeFg,
    integratedInSettings: true
  },
  {
    id: "battery",
    title: "快充与旁路供电",
    subtitle: "充电上限、快充功率与旁路供电",
    symbolId: SYS_SYMBOL.bolt_fill,
    getIconBg: (th) => th.iconGreenBg,
    getIconFg: (th) => th.iconGreenFg,
    integratedInSettings: true
  },
  {
    id: "audio_haptics",
    title: "音频与触感增强",
    subtitle: "无损直通、空间音效音效与振感调节",
    symbolId: SYS_SYMBOL.speaker_wave_3_fill,
    getIconBg: (th) => th.iconPurpleBg,
    getIconFg: (th) => th.iconPurpleFg,
    integratedInSettings: true
  },
  {
    id: "touch_assist",
    title: "边缘防误触与触控",
    subtitle: "边缘防误触与游戏触控状态",
    symbolId: SYS_SYMBOL.hand_point_up_tap_fill,
    getIconBg: (th) => th.iconTealBg,
    getIconFg: (th) => th.iconTealFg,
    integratedInSettings: true
  },
  {
    id: "privacy_purify",
    title: "隐私净化",
    subtitle: "隐私拦截开关与纯离线定位",
    symbolId: SYS_SYMBOL.lock_shield_fill,
    getIconBg: (th) => th.iconBlueBg,
    getIconFg: (th) => th.iconBlueFg,
    integratedInSettings: true
  },
  {
    id: "android_compat",
    title: "安卓兼容环境",
    subtitle: "运行状态、扩展服务与应用管理",
    symbolId: SYS_SYMBOL.square_fill_grid_2x2,
    getIconBg: (th) => th.iconIndigoBg,
    getIconFg: (th) => th.iconIndigoFg,
    integratedInSettings: true
  },
  {
    id: "system_tools",
    title: "系统工具与高级重启",
    subtitle: "高级电源菜单与诊断日志",
    symbolId: SYS_SYMBOL.wrench_and_screwdriver_fill,
    getIconBg: (th) => th.iconOrangeBg,
    getIconFg: (th) => th.iconOrangeFg,
    integratedInSettings: true
  }
];

const SECTION_GROUPS: SectionGroupMeta[] = [
  {
    title: "硬件与体验",
    items: [SECTION_METAS[0], SECTION_METAS[1], SECTION_METAS[2], SECTION_METAS[3]]
  },
  {
    title: "隐私与生态",
    items: [SECTION_METAS[4], SECTION_METAS[5]]
  },
  {
    title: "系统与诊断",
    items: [SECTION_METAS[6]]
  }
];

function sectionTitleOf(sec: SettingsSectionId): string {
  for (let i = 0; i < SECTION_METAS.length; ++i) {
    if (SECTION_METAS[i].id === sec) return SECTION_METAS[i].title;
  }
  return "PaeoniaOS 设备增强";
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
  private toastTimer: any = undefined;
  private scroller: any = undefined;
  private scrollOffsetAcc: number = 0;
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
  private __headerCollapsed: any;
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
  private __battSummary: any;
  private __battSocText: any;
  private __battModeText: any;
  private __battModeAccent: any;
  private __battTempText: any;
  private __battHealthText: any;

  /* Section 2: audio_haptics */
  private __usbDacBp: any;
  private __spatial_dapDax3: any;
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

  /* Section 4: privacy_purify */
  private __purityMask: any;
  private __offlineNlp: any;
  private __legacyGnssOrphan: any;

  /* Section 5: android_compat */
  private __ancoLiveEnabled: any;
  private __ancoActionBusy: any;
  private __ancoRuntimeSummary: any;
  private __ancoStatusBadgeText: any;
  private __ancoStatusBadgeTone: any;
  private __ancoFreezerShort: any;
  private __ancoOverlayShort: any;
  private __ancoPayShort: any;
  private __ancoBlockHint: any;
  private __ancoShowRebootAction: any;
  private __ancoFreezerSummary: any;
  private __ancoOverlaySummary: any;
  private __ancoPaySummary: any;
  private __ancoTechExpanded: any;
  private __ancoTechDetail: any;

  /* Section 6: system_tools */
  private __gameBridgeSummary: any;

  /* Section 7: display_color (Track-3 mi_disp_policy.conf + CIE 2015 multi-panel color) */
  private __dispMultiScreenSameColor: any;
  private __dispColorModePreset: any;
  private __dispCie2015D75: any;
  private __dispTruetoneEnable: any;
  private __dispDcEnable: any;
  private __dispDcBacklight: any;
  private __dispGirPolicy: any;
  private __dispDbiEnable: any;
  private __dispDbiRaw: any;
  private __dispNonblankBlFloorHw: any;
  private __dispPaperMatteEbook: any;
  private __dispPolicySynced: any;
  private __dispRuntimeStatePresent: any;
  private __dispCie2015Active: any;
  private __dispCie2015Source: any;
  private __dispCie2015LutFile: any;
  private __dispDcHwSupported: any;
  private __dispFlatmodeHwSupported: any;
  private __dispDbiHwVal: any;
  private __dispAmbientCctK: any;
  private __dispRuntimePolicySynced: any;
  private __dispGalleryIdx: any;
  private __dispCalInfoOpen: any;

  constructor(parent: any, params: any, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, undefined, elmtId, extraInfo);
    this.bridge = new ControlBridge();
    this.obsList = [];
    if (typeof Scroller === "function") {
      try { this.scroller = new Scroller(); } catch (_e) { this.scroller = undefined; }
    }

    const st = this.bridge.loadState();
    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(getSafeLeftVp());
    this.__safeRightVp = this.mkObs(getSafeRightVp());
    this.__hostEmbedded = this.mkObs(getHostEmbedded());
    this.__darkMode = this.mkObs(getDarkMode());
    this.__activeSection = this.mkObs(getActiveSection());
    this.__headerCollapsed = this.mkObs(false);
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
    this.__battSummary = this.mkObs(this.formatBattSummary(st));
    this.__battSocText = this.mkObs("");
    this.__battModeText = this.mkObs("");
    this.__battModeAccent = this.mkObs("primary");
    this.__battTempText = this.mkObs("");
    this.__battHealthText = this.mkObs("");
    this.syncBattMetricCapsules(st);

    this.__usbDacBp = this.mkObs(st.usbDacBp);
    this.__spatial_dapDax3 = this.mkObs(st.spatial_dapDax3Profile);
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
      "实时运行态: " + (initAnCoOn ? "已开启，正在同步实时状态..." : "未启动，默认不常驻后台")
    );
    this.__ancoStatusBadgeText = this.mkObs(initAnCoOn ? "同步中" : "未启动");
    this.__ancoStatusBadgeTone = this.mkObs(initAnCoOn ? "info" : "neutral");
    this.__ancoFreezerShort = this.mkObs("未激活");
    this.__ancoOverlayShort = this.mkObs(formatGmsModeLabel(initGmsMode));
    this.__ancoPayShort = this.mkObs(initMiteePay ? "已开启" : "已关闭");
    this.__ancoBlockHint = this.mkObs("");
    this.__ancoShowRebootAction = this.mkObs(false);
    this.__ancoFreezerSummary = this.mkObs("省电冻结: 未激活");
    this.__ancoOverlaySummary = this.mkObs("扩展服务: " + formatGmsModeLabel(initGmsMode));
    this.__ancoPaySummary = this.mkObs("指纹支付: " + (initMiteePay ? "已开启" : "已关闭"));
    this.__ancoTechExpanded = this.mkObs(false);
    this.__ancoTechDetail = this.mkObs("扩展服务: " + formatGmsModeLabel(initGmsMode) + "，等待同步运行态诊断信息");

    this.__gameBridgeSummary = this.mkObs(this.formatGameBridgeSummary(st));

    this.__dispMultiScreenSameColor = this.mkObs(st.dispMultiScreenSameColor);
    this.__dispColorModePreset = this.mkObs(st.dispColorModePreset);
    this.__dispCie2015D75 = this.mkObs(st.dispCie2015D75);
    this.__dispTruetoneEnable = this.mkObs(st.dispTruetoneEnable);
    this.__dispDcEnable = this.mkObs(st.dispDcEnable);
    this.__dispDcBacklight = this.mkObs(st.dispDcBacklight);
    this.__dispGirPolicy = this.mkObs(st.dispGirPolicy);
    this.__dispDbiEnable = this.mkObs(st.dispDbiEnable);
    this.__dispDbiRaw = this.mkObs(st.dispDbiRaw);
    this.__dispNonblankBlFloorHw = this.mkObs(st.dispNonblankBlFloorHw);
    this.__dispPaperMatteEbook = this.mkObs(st.dispPaperMatteEbook);
    this.__dispPolicySynced = this.mkObs(st.dispPolicySynced);
    this.__dispRuntimeStatePresent = this.mkObs(st.dispRuntimeStatePresent);
    this.__dispCie2015Active = this.mkObs(st.dispCie2015Active);
    this.__dispCie2015Source = this.mkObs(st.dispCie2015Source);
    this.__dispCie2015LutFile = this.mkObs(st.dispCie2015LutFile);
    this.__dispDcHwSupported = this.mkObs(st.dispDcHwSupported);
    this.__dispFlatmodeHwSupported = this.mkObs(st.dispFlatmodeHwSupported);
    this.__dispDbiHwVal = this.mkObs(st.dispDbiHwVal);
    this.__dispAmbientCctK = this.mkObs(st.dispAmbientCctK);
    this.__dispRuntimePolicySynced = this.mkObs(st.dispRuntimePolicySynced);
    this.__dispGalleryIdx = this.mkObs(0);
    this.__dispCalInfoOpen = this.mkObs(false);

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
        this.scrollOffsetAcc = 0;
        this.__headerCollapsed.set(false);
        try {
          if (this.scroller && typeof this.scroller.scrollEdge === "function") {
            this.scroller.scrollEdge(0);
          }
        } catch (_e) {
        }
      }
      if (sec === "android_compat") {
        this.refreshAnCoLiveStatusAsync();
      }
    };
    addSectionListener(this.sectionListener);

    this.bridge.setFailClosedHook((err: string) => {
      if (!this.disposed) {
        this.bumpControlSync();
        this.setNotice("操作未通过安全校验，未修改设置: " + sanitizeUserMessage(err, "请求被拒绝"), true);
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

  private clearToastTimer(): void {
    if (this.toastTimer !== undefined) {
      try { clearTimeout(this.toastTimer); } catch (_e) {}
      this.toastTimer = undefined;
    }
  }

  aboutToDisappear(): void {
    this.disposed = true;
    this.clearToastTimer();
    removeSafeAreaListener(this.safeAreaListener);
    removeHostEmbeddedListener(this.hostEmbeddedListener);
    removeDarkModeListener(this.darkModeListener);
    removeSectionListener(this.sectionListener);
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    this.clearToastTimer();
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
      this.clearToastTimer();
      this.__bannerIsError.set(isError);
      this.__bannerNote.set(msg);
      if (msg.length > 0 && typeof setTimeout === "function") {
        this.toastTimer = setTimeout(() => {
          this.toastTimer = undefined;
          if (!this.disposed) {
            this.__bannerNote.set("");
            this.__bannerIsError.set(false);
          }
        }, isError ? 4200 : 2800);
      }
    }
  }

  private isDisplayColorModified(): boolean {
    return (
      !Boolean(this.__dispMultiScreenSameColor.get()) ||
      Number(this.__dispColorModePreset.get()) !== 0 ||
      Boolean(this.__dispCie2015D75.get()) ||
      Boolean(this.__dispTruetoneEnable.get()) ||
      Boolean(this.__dispDcEnable.get()) ||
      Number(this.__dispGirPolicy.get()) !== 2 ||
      !Boolean(this.__dispDbiEnable.get()) ||
      Boolean(this.__dispPaperMatteEbook.get()) ||
      Number(this.__dispNonblankBlFloorHw.get()) !== 0
    );
  }

  private resetDisplayColorDefaults(): void {
    const s = this.snapshotFromObs();
    s.dispMultiScreenSameColor = true;
    s.dispColorModePreset = 0;
    s.dispCie2015D75 = false;
    s.dispTruetoneEnable = false;
    s.dispDcEnable = false;
    s.dispDcBacklight = 0;
    s.dispGirPolicy = 2;
    s.dispDbiEnable = true;
    s.dispDbiRaw = 0;
    s.dispPaperMatteEbook = false;
    s.dispNonblankBlFloorHw = 0;
    const r = this.bridge.saveDisplayColor(s);
    if (r.ok) {
      this.refreshFromNative("已恢复小米屏幕多屏同色默认设置");
    } else {
      this.bumpControlSync();
    }
  }

  private getCie2015BadgeLabel(): string {
    const active = Boolean(this.__dispCie2015Active.get());
    const src = String(this.__dispCie2015Source.get() || "fallback_none");
    if (active && src === "persist") return "逐片校准已生效";
    if (active && src === "vendor_o2s") return "面板校准已生效";
    return "校准文件未就绪";
  }

  private isCie2015HonestReady(): boolean {
    const active = Boolean(this.__dispCie2015Active.get());
    const src = String(this.__dispCie2015Source.get() || "fallback_none");
    return active && (src === "persist" || src === "vendor_o2s");
  }

  private isWhitepointControlEnabled(): boolean {
    return Boolean(this.__dispMultiScreenSameColor.get()) &&
      (Number(this.__dispColorModePreset.get()) || 0) === 0;
  }

  private getCie2015DetailSummary(): string {
    const active = Boolean(this.__dispCie2015Active.get());
    const src = String(this.__dispCie2015Source.get() || "fallback_none");
    const rawLut = String(this.__dispCie2015LutFile.get() || "").trim();
    const lowLut = rawLut.toLowerCase();
    const lut = (rawLut.length > 0 && lowLut !== "none" && lowLut !== "null") ? rawLut : "";
    const rtPresent = Boolean(this.__dispRuntimeStatePresent.get());
    const synced = rtPresent
      ? Boolean(this.__dispRuntimePolicySynced.get())
      : Boolean(this.__dispPolicySynced.get());
    let srcLabel = "未检测到可用校准文件";
    if (src === "persist") srcLabel = "机身出厂逐片校准";
    else if (src === "vendor_o2s") srcLabel = "原厂面板预设校准库";
    const lutPart = lut.length > 0 ? ("，当前校准表：" + lut) : "";
    if (active && (src === "persist" || src === "vendor_o2s")) {
      return "校准来源：" + srcLabel + lutPart + (synced ? "，当前策略已实时同步至显示管线。" : "，等待显示管线完成下次同步。");
    }
    return "当前未检测到已生效的 CIE 2015 3D 色彩校准表（来源：" + srcLabel + "）。切换白点风格与色彩模式需后端校准表就绪后方可完全生效，本页不会伪装已生效。";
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

  private updateScrollCollapse(yOffset: number): void {
    if (!this.disposed) {
      const next = Number(yOffset) > 6;
      if (Boolean(this.__headerCollapsed.get()) !== next) {
        this.__headerCollapsed.set(next);
      }
    }
  }

  private syncBattMetricCapsules(st: ControlCenterState): void {
    const socText = st.guardOnline ? (String(st.battPct) + "%") : "读取中";
    const tempText = st.guardOnline ? ((st.battTempDeciC / 10.0).toFixed(1) + " °C") : "--";
    /* De-duplicated semantic power state (never repeats the current SOC percentage like "100% 充满") */
    let modeText = "标准供电";
    let modeAccent = "primary";
    if (!st.guardOnline) {
      modeText = "保护待连接";
      modeAccent = "secondary";
    } else if (st.bypassActiveLive) {
      modeText = "旁路直供中";
      modeAccent = "success";
    } else if (st.bypassArmedLive) {
      modeText = "上限保护就绪";
      modeAccent = "accent";
    } else if (st.battPct >= 100) {
      modeText = "已充满";
      modeAccent = "success";
    } else {
      modeText = String(st.powerCapW || 90) + "W 充电策略";
      modeAccent = "primary";
    }
    const healthText = (st.guardOnline && st.battHealthPct > 0 && st.battHealthPct <= 100)
      ? (String(st.battHealthPct) + "%")
      : "--";
    this.__battSocText.set(socText);
    this.__battModeText.set(modeText);
    this.__battModeAccent.set(modeAccent);
    this.__battTempText.set(tempText);
    this.__battHealthText.set(healthText);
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
      return "待命（" + String(st.gameBridgeRateHz || 135) + "Hz）";
    }
    return "生效中（" + String(st.gameBridgeRateHz) + "Hz）";
  }

  private formatAudioBackendSummary(st: ControlCenterState): string {
    const uiIdx = (st.spatial_dapDax3Profile >= 0 && st.spatial_dapDax3Profile < SPATIAL_DAP_LABELS.length)
      ? st.spatial_dapDax3Profile
      : 0;
    if (!st.audioBackendConfirmed) {
      return "音频配置已保存（" + SPATIAL_DAP_LABELS[uiIdx] + "），音频服务就绪后自动同步。";
    }
    const ackIdx = (st.audioBackendSpatialDapDax3Profile >= 0 && st.audioBackendSpatialDapDax3Profile < SPATIAL_DAP_LABELS.length)
      ? st.audioBackendSpatialDapDax3Profile
      : 0;
    return "音频配置已同步生效（当前模式：" + SPATIAL_DAP_LABELS[ackIdx] + "）。";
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

    s.usbDacBp = this.__usbDacBp.get();
    s.spatial_dapDax3Profile = this.__spatial_dapDax3.get();
    s.spatial_dapDax3DspProfile = dax3UiToDsp(s.spatial_dapDax3Profile);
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

    s.purityMask = this.__purityMask.get();
    s.offlineNlp = this.__offlineNlp.get();

    s.physicalPowerKeyStock = true;

    s.dispMultiScreenSameColor = Boolean(this.__dispMultiScreenSameColor.get());
    s.dispColorModePreset = Math.max(0, Math.min(3, Math.round(Number(this.__dispColorModePreset.get()) || 0)));
    s.dispCie2015D75 = Boolean(this.__dispCie2015D75.get());
    s.dispTruetoneEnable = Boolean(this.__dispTruetoneEnable.get());
    s.dispDcEnable = Boolean(this.__dispDcEnable.get());
    s.dispDcBacklight = Number(this.__dispDcBacklight.get());
    s.dispGirPolicy = Number(this.__dispGirPolicy.get());
    s.dispDbiEnable = Boolean(this.__dispDbiEnable.get());
    s.dispDbiRaw = Number(this.__dispDbiRaw.get());
    s.dispNonblankBlFloorHw = Number(this.__dispNonblankBlFloorHw.get());
    s.dispPaperMatteEbook = Boolean(this.__dispPaperMatteEbook.get());
    return s;
  }

  private applyAnCoLiveSummary(st: AnCoCombinedStatus): void {
    const liveOn = Boolean(
      st.containerEnabledParam ||
      (st.nativeStatus.present && st.nativeStatus.running) ||
      (st.fusionState && st.fusionState.available && st.fusionState.containerStarted)
    );
    this.__ancoLiveEnabled.set(liveOn);

    let runDesc = "未启动，默认不常驻后台";
    let badgeText = "未启动";
    let badgeTone = "neutral";
    let pidText = "";
    if (st.nativeStatus.present) {
      const n = st.nativeStatus;
      pidText = n.containerPid > 0 ? ("运行中，进程号 " + String(n.containerPid)) : "";
      if (n.running) {
        runDesc = n.frozen ? "运行中（已冻结省电）" : (n.bootCompleted ? "运行中（已就绪）" : "正在启动");
        badgeText = n.frozen ? "已冻结" : (n.bootCompleted ? "运行中" : "启动中");
        badgeTone = n.bootCompleted ? "success" : "info";
      } else {
        runDesc = "未运行（待机）";
        badgeText = "未启动";
        badgeTone = "neutral";
      }
    } else if (st.fusionState && st.fusionState.available) {
      runDesc = formatFusionRunningStatusLabel(st.fusionState.runningStatus);
      if (st.fusionState.containerStarted) {
        badgeText = "运行中";
        badgeTone = "success";
      } else if (st.fusionState.runningStatus === 2) {
        badgeText = "需重启";
        badgeTone = "warn";
      }
    } else if (st.containerEnabledParam) {
      runDesc = "已请求开启，等待运行状态返回";
      badgeText = "启动中";
      badgeTone = "info";
    }

    const frzDesc = st.freezerStatus.present
      ? formatFreezerStateLabel(st.freezerStatus.state)
      : "未激活";
    this.__ancoRuntimeSummary.set("实时运行态: " + runDesc);
    this.__ancoStatusBadgeText.set(badgeText);
    this.__ancoStatusBadgeTone.set(badgeTone);
    this.__ancoFreezerShort.set(frzDesc);
    this.__ancoFreezerSummary.set("省电冻结: " + frzDesc);

    const gmsLive = st.gmsOverlayStatus.present
      ? formatGmsModeLabel(st.gmsOverlayStatus.mode) +
        (st.gmsOverlayStatus.mode !== st.gmsModeParamValue ? ("（待重启切换至 " + formatGmsModeLabel(st.gmsModeParamValue) + "）") : "")
      : formatGmsModeLabel(st.gmsModeParamValue);
    this.__ancoOverlayShort.set(formatGmsModeLabel(st.gmsOverlayStatus.present ? st.gmsOverlayStatus.mode : st.gmsModeParamValue));
    this.__ancoOverlaySummary.set("扩展服务: " + gmsLive);
    const payShort = st.miteePayEnabledParam ? "已开启" : "已关闭";
    this.__ancoPayShort.set(payShort);
    this.__ancoPaySummary.set("指纹支付: " + payShort);
    this.__ancoTechDetail.set(
      (pidText.length > 0
        ? (pidText + "，图形与编解码加速由系统统一调度")
        : "未启动时不占用后台资源，图形与编解码加速由系统统一调度") +
      "；扩展服务: " + gmsLive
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
    this.__ancoStatusBadgeText.set("处理中");
    this.__ancoStatusBadgeTone.set("info");
    this.__ancoBlockHint.set("");
    this.__ancoShowRebootAction.set(false);
    this.setNotice(nextEnabled ? "正在启动安卓方案..." : "正在停止安卓方案...", false);
    this.bridge.getAnCoFusionBridge().setContainerEnableAsync(nextEnabled).then((res) => {
      if (this.disposed) return;
      this.__ancoActionBusy.set(false);
      if (res.ok) {
        this.__ancoLiveEnabled.set(nextEnabled);
        this.__ancoBlockHint.set("");
        this.__ancoShowRebootAction.set(false);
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
        const cleanMsg = sanitizeUserMessage(res.message, "当前无法完成切换，请稍后重试");
        const needsReboot = (res.code === 1013 || cleanMsg.indexOf("重启") >= 0);
        this.__ancoBlockHint.set(cleanMsg);
        this.__ancoShowRebootAction.set(needsReboot);
        this.setNotice("操作未生效：" + cleanMsg, true);
      }
      this.refreshAnCoLiveStatusAsync();
    }).catch(() => {
      if (!this.disposed) {
        this.__ancoActionBusy.set(false);
        this.__ancoLiveEnabled.set(prevEnabled);
        this.bumpControlSync();
        this.__ancoBlockHint.set("控制请求异常，已保持原有状态");
        this.__ancoShowRebootAction.set(false);
        this.setNotice("控制请求异常，已保持原状态", true);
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
    this.__battSummary.set(this.formatBattSummary(st));
    this.syncBattMetricCapsules(st);

    this.__usbDacBp.set(st.usbDacBp);
    this.__spatial_dapDax3.set(st.spatial_dapDax3Profile);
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

    this.__purityMask.set(st.purityMask);
    this.__offlineNlp.set(st.offlineNlp);
    this.__legacyGnssOrphan.set(st.legacyGnssNlpOrphan);

    this.__gameBridgeSummary.set(this.formatGameBridgeSummary(st));

    this.__dispMultiScreenSameColor.set(st.dispMultiScreenSameColor);
    this.__dispColorModePreset.set(st.dispColorModePreset);
    this.__dispCie2015D75.set(st.dispCie2015D75);
    this.__dispTruetoneEnable.set(st.dispTruetoneEnable);
    this.__dispDcEnable.set(st.dispDcEnable);
    this.__dispDcBacklight.set(st.dispDcBacklight);
    this.__dispGirPolicy.set(st.dispGirPolicy);
    this.__dispDbiEnable.set(st.dispDbiEnable);
    this.__dispDbiRaw.set(st.dispDbiRaw);
    this.__dispNonblankBlFloorHw.set(st.dispNonblankBlFloorHw);
    this.__dispPaperMatteEbook.set(st.dispPaperMatteEbook);
    this.__dispPolicySynced.set(st.dispPolicySynced);
    this.__dispRuntimeStatePresent.set(st.dispRuntimeStatePresent);
    this.__dispCie2015Active.set(st.dispCie2015Active);
    this.__dispCie2015Source.set(st.dispCie2015Source);
    this.__dispCie2015LutFile.set(st.dispCie2015LutFile);
    this.__dispDcHwSupported.set(st.dispDcHwSupported);
    this.__dispFlatmodeHwSupported.set(st.dispFlatmodeHwSupported);
    this.__dispDbiHwVal.set(st.dispDbiHwVal);
    this.__dispAmbientCctK.set(st.dispAmbientCctK);
    this.__dispRuntimePolicySynced.set(st.dispRuntimePolicySynced);

    this.__draftSliderKey.set("");
    this.setNotice(note, false);
  }

  private renderBattMetricTile(
    getDark: () => boolean,
    label: string,
    getValue: () => string,
    getValueColor?: (th: ThemePalette) => string
  ): void {
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 4 });
      Column.layoutWeight(1);
      Column.flexShrink(1);
      Column.padding({ left: 12, right: 12, top: 10, bottom: 10 });
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(INNER_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(label);
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(getValue());
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(getValueColor ? getValueColor(th) : th.textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Column.pop();
  }

  private renderAnCoStatusChip(
    getDark: () => boolean,
    label: string,
    getValue: () => string
  ): void {
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 3 });
      Column.layoutWeight(1);
      Column.flexShrink(1);
      Column.padding({ left: 10, right: 10, top: 8, bottom: 8 });
      Column.backgroundColor(th.surfaceBg);
      Column.borderRadius(12);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(label);
      Text.width("100%");
      Text.fontSize(11);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(getValue());
      Text.width("100%");
      Text.fontSize(13);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Column.pop();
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
      Stack.create({ alignContent: Alignment.TopStart });
      Stack.width("100%");
      Stack.height("100%");
      Stack.backgroundColor(th.pageBg);
    }, Stack);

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

    /* ==================== Hub View (Native Grouped Settings Cards, zero promo banner, zero layout-pushing top banner) ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.visibility(this.__activeSection.get() === "hub" ? Visibility.Visible : Visibility.None);
    }, Column);

    for (let gi = 0; gi < SECTION_GROUPS.length; ++gi) {
      const grp = SECTION_GROUPS[gi];
      this.observeComponentCreation2(() => {
        Column.create({ space: 6 });
        Column.width("100%");
      }, Column);

      renderGroupHeader(this, getDark, grp.title, gi === 0 ? 0 : 4);

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Column.create();
        Column.width("100%");
        Column.padding({ top: 4, bottom: 4 });
        Column.backgroundColor(th.cardBg);
        Column.borderRadius(CARD_RADIUS);
        Column.clip(true);
      }, Column);

      for (let si = 0; si < grp.items.length; ++si) {
        const meta = grp.items[si];
        if (si > 0) {
          renderDivider(this, getDark, NAV_ICON_DIVIDER_INDENT, 16);
        }
        renderNavRow(this, {
          getDark,
          symbolId: meta.symbolId,
          getIconBg: meta.getIconBg,
          getIconFg: meta.getIconFg,
          title: meta.title,
          subtitle: meta.subtitle,
          trailingBadgeText: meta.integratedInSettings ? "已融入系统设置" : undefined,
          trailingBadgeTone: "info",
          titleMaxLines: 1,
          subtitleMaxLines: 1,
          onClick: () => { navigateToSection(meta.id); }
        });
      }
      Column.pop();
      Column.pop();
    }
    Column.pop();

    /* ==================== Section 1: battery ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.visibility(this.isSectionVisible("battery") ? Visibility.Visible : Visibility.None);
    }, Column);

    /* 2x2 Native Metric Capsule Grid (eliminates pipe string & orphan % line wrap) */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(12);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
    }, Column);
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);
    this.renderBattMetricTile(getDark, "当前电量", () => String(this.__battSocText.get()));
    this.renderBattMetricTile(
      getDark,
      "供电状态",
      () => String(this.__battModeText.get()),
      (th) => {
        const acc = String(this.__battModeAccent.get() || "primary");
        if (acc === "success") return th.successText;
        if (acc === "accent") return th.accent;
        if (acc === "secondary") return th.textSecondary;
        return th.textPrimary;
      }
    );
    Row.pop();
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);
    this.renderBattMetricTile(getDark, "电池温度", () => String(this.__battTempText.get()));
    this.renderBattMetricTile(getDark, "电池健康度", () => String(this.__battHealthText.get()));
    Row.pop();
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
      tickLabels: ["80%", "90%", "100%"],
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
      subtitle: "按需限制峰值输入功率，降低充电发热",
      min: 0,
      max: CAP_W_VALS.length - 1,
      step: 1,
      showSteps: true,
      tickLabels: ["30W", "45W", "67W", "90W"],
      getValue: () => powerCapToIndex(Number(this.__powerCapW.get())),
      getDisplayValue: () => this.sliderDisplayVal("power_cap", powerCapToIndex(Number(this.__powerCapW.get()))),
      formatValue: (idx) => String(CAP_W_VALS[Math.max(0, Math.min(CAP_W_VALS.length - 1, Math.round(idx)))]) + "W",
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
        if (!next && s.chargeLimit < 100) s.chargeLimit = 100;
        this.sliderClearDraft("charge_limit");
        if (this.bridge.saveBattery(s)) {
          this.refreshFromNative(next
            ? ("已开启日常旁路供电（充电上限 " + String(s.chargeLimit) + "%）")
            : "已关闭日常旁路供电，充电上限已恢复 100%");
          this.bumpControlSync();
        } else {
          this.bumpControlSync();
        }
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
      subtitle: "电量达到此值且连接充电器时启用",
      min: 20,
      max: 95,
      step: 5,
      tickLabels: ["20%", "50%", "80%", "95%"],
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
      Text.create("当前音效模式: " + dLabel);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    renderSegmentedControl(this, {
      getDark,
      compact: true,
      items: SPATIAL_DAP_LABELS.map((lbl, didx) => ({
        label: lbl,
        isSelected: () => this.__spatial_dapDax3.get() === didx,
        onSelect: () => {
          const s = this.snapshotFromObs();
          s.spatial_dapDax3Profile = didx;
          if (this.bridge.saveAudioHaptics(s, AH_FIELD_AUDIO)) {
            this.refreshFromNative("空间音效全景声已设为: " + SPATIAL_DAP_LABELS[didx]);
          }
        }
      }))
    });
    Column.pop();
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
          this.refreshFromNative("已发送头部追踪居中指令");
        }
      });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const active = Boolean(this.__btSpatialEnable.get() && this.__btHeadTrackerEnable.get());
      Text.create("头部追踪重新居中");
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
      const baseIdx = rowIdx * 3;
      renderSegmentedControl(this, {
        getDark,
        compact: true,
        items: [0, 1, 2].map((colIdx) => {
          const pidx = baseIdx + colIdx;
          return {
            label: HAP_PRESET_NAMES[pidx],
            isSelected: () => this.__hapPreset.get() === pidx,
            onSelect: () => {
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
          };
        })
      });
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
      tickLabels: ["0%", "32%", "64%"],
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
      tickLabels: ["0%", "32%", "64%"],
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
      tickLabels: ["4.5ms", "8.0ms", "12.0ms"],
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
      tickLabels: ["-8Hz", "0Hz", "+8Hz"],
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
      tickLabels: ["关闭", "轻度", "标准", "强效"],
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
    Column.pop();

    renderGroupHeader(this, getDark, "游戏触控");
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Row.create({ space: 12 });
      Row.width("100%");
      Row.constraintSize({ minHeight: 52 });
      Row.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Row.backgroundColor(th.cardBg);
      Row.borderRadius(CARD_RADIUS);
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("游戏触控增强状态");
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__gameBridgeSummary.get()));
      Text.flexShrink(0);
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Normal);
      Text.fontColor(th.textSecondary);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Row.pop();

    this.renderFooterNote(getDark, "已同步至“设置 > 关怀和无障碍 > 触控辅助”。");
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

    /* Colored status capsule header + compact 3-chip summary row */
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 14, bottom: 14 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Row.create({ space: 10 });
      Row.width("100%");
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("安卓兼容环境");
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const tone = String(this.__ancoStatusBadgeTone.get() || "neutral");
      const bg = tone === "success"
        ? th.badgeSuccessBg
        : (tone === "warn" ? th.badgeWarnBg : (tone === "info" ? th.badgeInfoBg : th.badgeNeutralBg));
      Row.create({ space: 6 });
      Row.flexShrink(0);
      Row.padding({ left: 10, right: 10, top: 4, bottom: 4 });
      Row.backgroundColor(bg);
      Row.borderRadius(12);
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const tone = String(this.__ancoStatusBadgeTone.get() || "neutral");
      const dotCol = tone === "success"
        ? th.badgeSuccessFg
        : (tone === "warn" ? th.badgeWarnFg : (tone === "info" ? th.badgeInfoFg : th.badgeNeutralFg));
      Column.create();
      Column.width(7);
      Column.height(7);
      Column.borderRadius(4);
      Column.backgroundColor(dotCol);
    }, Column);
    Column.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const tone = String(this.__ancoStatusBadgeTone.get() || "neutral");
      const fg = tone === "success"
        ? th.badgeSuccessFg
        : (tone === "warn" ? th.badgeWarnFg : (tone === "info" ? th.badgeInfoFg : th.badgeNeutralFg));
      Text.create(String(this.__ancoStatusBadgeText.get() || "未启动"));
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(fg);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Row.pop();
    Row.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__ancoRuntimeSummary.get()));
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
    }, Row);
    this.renderAnCoStatusChip(getDark, "省电冻结", () => String(this.__ancoFreezerShort.get()));
    this.renderAnCoStatusChip(getDark, "扩展服务", () => String(this.__ancoOverlayShort.get()));
    this.renderAnCoStatusChip(getDark, "指纹支付", () => String(this.__ancoPayShort.get()));
    Row.pop();

    /* Actionable inline guidance banner ONLY on persistent blocking errors (e.g. reboot required) */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const hint = String(this.__ancoBlockHint.get() || "");
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding({ left: 12, right: 12, top: 10, bottom: 10 });
      Column.backgroundColor(th.warningBg);
      Column.borderRadius(12);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(hint.length > 0 ? Visibility.Visible : Visibility.None);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__ancoBlockHint.get() || ""));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.warningText);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const showRb = Boolean(this.__ancoShowRebootAction.get());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.constraintSize({ minHeight: 34 });
      Button.padding({ left: 14, right: 14, top: 6, bottom: 6 });
      Button.backgroundColor(th.cardBg);
      Button.borderRadius(12);
      Button.visibility(showRb ? Visibility.Visible : Visibility.None);
      Button.onClick(() => { this.pushRouteSafe("pages/PowerDialog", "打开高级电源菜单失败"); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("前往重启菜单");
      Text.fontSize(13);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();
    Column.pop();

    Column.pop();
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "安卓方案运行总开关",
      subtitle: () => (this.bridge.getAnCoFusionBridge().isOfficialFusionNapiAvailable()
        ? "默认关闭且不常驻后台，开启后可运行安卓应用"
        : "系统融合服务未就绪，暂不可开启"),
      getIsOn: () => Boolean(this.__ancoLiveEnabled.get()),
      getEnabled: () => (!Boolean(this.__ancoActionBusy.get()) &&
        this.bridge.getAnCoFusionBridge().isOfficialFusionNapiAvailable()),
      onToggle: () => { this.toggleAnCoLiveAsync(); }
    });
    renderDivider(this, getDark);

    renderNavRow(this, {
      getDark,
      title: "安卓容器详细管理",
      subtitle: "冻结省电、扩展服务与应用管理",
      onClick: () => { this.pushRouteSafe("pages/AnCoPlanBPage", "打开安卓容器详细管理失败"); }
    });
    renderDivider(this, getDark);

    renderNavRow(this, {
      getDark,
      title: "诊断详情",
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
      subtitle: "关机、重启或进入恢复模式",
      onClick: () => { this.pushRouteSafe("pages/PowerDialog", "打开高级电源菜单失败"); }
    });
    renderDivider(this, getDark, NAV_ICON_DIVIDER_INDENT, 16);

    renderNavRow(this, {
      getDark,
      symbolId: SYS_SYMBOL.arrow_down_circle,
      getIconBg: (th) => th.iconGreenBg,
      getIconFg: (th) => th.iconGreenFg,
      title: "软件更新",
      subtitle: "在线检查、本地安装包校验与系统更新",
      onClick: () => { this.pushRouteSafe("ota/SoftwareUpdatePage", "打开软件更新页面失败"); }
    });
    renderDivider(this, getDark, NAV_ICON_DIVIDER_INDENT, 16);

    renderNavRow(this, {
      getDark,
      symbolId: SYS_SYMBOL.lock_shield_fill,
      getIconBg: (th) => th.iconTealBg,
      getIconFg: (th) => th.iconTealFg,
      title: "本地加密备份与恢复",
      subtitle: "加密备份、恢复与外置存储迁移",
      onClick: () => { this.pushRouteSafe("pages/LocalBackupPage", "打开本地加密备份与恢复页面失败"); }
    });
    renderDivider(this, getDark, NAV_ICON_DIVIDER_INDENT, 16);

    renderNavRow(this, {
      getDark,
      symbolId: SYS_SYMBOL.square_fill_grid_2x2,
      getIconBg: (th) => th.iconIndigoBg,
      getIconFg: (th) => th.iconIndigoFg,
      title: "eSIM 实体卡管理",
      subtitle: "扫码写卡、双卡槽状态与号码管理",
      onClick: () => { this.pushRouteSafe("euicc/EuiccManagerPage", "打开 eSIM 实体卡管理页面失败"); }
    });
    renderDivider(this, getDark, NAV_ICON_DIVIDER_INDENT, 16);

    renderNavRow(this, {
      getDark,
      symbolId: SYS_SYMBOL.doc_text_fill,
      getIconBg: (th) => th.iconBlueBg,
      getIconFg: (th) => th.iconBlueFg,
      title: "问题反馈与诊断日志",
      subtitle: "本地脱敏导出日志与反馈模板",
      onClick: () => { this.pushRouteSafe("pages/FeedbackLogPage", "打开问题反馈与日志页面失败"); }
    });
    Column.pop();

    this.renderFooterNote(getDark, "物理电源键永久保留原厂关机菜单，高级重启仅在此入口操作。");
    Column.pop();

    /* ==================== Section 7: display_color (D5 小米屏幕多屏同色) ==================== */
    this.observeComponentCreation2(() => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.visibility(this.isSectionVisible("display_color") ? Visibility.Visible : Visibility.None);
    }, Column);

    /* Block 1: 196vp Wide-Gamut Color Calibration Preview Gallery Card */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Stack.create({ alignContent: Alignment.TopStart });
      Stack.width("100%");
      Stack.height(DISPLAY_GALLERY_HEIGHT_VP);
      Stack.backgroundColor(th.surfaceBg);
      Stack.borderRadius(CARD_RADIUS);
      Stack.clip(true);
    }, Stack);

    /* Leaf Image component (strictly NO Image.pop() in .130 SP10 ArkUI) */
    this.observeComponentCreation2(() => {
      const rawIdx = Number(this.__dispGalleryIdx.get()) || 0;
      const idx = (rawIdx >= 0 && rawIdx < DISPLAY_GALLERY_ITEMS.length) ? rawIdx : 0;
      const fitCover = (typeof ImageFit !== "undefined" && typeof ImageFit.Cover === "number")
        ? ImageFit.Cover
        : 1;
      Image.create(rawfileResource(DISPLAY_GALLERY_ITEMS[idx].rawfile));
      Image.width("100%");
      Image.height(DISPLAY_GALLERY_HEIGHT_VP);
      if (typeof Image.objectFit === "function") {
        Image.objectFit(fitCover);
      }
      if (typeof Image.draggable === "function") {
        Image.draggable(false);
      }
    }, Image);

    /* Overlay layer: top-right honest CIE 2015 status pill + bottom gradient switcher */
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.height(DISPLAY_GALLERY_HEIGHT_VP);
      Column.justifyContent(FlexAlign.SpaceBetween);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    /* Top-right honest calibration status badge (NEVER fakes active when fallback_none/inactive) */
    this.observeComponentCreation2(() => {
      Row.create();
      Row.width("100%");
      Row.padding({ left: 12, right: 12, top: 10, bottom: 0 });
      Row.justifyContent(FlexAlign.End);
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.padding({ left: 10, right: 10, top: 5, bottom: 5 });
      Button.backgroundColor(th.toastBg);
      Button.borderRadius(14);
      Button.onClick(() => {
        this.__dispCalInfoOpen.set(!Boolean(this.__dispCalInfoOpen.get()));
      });
    }, Button);
    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const ready = this.isCie2015HonestReady();
      Column.create();
      Column.width(7);
      Column.height(7);
      Column.borderRadius(4);
      Column.backgroundColor(ready ? th.iconGreenBg : th.iconOrangeBg);
    }, Column);
    Column.pop();
    this.observeComponentCreation2(() => {
      Text.create(this.getCie2015BadgeLabel());
      Text.fontSize(11);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#FFFFFF");
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Row.pop();
    Button.pop();
    Row.pop();

    /* Bottom gradient scrim with active reference label & 3-image pill switcher */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const dirBot = (typeof GradientDirection !== "undefined" && typeof GradientDirection.Bottom === "number")
        ? GradientDirection.Bottom
        : 3;
      Row.create({ space: 8 });
      Row.width("100%");
      Row.padding({ left: 14, right: 12, top: 18, bottom: 10 });
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
      if (typeof Row.linearGradient === "function") {
        Row.linearGradient({
          direction: dirBot,
          colors: [
            ["#00000000", 0.0],
            [th.galleryScrimBottom, 0.35],
            [th.galleryScrimBottom, 1.0]
          ]
        });
      }
    }, Row);
    this.observeComponentCreation2(() => {
      const rawIdx = Number(this.__dispGalleryIdx.get()) || 0;
      const idx = (rawIdx >= 0 && rawIdx < DISPLAY_GALLERY_ITEMS.length) ? rawIdx : 0;
      const pIdx = Math.max(0, Math.min(COLOR_MODE_LABELS.length - 1, Number(this.__dispColorModePreset.get()) || 0));
      const modeCaption = (!Boolean(this.__dispMultiScreenSameColor.get()) && pIdx === 0)
        ? "多屏同色已关闭"
        : COLOR_MODE_LABELS[pIdx];
      Text.create(DISPLAY_GALLERY_ITEMS[idx].title + " | " + modeCaption);
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#FFFFFF");
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Row.create({ space: 4 });
      Row.flexShrink(0);
      Row.padding(3);
      Row.backgroundColor(th.toastBg);
      Row.borderRadius(14);
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    for (let gi = 0; gi < DISPLAY_GALLERY_ITEMS.length; ++gi) {
      const gidx = gi;
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const active = (Number(this.__dispGalleryIdx.get()) || 0) === gidx;
        Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
        Button.constraintSize({ minWidth: 38, minHeight: 24 });
        Button.padding({ left: 8, right: 8, top: 3, bottom: 3 });
        Button.backgroundColor(active ? th.galleryChipActiveBg : "#00000000");
        Button.borderRadius(11);
        Button.onClick(() => { this.__dispGalleryIdx.set(gidx); });
      }, Button);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const active = (Number(this.__dispGalleryIdx.get()) || 0) === gidx;
        Text.create(DISPLAY_GALLERY_ITEMS[gidx].shortLabel);
        Text.fontSize(11);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(active ? FontWeight.Medium : FontWeight.Normal);
        Text.fontColor(active ? th.galleryChipActiveFg : "#FFFFFF");
        Text.textAlign(TextAlign.Center);
        Text.maxLines(1);
      }, Text);
      Text.pop();
      Button.pop();
    }
    Row.pop();
    Row.pop();

    Column.pop();
    Stack.pop();

    /* Expandable honest CIE 2015 calibration explanation panel when tapping status badge */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const open = Boolean(this.__dispCalInfoOpen.get());
      const ready = this.isCie2015HonestReady();
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Column.backgroundColor(ready ? th.badgeSuccessBg : th.badgeWarnBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(open ? Visibility.Visible : Visibility.None);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const ready = this.isCie2015HonestReady();
      Text.create(this.getCie2015DetailSummary());
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(ready ? th.badgeSuccessFg : th.badgeWarnFg);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    /* Block 2: Group 小米屏幕多屏同色 */
    this.observeComponentCreation2(() => {
      Column.create({ space: 6 });
      Column.width("100%");
    }, Column);
    renderGroupHeader(this, getDark, "小米屏幕多屏同色", 0);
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
      title: "小米屏幕多屏同色",
      subtitle: "基于 CIE 2015 逐片出厂校准，与其他小米设备保持一致观感",
      getIsOn: () => Boolean(this.__dispMultiScreenSameColor.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.dispMultiScreenSameColor = next;
        if (!next && s.dispColorModePreset === 0) {
          s.dispColorModePreset = 3;
        } else if (next) {
          s.dispColorModePreset = 0;
        }
        const r = this.bridge.saveDisplayColor(s);
        if (r.ok) {
          this.refreshFromNative("");
          if (next) {
            this.setNotice(
              this.isCie2015HonestReady()
                ? "已开启小米屏幕多屏同色"
                : "多屏同色偏好已保存，待校准就绪生效",
              false
            );
          } else {
            this.setNotice("已关闭小米屏幕多屏同色", false);
          }
        } else {
          this.bumpControlSync();
        }
      }
    });
    renderDivider(this, getDark);

    /* 4-way Color Mode Preset Segmented Control */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("色彩模式");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const pi = Math.max(0, Math.min(COLOR_MODE_DESCS.length - 1, Number(this.__dispColorModePreset.get()) || 0));
      const desc = (!Boolean(this.__dispMultiScreenSameColor.get()) && pi === 0)
        ? "小米屏幕多屏同色已关闭，可选择下方预设或重新开启多屏同色"
        : COLOR_MODE_DESCS[pi];
      Text.create(desc);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    renderSegmentedControl(this, {
      getDark,
      items: COLOR_MODE_LABELS.map((lbl, pidx) => ({
        label: lbl,
        isSelected: () => {
          const curPreset = Number(this.__dispColorModePreset.get()) || 0;
          if (pidx === 0) {
            return Boolean(this.__dispMultiScreenSameColor.get()) && curPreset === 0;
          }
          return curPreset === pidx;
        },
        onSelect: () => {
          const s = this.snapshotFromObs();
          s.dispColorModePreset = pidx;
          if (pidx === 0) {
            s.dispMultiScreenSameColor = true;
          }
          const r = this.bridge.saveDisplayColor(s);
          if (r.ok) {
            this.refreshFromNative("");
            if (pidx === 0 && !this.isCie2015HonestReady()) {
              this.setNotice("专业原色偏好已保存，待校准就绪生效", false);
            } else {
              this.setNotice("色彩模式已切换为: " + COLOR_MODE_LABELS[pidx], false);
            }
          } else {
            this.bumpControlSync();
          }
        }
      }))
    });
    Column.pop();
    renderDivider(this, getDark);

    /* Whitepoint style D65 / D75 native recessed segmented control */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const enabled = this.isWhitepointControlEnabled();
      Text.create("多屏同色白点风格");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(enabled ? th.textPrimary : th.disabledText);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const multiOn = Boolean(this.__dispMultiScreenSameColor.get());
      const pIdx = Math.max(0, Math.min(COLOR_MODE_LABELS.length - 1, Number(this.__dispColorModePreset.get()) || 0));
      const enabled = this.isWhitepointControlEnabled();
      const isD75 = Boolean(this.__dispCie2015D75.get());
      const ready = this.isCie2015HonestReady();
      let sub = "";
      if (!multiOn) {
        sub = "开启小米屏幕多屏同色后可切换白点风格";
      } else if (pIdx !== 0) {
        sub = "当前为" + COLOR_MODE_LABELS[pIdx] + "模式，切换至专业原色后可调节 D65/D75 白点风格";
      } else if (ready) {
        sub = isD75 ? "当前白点风格: 清透冷白 (D75)" : "当前白点风格: 标准暖白 (D65)";
      } else {
        sub = isD75 ? "已选偏好: 清透冷白 (D75)，待校准就绪生效" : "已选偏好: 标准暖白 (D65)，待校准就绪生效";
      }
      Text.create(sub);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(enabled ? th.textSecondary : th.disabledText);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    renderSegmentedControl(this, {
      getDark,
      getEnabled: () => this.isWhitepointControlEnabled(),
      items: CIE2015_LABELS.map((lbl, ci) => {
        const wantD75 = ci === 1;
        return {
          label: lbl,
          isSelected: () => Boolean(this.__dispCie2015D75.get()) === wantD75,
          onSelect: () => {
            if (!this.isWhitepointControlEnabled()) {
              this.setNotice(
                !Boolean(this.__dispMultiScreenSameColor.get())
                  ? "请先开启小米屏幕多屏同色后再切换白点风格"
                  : "仅专业原色模式下支持切换 D65/D75 白点风格",
                true
              );
              return;
            }
            const s = this.snapshotFromObs();
            s.dispCie2015D75 = wantD75;
            const r = this.bridge.saveDisplayColor(s);
            if (r.ok) {
              this.refreshFromNative("");
              if (this.isCie2015HonestReady()) {
                this.setNotice("多屏同色白点已切换为: " + CIE2015_LABELS[ci], false);
              } else {
                this.setNotice("偏好已保存，待校准就绪生效（" + CIE2015_LABELS[ci] + "）", false);
              }
            } else {
              this.bumpControlSync();
            }
          }
        };
      })
    });
    Column.pop();
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "环境色温自适应",
      subtitle: () => {
        const on = Boolean(this.__dispTruetoneEnable.get());
        const cct = Number(this.__dispAmbientCctK.get()) || 0;
        if (!on) return "结合环境光动态微调屏幕白点，呈现更自然观感";
        if (cct >= 1000) return "已开启，当前环境色温 " + String(cct) + "K，正随环境光动态微调白点";
        return "已开启，与系统自然色温协同调节";
      },
      getIsOn: () => Boolean(this.__dispTruetoneEnable.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.dispTruetoneEnable = next;
        const r = this.bridge.saveDisplayColor(s);
        if (r.ok) this.refreshFromNative(next ? "已开启环境色温自适应" : "已关闭环境色温自适应");
        else this.bumpControlSync();
      }
    });
    Column.pop();
    Column.pop();

    /* Block 3: Group 护眼调光与硬件校准 */
    this.observeComponentCreation2(() => {
      Column.create({ space: 6 });
      Column.width("100%");
    }, Column);
    renderGroupHeader(this, getDark, "护眼调光与硬件校准", 0);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.padding({ top: 4, bottom: 4 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.clip(true);
    }, Column);

    /* Honest hardware capability row when dc_hw_supported == 0 (e.g. o2s native high-freq PWM/DC-like) */
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.visibility(!Boolean(this.__dispDcHwSupported.get()) ? Visibility.Visible : Visibility.None);
    }, Column);
    this.observeComponentCreation2(() => {
      Row.create({ space: 12 });
      Row.width("100%");
      Row.constraintSize({ minHeight: 56 });
      Row.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    this.observeComponentCreation2(() => {
      Column.create({ space: 3 });
      Column.layoutWeight(1);
      Column.flexShrink(1);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("屏幕护眼调光方式");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("当前屏幕原生支持高频 PWM 与全亮类 DC 护眼调光，无需单独开启旧式 DC 开关");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Row.create();
      Row.flexShrink(0);
      Row.padding({ left: 8, right: 8, top: 3, bottom: 3 });
      Row.backgroundColor(th.badgeSuccessBg);
      Row.borderRadius(10);
    }, Row);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("硬件原生支持");
      Text.fontSize(11);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.badgeSuccessFg);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Row.pop();
    Row.pop();
    Column.pop();

    /* Real DC switch + trigger brightness slider ONLY when dc_hw_supported == 1 */
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.visibility(Boolean(this.__dispDcHwSupported.get()) ? Visibility.Visible : Visibility.None);
    }, Column);
    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "低亮度全链路 DC 调光",
      subtitle: "低亮度场景启用硬件 DC 调光，缓解夜间频闪疲劳",
      getIsOn: () => Boolean(this.__dispDcEnable.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.dispDcEnable = next;
        const r = this.bridge.saveDisplayColor(s);
        if (r.ok) this.refreshFromNative(next ? "已开启低亮度 DC 调光" : "已关闭低亮度 DC 调光");
        else this.bumpControlSync();
      }
    });
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.visibility(Boolean(this.__dispDcEnable.get()) ? Visibility.Visible : Visibility.None);
    }, Column);
    renderDivider(this, getDark);
    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "DC 调光触发亮度",
      subtitle: "低于该背光阈值时自动切入硬件 DC 调光",
      min: 0,
      max: 4096,
      step: 256,
      tickLabels: ["低亮", "中低亮", "全程"],
      getValue: () => Math.min(4096, Number(this.__dispDcBacklight.get()) || 0),
      getDisplayValue: () => this.sliderDisplayVal("disp_dc_bl", Math.min(4096, Number(this.__dispDcBacklight.get()) || 0)),
      formatValue: (v) => (v <= 0 ? "默认低亮" : ("档位 " + String(v))),
      onPreview: (v) => { this.sliderSetDraft("disp_dc_bl", v); },
      onClearPreview: () => { this.sliderClearDraft("disp_dc_bl"); },
      onCommit: (v) => {
        const s = this.snapshotFromObs();
        s.dispDcBacklight = Math.max(0, Math.min(16383, Math.round(v)));
        const r = this.bridge.saveDisplayColor(s);
        if (r.ok) this.refreshFromNative("已更新 DC 调光触发亮度");
        else this.bumpControlSync();
      }
    });
    Column.pop();
    Column.pop();
    renderDivider(this, getDark);

    /* GIR uniformity calibration with explicit low-brightness physical trigger explanation */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("屏幕均一性校准");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("低亮度自动将在低背光区间自动启用，高亮度下保持关闭以保障峰值亮度");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    renderSegmentedControl(this, {
      getDark,
      items: GIR_OPTION_LABELS.map((lbl, oi) => {
        const gVal = GIR_OPTION_VALS[oi];
        return {
          label: lbl,
          isSelected: () => Number(this.__dispGirPolicy.get()) === gVal,
          onSelect: () => {
            const s = this.snapshotFromObs();
            s.dispGirPolicy = gVal;
            const r = this.bridge.saveDisplayColor(s);
            if (r.ok) {
              this.refreshFromNative("屏幕均一性校准已设为: " + lbl);
            } else {
              this.bumpControlSync();
            }
          }
        };
      })
    });
    Column.pop();
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "面板温漂补偿",
      subtitle: () => {
        const on = Boolean(this.__dispDbiEnable.get());
        const hw = Number(this.__dispDbiHwVal.get()) || 0;
        if (on && hw > 0) return "根据机身温度实时补偿 OLED 灰阶与亮度偏移（当前补偿档位 " + String(hw) + "）";
        return "根据机身温度实时补偿 OLED 灰阶与亮度偏移";
      },
      getIsOn: () => Boolean(this.__dispDbiEnable.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.dispDbiEnable = next;
        const r = this.bridge.saveDisplayColor(s);
        if (r.ok) this.refreshFromNative(next ? "已开启面板温漂补偿" : "已关闭面板温漂补偿");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);

    renderToggleRow(this, {
      getDark,
      getSyncRev,
      title: "类纸护眼阅读",
      subtitle: "柔化画面对比度与蓝光锐度，适合夜间长时间阅读",
      getIsOn: () => Boolean(this.__dispPaperMatteEbook.get()),
      onToggle: (next) => {
        const s = this.snapshotFromObs();
        s.dispPaperMatteEbook = next;
        const r = this.bridge.saveDisplayColor(s);
        if (r.ok) this.refreshFromNative(next ? "已开启类纸护眼阅读" : "已关闭类纸护眼阅读");
        else this.bumpControlSync();
      }
    });
    renderDivider(this, getDark);

    renderSliderRow(this, {
      getDark,
      getSyncRev,
      label: "极暗护眼背光下限",
      subtitle: "夜间极暗环境最低硬件背光档位，设为自动时交由系统动态控制",
      min: 0,
      max: 405,
      step: 15,
      tickLabels: ["自动", "柔和", "防频闪高亮"],
      getValue: () => Number(this.__dispNonblankBlFloorHw.get()),
      getDisplayValue: () => this.sliderDisplayVal("disp_bl_floor", Number(this.__dispNonblankBlFloorHw.get())),
      formatValue: (v) => (v < 15 ? "自动" : ("档位 " + String(v))),
      onPreview: (v) => { this.sliderSetDraft("disp_bl_floor", v); },
      onClearPreview: () => { this.sliderClearDraft("disp_bl_floor"); },
      onCommit: (v) => {
        const s = this.snapshotFromObs();
        s.dispNonblankBlFloorHw = v < 15 ? 0 : Math.min(411, Math.round(v));
        const r = this.bridge.saveDisplayColor(s);
        if (r.ok) {
          this.refreshFromNative(
            s.dispNonblankBlFloorHw === 0
              ? "极暗护眼背光下限已设为自动"
              : ("极暗护眼背光下限已设为档位 " + String(s.dispNonblankBlFloorHw))
          );
        } else {
          this.bumpControlSync();
        }
      }
    });
    Column.pop();
    Column.pop();

    /* Block 4: Lightweight navigation card to system color & temperature settings */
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
      symbolId: SYS_SYMBOL.paintpalette_fill,
      getIconBg: (th) => th.iconBlueBg,
      getIconFg: (th) => th.iconBlueFg,
      title: "系统色彩调节与色温",
      subtitle: "前往系统显示和亮度页调整默认色温色轮与护眼模式",
      onClick: () => {
        if (Boolean(this.__hostEmbedded.get())) {
          requestHostBack();
        } else {
          this.setNotice("请在系统“设置 > 显示和亮度”中调节默认色温与护眼模式", false);
        }
      }
    });
    Column.pop();

    Column.pop();

    Column.pop(); /* End Scroll Content */
    Scroll.pop();

    /* ==================== Floating Frosted-Glass Top Bar with 12vp Feather (Stack overlay) ==================== */
    renderTopBar(this, {
      getDark,
      getSafeTop: () => Number(this.__safeTopVp.get() || 0),
      getSafeLeft: () => Number(this.__safeLeftVp.get() || 0),
      getSafeRight: () => Number(this.__safeRightVp.get() || 0),
      getTitle: () => sectionTitleOf(this.__activeSection.get()),
      getTitleSize: () => (this.__activeSection.get() === "hub" ? 24 : 20),
      getCollapsed: () => Boolean(this.__headerCollapsed.get()),
      getShowBack: () => (this.__activeSection.get() !== "hub") || Boolean(this.__hostEmbedded.get()),
      onBack: () => {
        if (!handleSectionBack()) {
          requestHostBack();
        }
      },
      rightAction: {
        getLabel: () => "重置默认",
        getVisible: () => this.__activeSection.get() === "display_color" && this.isDisplayColorModified(),
        onClick: () => { this.resetDisplayColorDefaults(); }
      }
    });

    /* ==================== Bottom-Centered High-Contrast Capsule Toast (Zero Layout Push, Zero BlurStyle) ==================== */
    renderFloatingToast(this, {
      getDark,
      getSafeBottom: () => Number(this.__safeBottomVp.get() || 0),
      getMessage: () => String(this.__bannerNote.get() || ""),
      getIsError: () => Boolean(this.__bannerIsError.get())
    });

    Stack.pop(); /* End Root Stack */
  }
}

registerNamedRoute(() => new Index(undefined, {}), "", {
  bundleName: "org.paeoniaos.device.services",
  moduleName: "entry",
  pagePath: "pages/Index",
  pageFullPath: "entry/src/main/ets/pages/Index",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
