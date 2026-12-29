/* SPDX-License-Identifier: Apache-2.0
 * EuiccManagerPage.ts - Native HarmonyOS 7.0 eUICC physical card manager UI (ViewPU).
 * Embedded strictly via EuiccManagerUIExtension (zero desktop launcher icon).
 *
 * Verified ArkUI .130 SP10 contracts:
 *   - Container components (MUST .pop()): Stack, Column, Row, Scroll, Text, Button, Toggle
 *   - Leaf components (NO .pop()): Divider, SymbolGlyph, TextInput
 *   - Zero hardcoded theme hexes outside #FFFFFF / #00000000
 *   - Zero raw error codes, zero middle dots, zero WordBreak.BREAK_ALL
 *   - IME-safe TextInputs (never self-subscribe to draft string updates)
 */
import router from "@ohos:router";
import {
  getSafeTopVp,
  getSafeBottomVp,
  getSafeLeftVp,
  getSafeRightVp,
  addSafeAreaListener,
  removeSafeAreaListener,
  getDarkMode,
  addDarkModeListener,
  removeDarkModeListener,
  getThemePalette,
  resolvePageHostSessionToken,
  getHostContextForSession,
  requestPanelClose,
  readSharedHostLocalStorage
} from "../model/SafeAreaBus";
import {
  PAGE_PAD_H,
  CARD_PAD_H,
  CARD_RADIUS,
  INNER_RADIUS,
  TITLE_FP,
  SUBTITLE_FP,
  MAX_FONT_SCALE,
  SYS_SYMBOL,
  wordBreakSafe,
  renderDivider,
  renderGroupHeader,
  renderTopBar,
  renderSegmentedControl,
  renderToggleRow,
  renderFloatingToast,
  renderSymbolIcon
} from "../model/NativeUiKit";
import { EuiccBridge } from "./EuiccBridge";
import type {
  EuiccSlotOverview,
  EuiccSlotDetail,
  EuiccDownloadPhase,
  EuiccProgressEvent,
  EuiccBridgeDeps
} from "./EuiccBridge";
import { getEuiccErrorByKey } from "./EuiccErrors";
import type { EuiccFriendlyError } from "./EuiccErrors";
import {
  parseLpaActivationCode,
  formatEidDisplay,
  maskIdentifier
} from "./EuiccLpaParser";
import type { ParsedLpaCode } from "./EuiccLpaParser";
import type { EuiccProfileModel } from "./EuiccCardTypes";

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
declare const InputType: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

/* Verified in OHOS SDK openharmony/toolchains/id_defined.json (type 40000) */
export const EUICC_SYMBOL = {
  e_simcard_fill: 125836167,
  simcard_fill: 125831259,
  barcode_viewfinder: 125831596,
  qrcode: 125831600,
  eye: 125832271,
  eye_slash: 125832272,
  trash: 125831542,
  square_and_pencil: 125831624,
  doc_text: 125831910
} as const;

type ModalKind = "none" | "switch" | "disable" | "delete" | "rename" | "confirm_code";

export class EuiccManagerPage extends ViewPU {
  private readonly bridge: EuiccBridge;
  private obsList: any[] = [];
  private disposed = false;
  private toastTimer: any = undefined;
  private safeCb: ((t: number, b: number, l: number, r: number) => void) | undefined = undefined;
  private darkCb: ((d: boolean) => void) | undefined = undefined;
  private scrollYOffset = 0;

  /* Reactive UI properties */
  private __dark: any;
  private __safeTopVp: any;
  private __safeBotVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __headerCollapsed: any;
  private __selectedSlot: any;
  private __eidRevealed: any;
  private __iccidRevealed: any;
  private __autoEnable: any;
  private __busy: any;
  private __rev: any;
  private __toastMsg: any;
  private __toastIsErr: any;
  private __modalKind: any;
  private __modalRev: any;
  private __dlPhase: any;
  private __dlPercent: any;
  private __dlLabel: any;
  private __dlStep: any;
  private __acInputRev: any;
  private __acPreviewText: any;
  private __acPreviewNeedCc: any;
  private __acPreviewValid: any;
  private __bannerTitle: any;
  private __bannerMessage: any;
  private __bannerSuggestion: any;
  private __bannerIsErr: any;

  /* Plain backing state (prevents IME reset on TextInput!) */
  private slotOverviews: EuiccSlotOverview[] = [];
  private currentDetail: EuiccSlotDetail | undefined = undefined;
  private dualSimSummary = "";
  private acDraft = "";
  private ccDraft = "";
  private nickDraft = "";
  private targetProfile: EuiccProfileModel | undefined = undefined;
  private switchPrevProfile: EuiccProfileModel | undefined = undefined;
  private parsedAc: ParsedLpaCode | undefined = undefined;
  private localStorageRef: any;
  private abilityCtx: any = undefined;
  private hostSessionToken = "";

  constructor(parent: any, _params: any, localStorage?: any, bridgeDeps?: EuiccBridgeDeps) {
    super(parent, localStorage);
    this.localStorageRef = localStorage;
    this.bridge = new EuiccBridge(bridgeDeps);

    const effectiveStorage = localStorage || readSharedHostLocalStorage();
    let initSlot = 0;
    try {
      if (effectiveStorage && typeof effectiveStorage.get === "function") {
        if (String(effectiveStorage.get("euiccInitialSlot") || "0") === "1") initSlot = 1;
      }
    } catch (_e) {
    }

    this.hostSessionToken = resolvePageHostSessionToken("euicc/EuiccManagerPage", effectiveStorage, _params, this);
    this.abilityCtx = getHostContextForSession(this.hostSessionToken, this);

    const mk = (v: any): any => {
      const p = new ObservedPropertySimplePU(v, this, "euiccProp");
      this.obsList.push(p);
      return p;
    };
    this.__dark = mk(getDarkMode());
    this.__safeTopVp = mk(getSafeTopVp());
    this.__safeBotVp = mk(getSafeBottomVp());
    this.__safeLeftVp = mk(getSafeLeftVp());
    this.__safeRightVp = mk(getSafeRightVp());
    this.__headerCollapsed = mk(false);
    this.__selectedSlot = mk(initSlot);
    this.__eidRevealed = mk(false);
    this.__iccidRevealed = mk(false);
    this.__autoEnable = mk(true);
    this.__busy = mk(false);
    this.__rev = mk(0);
    this.__toastMsg = mk("");
    this.__toastIsErr = mk(false);
    this.__modalKind = mk("none");
    this.__modalRev = mk(0);
    this.__dlPhase = mk("idle");
    this.__dlPercent = mk(0);
    this.__dlLabel = mk("");
    this.__dlStep = mk(0);
    this.__acInputRev = mk(0);
    this.__acPreviewText = mk("");
    this.__acPreviewNeedCc = mk(false);
    this.__acPreviewValid = mk(false);
    this.__bannerTitle = mk("");
    this.__bannerMessage = mk("");
    this.__bannerSuggestion = mk("");
    this.__bannerIsErr = mk(false);

    this.safeCb = (t: number, b: number, l: number, r: number): void => {
      if (this.disposed) return;
      this.__safeTopVp.set(t);
      this.__safeBotVp.set(b);
      this.__safeLeftVp.set(l);
      this.__safeRightVp.set(r);
    };
    this.darkCb = (d: boolean): void => {
      if (this.disposed) return;
      this.__dark.set(Boolean(d));
    };
    addSafeAreaListener(this.safeCb);
    addDarkModeListener(this.darkCb);
    this.finalizeConstruction();
    this.refreshAll();
  }

  private bump(): void {
    if (!this.disposed) {
      this.__rev.set(Number(this.__rev.get() || 0) + 1);
    }
  }

  private clearToastTimer(): void {
    if (this.toastTimer !== undefined) {
      clearTimeout(this.toastTimer);
      this.toastTimer = undefined;
    }
  }

  private showToast(msg: string, isError: boolean = false): void {
    if (this.disposed) return;
    this.clearToastTimer();
    this.__toastIsErr.set(isError);
    this.__toastMsg.set(msg);
    const delay = isError ? 4200 : 2800;
    this.toastTimer = setTimeout(() => {
      this.toastTimer = undefined;
      if (!this.disposed) {
        this.__toastMsg.set("");
        this.__toastIsErr.set(false);
      }
    }, delay);
  }

  private showBannerError(err: EuiccFriendlyError): void {
    this.__bannerIsErr.set(true);
    this.__bannerTitle.set(err.title);
    this.__bannerMessage.set(err.message);
    this.__bannerSuggestion.set(err.suggestion);
    this.showToast(err.title, true);
  }

  private showBannerSuccess(title: string, msg: string): void {
    this.__bannerIsErr.set(false);
    this.__bannerTitle.set(title);
    this.__bannerMessage.set(msg);
    this.__bannerSuggestion.set("");
    this.showToast(title, false);
  }

  private clearBanner(): void {
    this.__bannerTitle.set("");
    this.__bannerMessage.set("");
    this.__bannerSuggestion.set("");
    this.__bannerIsErr.set(false);
  }

  private getCurrentSlot(): number {
    return Number(this.__selectedSlot.get() || 0) === 1 ? 1 : 0;
  }

  private getProfiles(): EuiccProfileModel[] {
    return this.currentDetail && this.currentDetail.ok ? this.currentDetail.profiles : [];
  }

  private getEnabledProfile(excludeIccid?: string): EuiccProfileModel | undefined {
    const list = this.getProfiles();
    for (let i = 0; i < list.length; ++i) {
      if (list[i].enabled && (!excludeIccid || list[i].iccid !== excludeIccid)) {
        return list[i];
      }
    }
    return undefined;
  }

  public refreshAll(): void {
    if (this.disposed) return;
    const probe = this.bridge.probeSlots();
    this.slotOverviews = probe.slots;
    const ds = this.bridge.getDualSimStatus();
    this.dualSimSummary = ds.honestSummary;
    const slot = this.getCurrentSlot();
    const detail = this.bridge.getSlotDetail(slot);
    this.currentDetail = detail;
    if (!detail.ok && detail.error) {
      this.__bannerIsErr.set(true);
      this.__bannerTitle.set(detail.error.title);
      this.__bannerMessage.set(detail.error.message);
      this.__bannerSuggestion.set(detail.error.suggestion);
    } else if (!probe.ok && probe.error) {
      this.__bannerIsErr.set(true);
      this.__bannerTitle.set(probe.error.title);
      this.__bannerMessage.set(probe.error.message);
      this.__bannerSuggestion.set(probe.error.suggestion);
    } else if (this.__bannerIsErr.get()) {
      this.clearBanner();
    }
    this.bump();
  }

  public selectSlot(slot: number): void {
    const next = slot === 1 ? 1 : 0;
    if (next === this.getCurrentSlot() && this.currentDetail !== undefined) return;
    this.__selectedSlot.set(next);
    this.__eidRevealed.set(false);
    this.__iccidRevealed.set(false);
    this.__modalKind.set("none");
    this.targetProfile = undefined;
    this.switchPrevProfile = undefined;
    this.refreshAll();
  }

  public handleBack(): void {
    if (this.__modalKind.get() !== "none") {
      this.dismissModal();
      return;
    }
    if (this.hostSessionToken.length > 0 && requestPanelClose(this, this.hostSessionToken, true)) {
      return;
    }
    try {
      const len = Number(router.getLength ? router.getLength() : 1);
      if (len > 1 && typeof router.back === "function") {
        router.back();
        return;
      }
    } catch (_e) {
    }
    requestPanelClose(this, this.hostSessionToken, true);
  }

  public async copyEid(): Promise<void> {
    const eid = this.currentDetail && this.currentDetail.ok ? this.currentDetail.eid : "";
    if (!eid) {
      this.showToast("当前未读取到可复制的 EID", true);
      return;
    }
    const ok = await this.bridge.pasteboard.writeText(eid);
    if (ok) {
      this.showToast("EID 已复制到剪贴板", false);
    } else {
      this.showBannerError(getEuiccErrorByKey("copy_failed"));
    }
  }

  public updateAcDraft(text: string): void {
    const prevTrim = this.acDraft.trim();
    const nextRaw = String(text || "");
    const nextTrim = nextRaw.trim();
    /* P0-2: Changing activation code MUST clear any cached confirmation code to prevent cross-reuse */
    if (nextTrim !== prevTrim) {
      this.ccDraft = "";
    }
    this.acDraft = nextRaw;
    if (nextTrim.length === 0) {
      this.parsedAc = undefined;
      this.__acPreviewValid.set(false);
      this.__acPreviewNeedCc.set(false);
      this.__acPreviewText.set("");
      return;
    }
    const p = parseLpaActivationCode(this.acDraft);
    this.parsedAc = p;
    this.__acPreviewValid.set(p.ok);
    this.__acPreviewNeedCc.set(p.ok && p.confirmCodeRequired);
    if (p.ok) {
      const oidPart = p.oid.length > 0 ? ("，组织标识 " + p.oid) : "";
      const ccPart = p.confirmCodeRequired ? "，需要确认码" : "";
      this.__acPreviewText.set("服务器 " + p.smdp + "，匹配码 " + p.matchingId + oidPart + ccPart);
    } else if (p.error) {
      this.__acPreviewText.set(p.error.title + "：" + p.error.message);
    }
  }

  public async pasteActivationCode(): Promise<void> {
    const text = await this.bridge.pasteboard.readText();
    if (!text) {
      this.showBannerError(getEuiccErrorByKey("paste_empty"));
      return;
    }
    this.updateAcDraft(text);
    this.__acInputRev.set(Number(this.__acInputRev.get() || 0) + 1);
    if (this.parsedAc && this.parsedAc.ok) {
      this.clearBanner();
      this.showToast("已粘贴并解析激活码", false);
    } else if (this.parsedAc && this.parsedAc.error) {
      this.showBannerError(this.parsedAc.error);
    }
  }

  public async scanActivationCode(): Promise<void> {
    if (Boolean(this.__busy.get())) return;
    this.__busy.set(true);
    try {
      const res = await this.bridge.scanner.scanQrCode(this.abilityCtx);
      if (res.ok && res.value) {
        this.updateAcDraft(res.value);
        this.__acInputRev.set(Number(this.__acInputRev.get() || 0) + 1);
        if (this.parsedAc && this.parsedAc.ok) {
          this.clearBanner();
          this.showToast("扫码成功，请核对信息后写入", false);
        } else if (this.parsedAc && this.parsedAc.error) {
          this.showBannerError(this.parsedAc.error);
        }
      } else if (res.cancelled) {
        this.showToast("已取消扫码", false);
      } else {
        this.showBannerError(res.error || getEuiccErrorByKey("scan_unavailable"));
      }
    } finally {
      this.__busy.set(false);
    }
  }

  public startDownload(confirmCodeOverride?: string): void {
    if (Boolean(this.__busy.get())) return;
    if (!this.currentDetail || !this.currentDetail.ok || !this.currentDetail.isEuicc) {
      this.showBannerError(getEuiccErrorByKey("no_euicc"));
      return;
    }
    const ccToUse = confirmCodeOverride !== undefined ? confirmCodeOverride : this.ccDraft;
    this.__busy.set(true);
    this.clearBanner();
    try {
      const outcome = this.bridge.downloadProfile(
        this.getCurrentSlot(),
        this.acDraft,
        ccToUse,
        Boolean(this.__autoEnable.get()),
        (evt: EuiccProgressEvent) => {
          this.__dlPhase.set(evt.phase);
          this.__dlStep.set(evt.step);
          this.__dlPercent.set(evt.percent);
          this.__dlLabel.set(evt.label);
        },
        this.currentDetail.nvram.freeBytes
      );
      if (outcome.needConfirmCode && outcome.phase === "awaiting_confirm_code") {
        this.parsedAc = outcome.parsed;
        this.ccDraft = "";
        this.__modalRev.set(Number(this.__modalRev.get() || 0) + 1);
        this.__modalKind.set("confirm_code");
        return;
      }
      if (!outcome.ok) {
        /* P0-2: Always wipe ccDraft on failure so retry never resends a stale/wrong code.
         * On confirm_code_rejected or confirm_code_invalid, immediately reopen the modal
         * so the user can re-enter a fresh confirmation code cleanly. */
        const fErr = outcome.error || getEuiccErrorByKey("download_interrupted");
        this.ccDraft = "";
        this.showBannerError(fErr);
        if (fErr.key === "confirm_code_rejected" || fErr.key === "confirm_code_invalid" || outcome.needConfirmCode) {
          this.parsedAc = outcome.parsed;
          this.__modalRev.set(Number(this.__modalRev.get() || 0) + 1);
          this.__modalKind.set("confirm_code");
        }
        return;
      }
      this.acDraft = "";
      this.ccDraft = "";
      this.parsedAc = undefined;
      this.__acInputRev.set(Number(this.__acInputRev.get() || 0) + 1);
      this.__acPreviewText.set("");
      this.__acPreviewValid.set(false);
      this.__acPreviewNeedCc.set(false);
      this.__modalKind.set("none");
      this.refreshAll();
      this.showBannerSuccess(
        outcome.message,
        "号码 " + outcome.installedIccidMasked + (outcome.spn ? ("（" + outcome.spn + "）") : "") +
          (outcome.notificationSent ? "，已同步告知运营商。" : "。")
      );
    } finally {
      this.__busy.set(false);
    }
  }

  public submitConfirmCodeModal(): void {
    const code = this.ccDraft.trim();
    this.__modalKind.set("none");
    this.startDownload(code);
  }

  public requestEnableOrSwitch(profile: EuiccProfileModel): void {
    if (profile.enabled) {
      this.showToast("该号码已处于启用状态", false);
      return;
    }
    const activeOther = this.getEnabledProfile(profile.iccid);
    this.targetProfile = profile;
    if (activeOther) {
      this.switchPrevProfile = activeOther;
      this.__modalKind.set("switch");
      return;
    }
    this.executeEnable(profile);
  }

  public requestDisable(profile: EuiccProfileModel): void {
    if (!profile.enabled) {
      this.showToast("该号码已处于停用状态", false);
      return;
    }
    this.targetProfile = profile;
    this.__modalKind.set("disable");
  }

  public requestRename(profile: EuiccProfileModel): void {
    this.targetProfile = profile;
    this.nickDraft = profile.nickname || "";
    this.__modalKind.set("rename");
  }

  public requestDelete(profile: EuiccProfileModel): void {
    if (profile.enabled) {
      this.showBannerError(getEuiccErrorByKey("delete_enabled_forbidden"));
      return;
    }
    this.targetProfile = profile;
    this.__modalKind.set("delete");
  }

  public dismissModal(): void {
    if (this.__modalKind.get() === "confirm_code") {
      this.ccDraft = "";
    }
    this.__modalKind.set("none");
    this.targetProfile = undefined;
    this.switchPrevProfile = undefined;
  }

  public executeEnable(profile: EuiccProfileModel): void {
    this.__busy.set(true);
    try {
      const res = this.bridge.enableProfile(this.getCurrentSlot(), profile.iccid, true);
      if (res.ok) {
        this.refreshAll();
        this.showBannerSuccess(res.message, "已切换至 " + profile.displayTitle + "。");
      } else {
        this.showBannerError(res.error || getEuiccErrorByKey("unknown"));
      }
    } finally {
      this.__busy.set(false);
    }
  }

  public confirmModalAction(): void {
    const kind: ModalKind = this.__modalKind.get() as ModalKind;
    const target = this.targetProfile;
    if (kind === "confirm_code") {
      this.submitConfirmCodeModal();
      return;
    }
    if (!target) {
      this.dismissModal();
      return;
    }
    this.__modalKind.set("none");
    this.__busy.set(true);
    try {
      if (kind === "switch") {
        const res = this.bridge.enableProfile(this.getCurrentSlot(), target.iccid, true);
        if (res.ok) {
          this.refreshAll();
          this.showBannerSuccess("已完成切卡", res.message + "，如无信号请稍候或开关飞行模式。");
        } else {
          this.showBannerError(res.error || getEuiccErrorByKey("unknown"));
        }
      } else if (kind === "disable") {
        const res = this.bridge.disableProfile(this.getCurrentSlot(), target.iccid, true);
        if (res.ok) {
          this.refreshAll();
          this.showBannerSuccess(res.message, "当前卡槽已断开该号码网络连接。");
        } else {
          this.showBannerError(res.error || getEuiccErrorByKey("unknown"));
        }
      } else if (kind === "delete") {
        const res = this.bridge.deleteProfile(this.getCurrentSlot(), target.iccid, this.getProfiles());
        if (res.ok) {
          this.refreshAll();
          this.showBannerSuccess(res.message, "已释放实体卡存储空间。");
        } else {
          this.showBannerError(res.error || getEuiccErrorByKey("unknown"));
        }
      } else if (kind === "rename") {
        const res = this.bridge.setNickname(this.getCurrentSlot(), target.iccid, this.nickDraft);
        if (res.ok) {
          this.refreshAll();
          this.showBannerSuccess("昵称已保存", res.message + "。");
        } else {
          this.showBannerError(res.error || getEuiccErrorByKey("nick_invalid"));
        }
      }
    } finally {
      this.targetProfile = undefined;
      this.switchPrevProfile = undefined;
      this.__busy.set(false);
    }
  }

  aboutToDisappear(): void {
    this.disposed = true;
    this.clearToastTimer();
    removeSafeAreaListener(this.safeCb);
    removeDarkModeListener(this.darkCb);
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    this.clearToastTimer();
    removeSafeAreaListener(this.safeCb);
    removeDarkModeListener(this.darkCb);
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    SubscriberManager.Get().delete(this.id__());
    this.aboutToBeDeletedInternal();
  }

  /* ==================== Declarative ViewPU Rendering ==================== */
  private renderCardContainer(buildBody: () => void): void {
    this.observeComponentCreation2(() => {
      const th = getThemePalette(Boolean(this.__dark.get()));
      Column.create({ space: 0 });
      Column.width("100%");
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    buildBody();
    Column.pop();
  }

  private renderActionButton(
    label: string | (() => string),
    getTone: () => "primary" | "neutral" | "danger" | "warning",
    onClick: () => void,
    getEnabled?: () => boolean
  ): void {
    this.observeComponentCreation2(() => {
      const th = getThemePalette(Boolean(this.__dark.get()));
      const en = typeof getEnabled === "function" ? Boolean(getEnabled()) : true;
      const tone = getTone();
      const bg = !en
        ? th.disabledBg
        : (tone === "primary"
          ? th.accentSolidBg
          : (tone === "danger"
            ? th.dangerSolidBg
            : (tone === "warning" ? th.warningSolidBg : th.neutralBtnBg)));
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: en });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: 38 });
      Button.padding({ left: 10, right: 10, top: 8, bottom: 8 });
      Button.backgroundColor(bg);
      Button.borderRadius(INNER_RADIUS);
      if (typeof Button.enabled === "function") Button.enabled(en);
      Button.onClick(() => {
        if (typeof getEnabled === "function" && !Boolean(getEnabled())) return;
        onClick();
      });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(Boolean(this.__dark.get()));
      const en = typeof getEnabled === "function" ? Boolean(getEnabled()) : true;
      const tone = getTone();
      const fg = !en ? th.disabledText : (tone === "neutral" ? th.textPrimary : "#FFFFFF");
      const text = typeof label === "function" ? label() : label;
      Text.create(text);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(fg);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
  }

  private renderStatusCard(): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    this.renderCardContainer(() => {
      /* Slot title + card model hint */
      this.observeComponentCreation2(() => {
        this.__rev.get();
        Row.create({ space: 12 });
        Row.width("100%");
        Row.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 14, bottom: 12 });
        Row.alignItems(VerticalAlign.Center);
      }, Row);

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const ok = Boolean(this.currentDetail && this.currentDetail.ok);
        Column.create();
        Column.width(36);
        Column.height(36);
        Column.flexShrink(0);
        Column.borderRadius(18);
        Column.backgroundColor(ok ? th.iconBlueBg : th.badgeNeutralBg);
        Column.justifyContent(FlexAlign.Center);
        Column.alignItems(HorizontalAlign.Center);
      }, Column);
      renderSymbolIcon(
        this,
        getDark,
        EUICC_SYMBOL.e_simcard_fill,
        20,
        (th) => (this.currentDetail && this.currentDetail.ok ? th.iconBlueFg : th.textSecondary),
        1.0
      );
      Column.pop();

      this.observeComponentCreation2(() => {
        Column.create({ space: 3 });
        Column.layoutWeight(1);
        Column.alignItems(HorizontalAlign.Start);
      }, Column);
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const det = this.currentDetail;
        const title = det && det.ok ? det.cardHint.displayName : "未检测到可写 eSIM 卡";
        Text.create(title);
        Text.width("100%");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.textPrimary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const det = this.currentDetail;
        const tip = det && det.ok ? det.cardHint.tip : "支持 9eSIM、ESTKme、5ber 与通用 eUICC 实体卡";
        Text.create(tip);
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();
      Column.pop();
      Row.pop();

      renderDivider(this, getDark);

      /* EID row with reveal toggle and copy */
      this.observeComponentCreation2(() => {
        Column.create({ space: 8 });
        Column.width("100%");
        Column.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 12, bottom: 12 });
        Column.alignItems(HorizontalAlign.Start);
      }, Column);
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        Text.create("芯片 EID");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
      }, Text);
      Text.pop();
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const eid = this.currentDetail && this.currentDetail.ok ? this.currentDetail.eid : "";
        Text.create(formatEidDisplay(eid, Boolean(this.__eidRevealed.get())));
        Text.width("100%");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.textPrimary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();
      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);
      this.renderActionButton(
        () => (Boolean(this.__eidRevealed.get()) ? "脱敏显示" : "显示完整"),
        () => "neutral",
        () => { this.__eidRevealed.set(!Boolean(this.__eidRevealed.get())); },
        () => { this.__rev.get(); return Boolean(this.currentDetail && this.currentDetail.ok && this.currentDetail.eid); }
      );
      this.renderActionButton(
        "复制 EID",
        () => "neutral",
        () => { this.copyEid(); },
        () => { this.__rev.get(); return Boolean(this.currentDetail && this.currentDetail.ok && this.currentDetail.eid); }
      );
      Row.pop();
      Column.pop();

      renderDivider(this, getDark);

      /* NVM storage & active profile summary */
      this.observeComponentCreation2(() => {
        Column.create({ space: 6 });
        Column.width("100%");
        Column.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 12, bottom: 14 });
        Column.alignItems(HorizontalAlign.Start);
      }, Column);
      this.observeComponentCreation2(() => {
        this.__rev.get();
        Row.create({ space: 8 });
        Row.width("100%");
        Row.justifyContent(FlexAlign.SpaceBetween);
        Row.alignItems(VerticalAlign.Center);
      }, Row);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("剩余 NVM 空间");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
      }, Text);
      Text.pop();
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const nv = this.currentDetail ? this.currentDetail.nvram : undefined;
        const pct = nv ? nv.percentLabel : "--";
        const color = nv && nv.level === "critical"
          ? th.dangerText
          : (nv && nv.level === "warning" ? th.warningText : th.accentGreen);
        Text.create(pct);
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(color);
      }, Text);
      Text.pop();
      Row.pop();

      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const nv = this.currentDetail ? this.currentDetail.nvram : undefined;
        const txt = nv && this.currentDetail && this.currentDetail.ok
          ? (nv.freeLabel + " / " + nv.totalLabel)
          : "未读取";
        Text.create(txt);
        Text.width("100%");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.textPrimary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();

      /* Progress bar track + fill */
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Row.create();
        Row.width("100%");
        Row.height(8);
        Row.borderRadius(4);
        Row.backgroundColor(th.sliderTrack);
      }, Row);
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const nv = this.currentDetail ? this.currentDetail.nvram : undefined;
        const freePct = nv ? Math.max(0, Math.min(100, nv.freePercent)) : 0;
        const fillColor = nv && nv.level === "critical"
          ? th.dangerSolidBg
          : (nv && nv.level === "warning" ? th.warningSolidBg : th.accentSolidBg);
        Column.create();
        Column.width(String(freePct) + "%");
        Column.height(8);
        Column.borderRadius(4);
        Column.backgroundColor(fillColor);
      }, Column);
      Column.pop();
      Row.pop();

      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const det = this.currentDetail;
        const warn = det && det.ok ? det.nvram.warningText : "";
        Text.create(warn);
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(det && det.nvram.level === "critical" ? th.dangerText : th.warningText);
        Text.wordBreak(wordBreakSafe());
        Text.visibility(warn.length > 0 ? Visibility.Visible : Visibility.None);
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const sum = this.currentDetail ? this.currentDetail.activeSummary : "未读取";
        Text.create("当前启用：" + sum);
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();
      Column.pop();
    });
  }

  private renderWriteCardSection(): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    this.renderCardContainer(() => {
      this.observeComponentCreation2(() => {
        Column.create({ space: 10 });
        Column.width("100%");
        Column.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 14, bottom: 14 });
        Column.alignItems(HorizontalAlign.Start);
      }, Column);

      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);
      this.renderActionButton(
        "扫码添加",
        () => "primary",
        () => { this.scanActivationCode(); },
        () => !Boolean(this.__busy.get())
      );
      this.renderActionButton(
        "粘贴激活码",
        () => "neutral",
        () => { this.pasteActivationCode(); },
        () => !Boolean(this.__busy.get())
      );
      Row.pop();

      /* IME-safe TextInput: only rebuilds on explicit acInputRev bump (paste/scan/clear) */
      this.observeComponentCreation2(() => {
        this.__acInputRev.get();
        const th = getThemePalette(getDark());
        TextInput.create({
          text: this.acDraft,
          placeholder: "粘贴标准激活码（以 LPA:1$ 开头）"
        });
        TextInput.width("100%");
        TextInput.constraintSize({ minHeight: 44 });
        TextInput.backgroundColor(th.surfaceBg);
        TextInput.borderRadius(INNER_RADIUS);
        TextInput.fontColor(th.textPrimary);
        if (typeof TextInput.placeholderColor === "function") {
          TextInput.placeholderColor(th.textSecondary);
        }
        TextInput.onChange((val: string) => {
          this.updateAcDraft(val);
        });
      }, TextInput);
      /* Leaf component: intentionally NO TextInput.pop() */

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const txt = String(this.__acPreviewText.get() || "");
        const valid = Boolean(this.__acPreviewValid.get());
        Text.create(txt);
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(valid ? th.accentGreen : th.dangerText);
        Text.wordBreak(wordBreakSafe());
        Text.visibility(txt.length > 0 ? Visibility.Visible : Visibility.None);
      }, Text);
      Text.pop();

      renderToggleRow(this, {
        getDark,
        title: "写入完成后自动启用",
        subtitle: "若卡槽内已有启用号码，切换时当前网络将短暂中断",
        getIsOn: () => Boolean(this.__autoEnable.get()),
        getEnabled: () => !Boolean(this.__busy.get()),
        onToggle: (nextOn: boolean) => { this.__autoEnable.set(nextOn); },
        padH: 0,
        padV: 4
      });

      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);
      this.renderActionButton(
        () => (Boolean(this.__busy.get()) ? "正在处理..." : "开始下载写入"),
        () => "primary",
        () => { this.startDownload(); },
        () => !Boolean(this.__busy.get()) && Boolean(this.__acPreviewValid.get())
      );
      Row.pop();

      /* 4-stage download progress indicator */
      this.observeComponentCreation2(() => {
        const phase = String(this.__dlPhase.get() || "idle");
        Column.create({ space: 6 });
        Column.width("100%");
        Column.visibility(phase === "idle" ? Visibility.None : Visibility.Visible);
      }, Column);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const phase = String(this.__dlPhase.get() || "idle");
        const label = String(this.__dlLabel.get() || "");
        const pct = Number(this.__dlPercent.get() || 0);
        Text.create(label + "（" + String(pct) + "%）");
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(phase === "failed" ? th.dangerText : (phase === "completed" ? th.accentGreen : th.accent));
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Row.create();
        Row.width("100%");
        Row.height(6);
        Row.borderRadius(3);
        Row.backgroundColor(th.sliderTrack);
      }, Row);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const phase = String(this.__dlPhase.get() || "idle");
        const pct = Math.max(0, Math.min(100, Number(this.__dlPercent.get() || 0)));
        Column.create();
        Column.width(String(pct) + "%");
        Column.height(6);
        Column.borderRadius(3);
        Column.backgroundColor(phase === "failed" ? th.dangerSolidBg : th.accentSolidBg);
      }, Column);
      Column.pop();
      Row.pop();
      Column.pop();

      Column.pop();
    });
  }

  private renderProfileSlot(slotIdx: number): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    const getItem = (): EuiccProfileModel | undefined => {
      const list = this.getProfiles();
      return slotIdx < list.length ? list[slotIdx] : undefined;
    };

    this.observeComponentCreation2(() => {
      this.__rev.get();
      const item = getItem();
      Column.create({ space: 0 });
      Column.width("100%");
      Column.visibility(item ? Visibility.Visible : Visibility.None);
    }, Column);

    if (slotIdx > 0) {
      renderDivider(this, getDark);
    }

    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 12, bottom: 12 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const item = getItem();
      Text.create(item ? item.displayTitle : "");
      Text.layoutWeight(1);
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const item = getItem();
      const enabled = Boolean(item && item.enabled);
      Row.create();
      Row.flexShrink(0);
      Row.padding({ left: 8, right: 8, top: 3, bottom: 3 });
      Row.borderRadius(10);
      Row.backgroundColor(enabled ? th.badgeSuccessBg : th.badgeNeutralBg);
    }, Row);
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const item = getItem();
      const enabled = Boolean(item && item.enabled);
      Text.create(enabled ? "已启用" : "已停用");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(enabled ? th.badgeSuccessFg : th.badgeNeutralFg);
    }, Text);
    Text.pop();
    Row.pop();
    Row.pop();

    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const item = getItem();
      let meta = "";
      if (item) {
        const iccidText = Boolean(this.__iccidRevealed.get()) ? item.iccid : item.iccidMasked;
        meta = (item.spn ? (item.spn + "，") : "") + item.classLabel + "，ICCID " + iccidText;
      }
      Text.create(meta);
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
    this.renderActionButton(
      () => {
        this.__rev.get();
        const item = getItem();
        if (!item) return "启用";
        if (item.enabled) return "停用";
        return this.getEnabledProfile(item.iccid) ? "切换启用" : "启用";
      },
      () => {
        this.__rev.get();
        const item = getItem();
        return item && item.enabled ? "warning" : "primary";
      },
      () => {
        const item = getItem();
        if (!item) return;
        if (item.enabled) this.requestDisable(item);
        else this.requestEnableOrSwitch(item);
      },
      () => !Boolean(this.__busy.get())
    );
    this.renderActionButton(
      "改名",
      () => "neutral",
      () => {
        const item = getItem();
        if (item) this.requestRename(item);
      },
      () => !Boolean(this.__busy.get())
    );
    this.renderActionButton(
      "删除",
      () => {
        this.__rev.get();
        const item = getItem();
        return item && item.enabled ? "neutral" : "danger";
      },
      () => {
        const item = getItem();
        if (item) this.requestDelete(item);
      },
      () => {
        this.__rev.get();
        const item = getItem();
        return !Boolean(this.__busy.get()) && Boolean(item && !item.enabled);
      }
    );
    Row.pop();
    Column.pop();
    Column.pop();
  }

  private renderModalOverlay(): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    this.observeComponentCreation2(() => {
      const kind = String(this.__modalKind.get() || "none");
      const th = getThemePalette(getDark());
      Stack.create({ alignContent: Alignment.Center });
      Stack.width("100%");
      Stack.height("100%");
      Stack.backgroundColor(th.overlayScrim);
      Stack.padding({ left: 24, right: 24 });
      Stack.visibility(kind === "none" ? Visibility.None : Visibility.Visible);
    }, Stack);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 12 });
      Column.width("100%");
      Column.padding(20);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const kind: ModalKind = this.__modalKind.get() as ModalKind;
      const th = getThemePalette(getDark());
      const title = kind === "switch"
        ? "确认切换号码"
        : (kind === "disable"
          ? "确认停用号码"
          : (kind === "delete"
            ? "高危操作：删除号码"
            : (kind === "rename" ? "修改号码昵称" : "输入运营商确认码")));
      Text.create(title);
      Text.width("100%");
      Text.fontSize(18);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(kind === "delete" ? th.dangerText : th.textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const kind: ModalKind = this.__modalKind.get() as ModalKind;
      const th = getThemePalette(getDark());
      const t = this.targetProfile;
      const prev = this.switchPrevProfile;
      let msg = "";
      if (kind === "switch") {
        msg = "切换至 " + (t ? t.displayTitle : "目标号码") + " 时，当前正在使用的 " +
          (prev ? prev.displayTitle : "号码") + " 将被停用，移动数据与通话会短暂中断，请确认是否继续。";
      } else if (kind === "disable") {
        msg = "停用 " + (t ? t.displayTitle : "该号码") + " 后将断开对应蜂窝网络连接，可随时重新启用。";
      } else if (kind === "delete") {
        msg = "删除 " + (t ? t.displayTitle : "该号码") + " 后将从实体卡永久清除，绝大多数运营商不支持重复扫码恢复，请谨慎确认！";
      } else if (kind === "rename") {
        msg = "请输入新的备注昵称（不超过 63 字节，约 21 个汉字）。";
      } else if (kind === "confirm_code") {
        msg = "该运营商配置要求输入确认码完成安全校验，请输入邮件或短信中的确认码。";
      }
      Text.create(msg);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Optional TextInput for rename / confirm_code */
    this.observeComponentCreation2(() => {
      this.__modalRev.get();
      const kind: ModalKind = this.__modalKind.get() as ModalKind;
      const th = getThemePalette(getDark());
      TextInput.create({
        text: kind === "rename" ? this.nickDraft : this.ccDraft,
        placeholder: kind === "rename" ? "例如：主力号、香港流量卡" : "输入运营商确认码"
      });
      TextInput.width("100%");
      TextInput.constraintSize({ minHeight: 44 });
      TextInput.backgroundColor(th.surfaceBg);
      TextInput.borderRadius(INNER_RADIUS);
      TextInput.fontColor(th.textPrimary);
      if (typeof TextInput.type === "function" && typeof InputType !== "undefined") {
        TextInput.type(kind === "confirm_code" ? InputType.Password : InputType.Normal);
      }
      TextInput.visibility((kind === "rename" || kind === "confirm_code") ? Visibility.Visible : Visibility.None);
      TextInput.onChange((val: string) => {
        if (this.__modalKind.get() === "rename") {
          this.nickDraft = String(val || "");
        } else {
          this.ccDraft = String(val || "");
        }
      });
    }, TextInput);
    /* Leaf component: intentionally NO TextInput.pop() */

    this.observeComponentCreation2(() => {
      Row.create({ space: 10 });
      Row.width("100%");
    }, Row);
    this.renderActionButton("取消", () => "neutral", () => { this.dismissModal(); });
    this.renderActionButton(
      () => {
        const k: ModalKind = this.__modalKind.get() as ModalKind;
        return k === "delete" ? "确认删除" : (k === "switch" ? "确认切换" : "确认");
      },
      () => {
        const k: ModalKind = this.__modalKind.get() as ModalKind;
        return k === "delete" ? "danger" : (k === "disable" ? "warning" : "primary");
      },
      () => { this.confirmModalAction(); }
    );
    Row.pop();
    Column.pop();
    Stack.pop();
  }

  initialRender(): void {
    const getDark = (): boolean => Boolean(this.__dark.get());

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Stack.create({ alignContent: Alignment.TopStart });
      Stack.width("100%");
      Stack.height("100%");
      Stack.backgroundColor(th.pageBg);
    }, Stack);

    this.observeComponentCreation2(() => {
      Scroll.create();
      Scroll.width("100%");
      Scroll.height("100%");
      Scroll.scrollBar(BarState.Auto);
      Scroll.edgeEffect(EdgeEffect.Spring);
      if (typeof Scroll.onDidScroll === "function") {
        Scroll.onDidScroll((_dx: number, dy: number) => {
          this.scrollYOffset = Math.max(0, this.scrollYOffset + Number(dy || 0));
          this.__headerCollapsed.set(this.scrollYOffset > 12);
        });
      }
    }, Scroll);

    this.observeComponentCreation2(() => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.padding({
        left: PAGE_PAD_H + Number(this.__safeLeftVp.get() || 0),
        right: PAGE_PAD_H + Number(this.__safeRightVp.get() || 0),
        top: Number(this.__safeTopVp.get() || 0) + 68,
        bottom: Math.max(Number(this.__safeBotVp.get() || 0), 16) + 32
      });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    /* Slot switcher */
    renderSegmentedControl(this, {
      getDark,
      items: [
        {
          label: "卡槽 1",
          isSelected: () => this.getCurrentSlot() === 0,
          onSelect: () => { this.selectSlot(0); }
        },
        {
          label: "卡槽 2",
          isSelected: () => this.getCurrentSlot() === 1,
          onSelect: () => { this.selectSlot(1); }
        }
      ]
    });

    /* Status / Error feedback banner */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const title = String(this.__bannerTitle.get() || "");
      const isErr = Boolean(this.__bannerIsErr.get());
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 12, bottom: 12 });
      Column.backgroundColor(isErr ? th.dangerBg : th.bannerBg);
      Column.borderRadius(INNER_RADIUS);
      Column.visibility(title.length > 0 ? Visibility.Visible : Visibility.None);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__bannerTitle.get() || ""));
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(Boolean(this.__bannerIsErr.get()) ? th.dangerText : th.accent);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__bannerMessage.get() || ""));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const sug = String(this.__bannerSuggestion.get() || "");
      Text.create("排查建议：" + sug);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
      Text.visibility(sug.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
    Column.pop();

    renderGroupHeader(this, getDark, "卡槽与芯片状态", 4);
    this.renderStatusCard();

    renderGroupHeader(this, getDark, "添加新号码（扫码或粘贴激活码）", 8);
    this.renderWriteCardSection();

    renderGroupHeader(this, getDark, "已写入号码列表", 8);
    this.renderCardContainer(() => {
      this.observeComponentCreation2(() => {
        this.__rev.get();
        Row.create({ space: 8 });
        Row.width("100%");
        Row.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 10, bottom: 10 });
        Row.justifyContent(FlexAlign.SpaceBetween);
        Row.alignItems(VerticalAlign.Center);
      }, Row);
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        Text.create("共 " + String(this.getProfiles().length) + " 个号码");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
      }, Text);
      Text.pop();
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
        Button.padding({ left: 10, right: 10, top: 4, bottom: 4 });
        Button.backgroundColor(th.neutralBtnBg);
        Button.borderRadius(10);
        Button.onClick(() => { this.__iccidRevealed.set(!Boolean(this.__iccidRevealed.get())); });
      }, Button);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create(Boolean(this.__iccidRevealed.get()) ? "隐藏卡号" : "显示卡号");
        Text.fontSize(12);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textPrimary);
      }, Text);
      Text.pop();
      Button.pop();
      Row.pop();

      renderDivider(this, getDark);

      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const empty = this.getProfiles().length === 0;
        Text.create(this.currentDetail && this.currentDetail.ok
          ? "当前实体卡为空卡，可通过上方扫码或粘贴激活码写入第一个号码。"
          : "暂未读取到号码列表，请确认卡片已插入后点击右上角刷新。");
        Text.width("100%");
        Text.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 18, bottom: 18 });
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
        Text.wordBreak(wordBreakSafe());
        Text.visibility(empty ? Visibility.Visible : Visibility.None);
      }, Text);
      Text.pop();

      for (let i = 0; i < 16; ++i) {
        this.renderProfileSlot(i);
      }
    });

    /* Honest dual-SIM summary footer */
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      Text.create(this.dualSimSummary);
      Text.width("100%");
      Text.padding({ left: 12, right: 12, top: 4, bottom: 4 });
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
      Text.visibility(this.dualSimSummary.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    Column.pop();
    Scroll.pop();

    /* Floating frosted-glass top bar */
    renderTopBar(this, {
      getDark,
      getSafeTop: () => Number(this.__safeTopVp.get() || 0),
      getSafeLeft: () => Number(this.__safeLeftVp.get() || 0),
      getSafeRight: () => Number(this.__safeRightVp.get() || 0),
      getTitle: () => "eSIM 实体卡管理",
      getCollapsed: () => Boolean(this.__headerCollapsed.get()),
      getShowBack: () => true,
      onBack: () => { this.handleBack(); },
      rightAction: {
        getLabel: () => "刷新",
        onClick: () => { this.refreshAll(); }
      }
    });

    this.renderModalOverlay();

    renderFloatingToast(this, {
      getDark,
      getSafeBottom: () => Number(this.__safeBotVp.get() || 0),
      getMessage: () => String(this.__toastMsg.get() || ""),
      getIsError: () => Boolean(this.__toastIsErr.get())
    });

    Stack.pop();
  }
}

registerNamedRoute(
  (localStorage?: any) => new EuiccManagerPage(undefined, {}, localStorage || readSharedHostLocalStorage()),
  "",
  {
    bundleName: "org.paeoniaos.device.services",
    moduleName: "entry",
    pagePath: "euicc/EuiccManagerPage",
    pageFullPath: "entry/src/main/ets/euicc/EuiccManagerPage",
    integratedHsp: "false",
    moduleType: "followWithHap"
  }
);
