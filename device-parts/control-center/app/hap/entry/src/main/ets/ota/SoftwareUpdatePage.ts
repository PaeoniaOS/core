/* SPDX-License-Identifier: Apache-2.0
 * SoftwareUpdatePage.ts - Native HarmonyOS 7.0 System Software Update UI (ViewPU).
 * Embedded strictly via SoftwareUpdateUIExtension (zero desktop launcher icon).
 *
 * Verified ArkUI .130 SP10 contracts:
 *   - Container components (MUST .pop()): Stack, Column, Row, Scroll, Text, Button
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
  wordBreakSafe,
  renderDivider,
  renderGroupHeader,
  renderTopBar,
  renderFloatingToast,
  renderSymbolIcon
} from "../model/NativeUiKit";
import { OtaController, CROSS_KEY_HINT_TEXT, SAME_KEY_HINT_TEXT, AUTO_ROLLBACK_HINT_TEXT, THERMAL_THROTTLE_HINT_TEXT } from "./OtaController";
import type { OtaControllerDeps, OtaViewModel } from "./OtaController";
import { formatBytes } from "./OtaVersion";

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
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

/* Verified in OHOS SDK openharmony/toolchains/id_defined.json (type 40000) */
export const OTA_SYMBOL = {
  arrow_2_circlepath: 125831553,
  download_fill: 125833826,
  checkmark_shield_fill: 125832261,
  folder_fill: 125831898,
  thermometer: 125832642,
  battery: 125831561,
  power: 125831580,
  exclamationmark_triangle_fill: 125832995,
  checkmark_circle_fill: 125831492,
  info_circle: 125832646,
  cloud_fill: 125832611,
  local_badge_arrow_2_circlepath_fill: 125836634
} as const;

export class SoftwareUpdatePage extends ViewPU {
  public readonly controller: OtaController;
  private obsList: any[] = [];
  private disposed = false;
  private toastTimer: any = undefined;
  private pollTimer: any = undefined;
  private safeCb: ((t: number, b: number, l: number, r: number) => void) | undefined = undefined;
  private darkCb: ((d: boolean) => void) | undefined = undefined;
  private otaCb: ((vm: OtaViewModel) => void) | undefined = undefined;
  private scrollYOffset = 0;

  /* Reactive UI properties */
  private __dark: any;
  private __safeTopVp: any;
  private __safeBotVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __headerCollapsed: any;
  private __rev: any;
  private __urlInputRev: any;
  private __pathInputRev: any;
  private __toastMsg: any;
  private __toastIsErr: any;

  /* Plain backing draft state (IME-safe TextInputs) */
  private manifestUrlDraft = "";
  private localPathDraft = "";
  private vm: OtaViewModel;
  private localStorageRef: any;
  private abilityCtx: any = undefined;
  private hostSessionToken = "";

  constructor(parent: any, _params: any, localStorage?: any, controllerDeps?: OtaControllerDeps) {
    super(parent, localStorage);
    this.localStorageRef = localStorage;
    this.controller = new OtaController(controllerDeps);
    this.vm = this.controller.getState();

    const effectiveStorage = localStorage || readSharedHostLocalStorage();
    try {
      if (effectiveStorage && typeof effectiveStorage.get === "function") {
        const initUrl = effectiveStorage.get("otaManifestUrl");
        if (typeof initUrl === "string" && initUrl.trim().length > 0) {
          this.manifestUrlDraft = initUrl.trim();
        }
        const initPath = effectiveStorage.get("otaLocalPath");
        if (typeof initPath === "string" && initPath.trim().length > 0) {
          this.localPathDraft = initPath.trim();
        }
      }
    } catch (_e) {
    }

    this.hostSessionToken = resolvePageHostSessionToken("ota/SoftwareUpdatePage", effectiveStorage, _params, this);
    this.abilityCtx = getHostContextForSession(this.hostSessionToken, this);

    const mk = (v: any): any => {
      const p = new ObservedPropertySimplePU(v, this, "otaProp");
      this.obsList.push(p);
      return p;
    };
    this.__dark = mk(getDarkMode());
    this.__safeTopVp = mk(getSafeTopVp());
    this.__safeBotVp = mk(getSafeBottomVp());
    this.__safeLeftVp = mk(getSafeLeftVp());
    this.__safeRightVp = mk(getSafeRightVp());
    this.__headerCollapsed = mk(false);
    this.__rev = mk(0);
    this.__urlInputRev = mk(0);
    this.__pathInputRev = mk(0);
    this.__toastMsg = mk("");
    this.__toastIsErr = mk(false);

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
    this.otaCb = (nextVm: OtaViewModel): void => {
      if (this.disposed) return;
      this.vm = nextVm;
      this.syncPollingTimer();
      this.bump();
      if (nextVm.noticeTitle.length > 0 && nextVm.noticeIsError) {
        this.showToast(nextVm.noticeTitle, true);
      }
    };
    addSafeAreaListener(this.safeCb);
    addDarkModeListener(this.darkCb);
    this.controller.subscribe(this.otaCb);
    this.finalizeConstruction();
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

  private clearPollTimer(): void {
    if (this.pollTimer !== undefined) {
      clearInterval(this.pollTimer);
      this.pollTimer = undefined;
    }
  }

  private syncPollingTimer(): void {
    if (this.disposed || !this.controller.needsBackgroundPolling()) {
      this.clearPollTimer();
      return;
    }
    if (this.pollTimer === undefined) {
      this.pollTimer = setInterval(() => {
        if (this.disposed || !this.controller.needsBackgroundPolling()) {
          this.clearPollTimer();
          return;
        }
        void this.controller.pollStatus();
      }, 1500);
    }
  }

  aboutToAppear(): void {
    if (this.disposed) return;
    void this.controller.refreshStatus();
    this.syncPollingTimer();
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

  public setManifestUrlDraft(url: string, bumpInput: boolean = false): void {
    this.manifestUrlDraft = String(url || "");
    if (bumpInput) {
      this.__urlInputRev.set(Number(this.__urlInputRev.get() || 0) + 1);
    }
  }

  public setLocalPathDraft(p: string, bumpInput: boolean = false): void {
    this.localPathDraft = String(p || "");
    if (bumpInput) {
      this.__pathInputRev.set(Number(this.__pathInputRev.get() || 0) + 1);
    }
  }

  public handleBack(): void {
    if (this.vm.rebootModalOpen) {
      this.controller.dismissRebootConfirm();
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

  public async onPickLocal(): Promise<void> {
    if (this.controller.isActive()) return;
    const picked = await this.controller.pickLocalPackagePath(this.abilityCtx);
    if (picked.length > 0 && !this.controller.isActive()) {
      this.setLocalPathDraft(picked, true);
      await this.controller.inspectLocalPackage(picked);
    }
  }

  aboutToDisappear(): void {
    this.disposed = true;
    this.clearToastTimer();
    this.clearPollTimer();
    removeSafeAreaListener(this.safeCb);
    removeDarkModeListener(this.darkCb);
    this.controller.unsubscribe(this.otaCb);
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    this.clearToastTimer();
    this.clearPollTimer();
    removeSafeAreaListener(this.safeCb);
    removeDarkModeListener(this.darkCb);
    this.controller.unsubscribe(this.otaCb);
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
      this.__rev.get();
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
      this.__rev.get();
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

  private renderSystemStatusCard(): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    this.renderCardContainer(() => {
      this.observeComponentCreation2(() => {
        this.__rev.get();
        Row.create({ space: 12 });
        Row.width("100%");
        Row.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 14, bottom: 12 });
        Row.alignItems(VerticalAlign.Center);
      }, Row);

      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        Column.create();
        Column.width(36);
        Column.height(36);
        Column.flexShrink(0);
        Column.borderRadius(18);
        Column.backgroundColor(this.vm.daemonOnline ? th.iconBlueBg : th.badgeNeutralBg);
        Column.justifyContent(FlexAlign.Center);
        Column.alignItems(HorizontalAlign.Center);
      }, Column);
      renderSymbolIcon(
        this,
        getDark,
        OTA_SYMBOL.local_badge_arrow_2_circlepath_fill,
        20,
        (th) => { this.__rev.get(); return this.vm.daemonOnline ? th.iconBlueFg : th.textSecondary; },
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
        const ver = this.vm.currentVersion.length > 0 ? this.vm.currentVersion : "暂未读取到版本信息";
        Text.create(ver);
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
        const slotText = this.vm.activeSlot.length > 0 ? ("当前活动槽位 " + this.vm.activeSlot) : "活动槽位待同步";
        const fpText = this.vm.currentKeyFp.length > 0 ? ("，签名指纹 " + this.vm.currentKeyFp.slice(0, 8)) : "";
        Text.create(slotText + fpText);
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

      /* Battery & thermal telemetry row */
      this.observeComponentCreation2(() => {
        this.__rev.get();
        Row.create({ space: 12 });
        Row.width("100%");
        Row.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 10, bottom: 12 });
        Row.alignItems(VerticalAlign.Center);
      }, Row);
      renderSymbolIcon(this, getDark, OTA_SYMBOL.battery, 18, (th) => { this.__rev.get(); return this.vm.batteryPct >= 0 && this.vm.batteryPct < 30 ? th.dangerText : th.accentGreen; }, 1.0);
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const bTxt = this.vm.batteryPct >= 0 ? ("电量 " + String(this.vm.batteryPct) + "%") : "电量待读取";
        Text.create(bTxt);
        Text.layoutWeight(1);
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(this.vm.batteryPct >= 0 && this.vm.batteryPct < 30 ? th.dangerText : th.textPrimary);
      }, Text);
      Text.pop();
      renderSymbolIcon(this, getDark, OTA_SYMBOL.thermometer, 18, (th) => { this.__rev.get(); return this.vm.throttled ? th.warningText : th.textSecondary; }, 1.0);
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const tTxt = this.vm.tempDeciC > 0 ? ("温度 " + (this.vm.tempDeciC / 10).toFixed(1) + " °C") : "温度待读取";
        Text.create(tTxt);
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(this.vm.throttled ? th.warningText : th.textPrimary);
      }, Text);
      Text.pop();
      Row.pop();

      /* Thermal throttling notice */
      this.observeComponentCreation2(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        Row.create({ space: 8 });
        Row.width("100%");
        Row.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 8, bottom: 10 });
        Row.backgroundColor(th.warningBg);
        Row.visibility(this.vm.throttled ? Visibility.Visible : Visibility.None);
      }, Row);
      renderSymbolIcon(this, getDark, OTA_SYMBOL.exclamationmark_triangle_fill, 18, (th) => th.warningText, 1.0);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create(THERMAL_THROTTLE_HINT_TEXT);
        Text.layoutWeight(1);
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.warningText);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();
      Row.pop();
    });
  }

  private renderOnlineUpdateCard(): void {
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
        Row.alignItems(VerticalAlign.Center);
      }, Row);
      renderSymbolIcon(this, getDark, OTA_SYMBOL.cloud_fill, 20, (th) => th.accent, 1.0);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("在线检查更新");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.textPrimary);
      }, Text);
      Text.pop();
      Row.pop();

      /* IME-safe TextInput: only rebuilds on explicit urlInputRev bump */
      this.observeComponentCreation2(() => {
        this.__urlInputRev.get();
        const th = getThemePalette(getDark());
        TextInput.create({
          text: this.manifestUrlDraft,
          placeholder: "输入私网存储或可信 HTTPS 更新清单地址"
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
          const next = String(val || "");
          if (next !== this.manifestUrlDraft) {
            this.manifestUrlDraft = next;
            this.controller.onManifestUrlChanged();
          }
        });
      }, TextInput);
      /* Leaf component: intentionally NO TextInput.pop() */

      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);
      this.renderActionButton(
        "检查更新",
        () => "primary",
        () => {
          if (this.controller.isActive()) return;
          this.controller.checkOnlineUpdate(this.manifestUrlDraft);
        },
        () => !this.controller.isActive()
      );
      this.renderActionButton(
        () => (this.vm.resumedFromBytes > 0 ? "继续下载" : "下载并校验"),
        () => "neutral",
        () => {
          if (this.controller.isActive()) return;
          this.controller.downloadAndInspectOnline();
        },
        () => !this.controller.isActive() && this.vm.hasUpdate && this.vm.onlineManifest !== null
      );
      Row.pop();
      Column.pop();
    });
  }

  private renderLocalPackageCard(): void {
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
        Row.alignItems(VerticalAlign.Center);
      }, Row);
      renderSymbolIcon(this, getDark, OTA_SYMBOL.folder_fill, 20, (th) => th.iconOrangeBg, 1.0);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("本地安装包");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.textPrimary);
      }, Text);
      Text.pop();
      Row.pop();

      /* IME-safe TextInput */
      this.observeComponentCreation2(() => {
        this.__pathInputRev.get();
        const th = getThemePalette(getDark());
        TextInput.create({
          text: this.localPathDraft,
          placeholder: "输入本地绝对路径（扩展名须为 .sota）"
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
          const next = String(val || "");
          if (next !== this.localPathDraft) {
            this.localPathDraft = next;
            this.controller.onLocalPathChanged();
          }
        });
      }, TextInput);
      /* Leaf component: intentionally NO TextInput.pop() */

      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);
      this.renderActionButton(
        "选择本地包",
        () => "neutral",
        () => {
          if (this.controller.isActive()) return;
          this.onPickLocal();
        },
        () => !this.controller.isActive()
      );
      this.renderActionButton(
        "校验安装包",
        () => "primary",
        () => {
          if (this.controller.isActive()) return;
          this.controller.inspectLocalPackage(this.localPathDraft);
        },
        () => !this.controller.isActive()
      );
      Row.pop();
      Column.pop();
    });
  }

  private renderPreviewAndProgressCard(): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const show = Boolean(
        this.vm.hasUpdate ||
        this.vm.inspectedPackage !== null ||
        this.vm.state !== "idle" ||
        this.vm.progress > 0
      );
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 14, bottom: 14 });
      Column.backgroundColor(getThemePalette(getDark()).cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(show ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const title = this.vm.targetVersionDisplay.length > 0
        ? ("目标版本 " + this.vm.targetVersionDisplay)
        : "更新任务进度";
      Text.create(title);
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const cur = this.vm.currentVersion.length > 0 ? this.vm.currentVersion : "当前系统";
      const sizeStr = this.vm.packageSizeDisplay.length > 0 ? ("，包体积 " + this.vm.packageSizeDisplay) : "";
      Text.create("当前版本 " + cur + sizeStr);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Cross-key / same-key highlighted notice box */
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const hint = this.vm.planHint || (this.vm.isCrossKey ? CROSS_KEY_HINT_TEXT : SAME_KEY_HINT_TEXT);
      Row.create({ space: 8 });
      Row.width("100%");
      Row.padding({ left: 12, right: 12, top: 10, bottom: 10 });
      Row.borderRadius(INNER_RADIUS);
      Row.backgroundColor(this.vm.isCrossKey ? th.warningBg : th.badgeSuccessBg);
      Row.visibility(hint.length > 0 ? Visibility.Visible : Visibility.None);
    }, Row);
    renderSymbolIcon(
      this,
      getDark,
      () => { this.__rev.get(); return this.vm.isCrossKey ? OTA_SYMBOL.exclamationmark_triangle_fill : OTA_SYMBOL.checkmark_shield_fill; },
      18,
      (th) => { this.__rev.get(); return this.vm.isCrossKey ? th.warningText : th.badgeSuccessFg; },
      1.0
    );
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const hint = this.vm.planHint || (this.vm.isCrossKey ? CROSS_KEY_HINT_TEXT : SAME_KEY_HINT_TEXT);
      Text.create(hint);
      Text.layoutWeight(1);
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(this.vm.isCrossKey ? th.warningText : th.badgeSuccessFg);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Row.pop();

    /* Progress label & bar */
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const lbl = this.vm.stageLabel.length > 0 ? this.vm.stageLabel : "等待操作";
      const pct = Math.max(0, Math.min(100, this.vm.progress));
      const bytePart = this.vm.bytesTotal > 0
        ? ("，" + formatBytes(this.vm.bytesWritten) + " / " + formatBytes(this.vm.bytesTotal))
        : "";
      Text.create(lbl + "（" + String(pct) + "%" + bytePart + "）");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(this.vm.state === "failed" ? th.dangerText : (this.vm.state === "pending_reboot" ? th.accentGreen : th.accent));
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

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
      const pct = Math.max(0, Math.min(100, this.vm.progress));
      const barColor = this.vm.state === "failed"
        ? th.dangerSolidBg
        : (this.vm.state === "pending_reboot" ? th.accentGreen : th.accentSolidBg);
      Column.create();
      Column.width(String(pct) + "%");
      Column.height(8);
      Column.borderRadius(4);
      Column.backgroundColor(barColor);
    }, Column);
    Column.pop();
    Row.pop();

    /* Action buttons row */
    this.observeComponentCreation2(() => {
      this.__rev.get();
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);
    this.renderActionButton(
      () => (this.vm.state === "pending_reboot" ? "立即重启切换新系统" : "开始安装"),
      () => (this.vm.isCrossKey && this.vm.state !== "pending_reboot" ? "warning" : "primary"),
      () => {
        if (this.vm.state === "pending_reboot") {
          this.controller.openRebootConfirm();
        } else {
          this.controller.startUpdate();
        }
      },
      () => (this.vm.state === "pending_reboot" ? this.vm.canReboot : this.vm.canStartUpdate)
    );
    this.renderActionButton(
      "取消",
      () => "neutral",
      () => { this.controller.cancelUpdate(); },
      () => this.vm.canCancel
    );
    Row.pop();

    Column.pop();
  }

  private renderRebootModal(): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      Stack.create({ alignContent: Alignment.Center });
      Stack.width("100%");
      Stack.height("100%");
      Stack.backgroundColor(th.overlayScrim);
      Stack.padding({ left: 24, right: 24 });
      Stack.visibility(this.vm.rebootModalOpen ? Visibility.Visible : Visibility.None);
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
      const th = getThemePalette(getDark());
      Text.create("准备重启切换新系统");
      Text.width("100%");
      Text.fontSize(18);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const modeTip = this.vm.isCrossKey ? CROSS_KEY_HINT_TEXT : "重启后将直接切换至已写入的备用系统槽位。";
      Text.create(modeTip + "。" + AUTO_ROLLBACK_HINT_TEXT + "。");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 10 });
      Row.width("100%");
    }, Row);
    this.renderActionButton("稍后重启", () => "neutral", () => { this.controller.dismissRebootConfirm(); });
    this.renderActionButton("立即重启切换新系统", () => "primary", () => { this.controller.confirmReboot(); });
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

    /* Notice / Error feedback banner */
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const title = this.vm.noticeTitle;
      const isErr = this.vm.noticeIsError;
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding({ left: CARD_PAD_H, right: CARD_PAD_H, top: 12, bottom: 12 });
      Column.backgroundColor(isErr ? th.dangerBg : th.bannerBg);
      Column.borderRadius(INNER_RADIUS);
      Column.visibility(title.length > 0 ? Visibility.Visible : Visibility.None);
    }, Column);
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      Text.create(this.vm.noticeTitle);
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(this.vm.noticeIsError ? th.dangerText : th.accent);
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      Text.create(this.vm.noticeMessage);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      this.__rev.get();
      const th = getThemePalette(getDark());
      const sug = this.vm.error ? this.vm.error.suggestion : "";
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

    renderGroupHeader(this, getDark, "当前系统与安全状态", 4);
    this.renderSystemStatusCard();

    renderGroupHeader(this, getDark, "更新来源", 8);
    this.renderOnlineUpdateCard();
    this.renderLocalPackageCard();

    renderGroupHeader(this, getDark, "预检与安装进度", 8);
    this.renderPreviewAndProgressCard();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("更新过程采用高强度签名与分块校验保护。" + AUTO_ROLLBACK_HINT_TEXT + "。");
      Text.width("100%");
      Text.padding({ left: 12, right: 12, top: 4, bottom: 4 });
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    Column.pop();
    Scroll.pop();

    renderTopBar(this, {
      getDark,
      getSafeTop: () => Number(this.__safeTopVp.get() || 0),
      getSafeLeft: () => Number(this.__safeLeftVp.get() || 0),
      getSafeRight: () => Number(this.__safeRightVp.get() || 0),
      getTitle: () => "软件更新",
      getCollapsed: () => Boolean(this.__headerCollapsed.get()),
      getShowBack: () => true,
      onBack: () => { this.handleBack(); },
      rightAction: {
        getLabel: () => { this.__rev.get(); return this.controller.isActive() ? "更新中" : "刷新"; },
        getVisible: () => { this.__rev.get(); return !this.controller.isActive(); },
        onClick: () => {
          if (this.controller.isActive()) return;
          void this.controller.refreshStatus();
        }
      }
    });

    this.renderRebootModal();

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
  (localStorage?: any) => new SoftwareUpdatePage(undefined, {}, localStorage || readSharedHostLocalStorage()),
  "",
  {
    bundleName: "org.paeoniaos.device.services",
    moduleName: "entry",
    pagePath: "ota/SoftwareUpdatePage",
    pageFullPath: "entry/src/main/ets/ota/SoftwareUpdatePage",
    integratedHsp: "false",
    moduleType: "followWithHap"
  }
);
