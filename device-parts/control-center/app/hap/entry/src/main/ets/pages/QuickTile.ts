/* SPDX-License-Identifier: Apache-2.0
 * QuickTile.ts - HarmonyOS 7.0 light/dark adaptive flashlight dimmer panel:
 *   - Centered 0..255 Weber-Fechner stepless flashlight brightness Slider (leaf, no .pop())
 *   - Linear haptic detent every 16 levels (shouldTriggerHapticDetent)
 *   - Zero-fabrication conditional warm-to-cool CCT Slider (ONLY shown when
 *     torchDualCctVerified === true; hidden by default -> 50%/50% matched current)
 */
import router from "@ohos:router";
import vibrator from "@ohos:vibrator";
import { ControlBridge } from "../model/ControlBridge";
import {
  TORCH_MAX_LEVEL,
  TORCH_MAX_CCT,
  clampTorchLevel,
  clampTorchCct,
  shouldTriggerHapticDetent,
  solveTorchChannels
} from "../model/TorchMath";
import {
  getHostEmbedded,
  readSharedHostLocalStorage,
  resolvePageHostSessionToken,
  requestPanelClose,
  getSafeTopVp,
  getSafeBottomVp,
  getSafeLeftVp,
  getSafeRightVp,
  addSafeAreaListener,
  removeSafeAreaListener,
  getDarkMode,
  addDarkModeListener,
  removeDarkModeListener,
  getThemePalette
} from "../model/SafeAreaBus";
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
  renderSymbolIcon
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
declare const Slider: any;
declare const SliderStyle: any;
declare const Axis: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const Alignment: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const TextAlign: any;
declare const TextOverflow: any;
declare const BarState: any;
declare const EdgeEffect: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

const PRESET_LEVELS: number[] = [0, 64, 128, 192, 255];
const PRESET_LABELS: string[] = ["关", "25%", "50%", "75%", "满亮"];

function thermalLabel(state: number): string {
  if (state >= 2) return "温度较高，已自动限制亮度以保护设备";
  if (state === 1) return "设备偏温，已适当降低最大亮度";
  return "温度正常，支持 256 级无级调光";
}

export class QuickTile extends ViewPU {
  private bridge: ControlBridge;
  private obsList: any[];
  private disposed: boolean = false;
  private readonly startedHostEmbedded: boolean;
  private readonly boundHostSessionToken: string;
  private safeAreaListener: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private darkModeListener: ((dark: boolean) => void) | undefined = undefined;
  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __darkMode: any;
  private __torchLevel: any;
  private __torchCct: any;
  private __torchMa: any;
  private __torchDualCctVerified: any;
  private __torchThermalState: any;
  private __statusNote: any;
  private __controlSyncRev: any;
  private hapticTickCount: number = 0;

  constructor(parent: any, params: any, localStorage: any = undefined, elmtId: number = -1, extraInfo: any = undefined) {
    const lsArg = (localStorage && typeof localStorage === "object") ? localStorage : undefined;
    const resolvedId = typeof localStorage === "number" ? localStorage : elmtId;
    super(parent, lsArg, resolvedId, extraInfo);
    this.startedHostEmbedded = getHostEmbedded();
    let isRootRoute = true;
    try {
      isRootRoute = Number(router.getLength ? router.getLength() : 0) <= 1;
    } catch (_e) {
    }
    this.boundHostSessionToken = resolvePageHostSessionToken("pages/QuickTile", lsArg, params, this, isRootRoute);
    this.bridge = new ControlBridge();
    this.obsList = [];

    const st = this.bridge.loadState();
    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(getSafeLeftVp());
    this.__safeRightVp = this.mkObs(getSafeRightVp());
    this.__darkMode = this.mkObs(getDarkMode());
    this.__torchLevel = this.mkObs(clampTorchLevel(st.torchLevel));
    this.__torchCct = this.mkObs(clampTorchCct(st.torchCct));
    this.__torchMa = this.mkObs(st.torchMa);
    this.__torchDualCctVerified = this.mkObs(Boolean(st.torchDualCctVerified));
    this.__torchThermalState = this.mkObs(st.torchThermalState);
    this.__statusNote = this.mkObs(thermalLabel(st.torchThermalState));
    this.__controlSyncRev = this.mkObs(0);

    this.safeAreaListener = (topVp: number, botVp: number, leftVp: number, rightVp: number) => {
      if (!this.disposed) {
        this.__safeTopVp.set(topVp);
        this.__safeBottomVp.set(botVp);
        this.__safeLeftVp.set(leftVp);
        this.__safeRightVp.set(rightVp);
      }
    };
    addSafeAreaListener(this.safeAreaListener);
    this.darkModeListener = (dark: boolean) => {
      if (!this.disposed) {
        this.__darkMode.set(dark);
      }
    };
    addDarkModeListener(this.darkModeListener);

    this.setInitiallyProvidedValue(params);
    this.finalizeConstruction();
  }

  private mkObs(v: any): any {
    const p = new ObservedPropertySimplePU(v, this, "");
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
    removeDarkModeListener(this.darkModeListener);
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    removeSafeAreaListener(this.safeAreaListener);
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

  isCctSliderVisible(): boolean {
    return Boolean(this.__torchDualCctVerified.get());
  }

  getHapticTickCount(): number {
    return this.hapticTickCount;
  }

  private emitHapticDetent(): void {
    this.hapticTickCount += 1;
    try {
      if (vibrator && typeof vibrator.startVibration === "function") {
        vibrator.startVibration(
          { type: "preset", effectId: "haptic.clock.timer", count: 1 },
          { usage: "touch" }
        );
      }
    } catch (_e) {
    }
  }

  applyTorch(nextLevel: number, nextCct: number): boolean {
    const prevLevel = clampTorchLevel(this.__torchLevel.get());
    const l = clampTorchLevel(nextLevel);
    const verified = Boolean(this.__torchDualCctVerified.get());
    const c = verified ? clampTorchCct(nextCct) : 50;

    if (shouldTriggerHapticDetent(prevLevel, l)) {
      this.emitHapticDetent();
    }

    const res = this.bridge.setTorch(l, c);
    if (res.ok) {
      this.__torchLevel.set(res.level);
      this.__torchCct.set(res.dualCctVerified ? res.cct : 50);
      this.__torchMa.set(res.effMa);
      this.__torchDualCctVerified.set(res.dualCctVerified);
      this.__torchThermalState.set(res.thermalState);
      this.__statusNote.set(thermalLabel(res.thermalState));
      return true;
    }

    const plan = solveTorchChannels(prevLevel, this.__torchCct.get(), verified);
    this.__torchMa.set(Math.round(plan.effTotalMa));
    this.__controlSyncRev.set(Number(this.__controlSyncRev.get() || 0) + 1);
    this.__statusNote.set(sanitizeUserMessage(res.error, "手电筒暂不可用，请检查相机是否正在使用"));
    return false;
  }

  initialRender(): void {
    const getDark = (): boolean => Boolean(this.__darkMode.get());

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor(th.overlayScrim);
    }, Column);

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
        top: this.__safeTopVp.get() + 16,
        bottom: this.__safeBottomVp.get() + 24
      });
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    /* Adaptive light/dark frosted-glass card */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 14 });
      Column.width("100%");
      Column.padding(18);
      Column.backgroundColor(th.glassCardBg);
      Column.borderRadius(CARD_RADIUS);
      if (typeof Column.backdropBlur === "function") {
        Column.backdropBlur(40);
      }
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    this.observeComponentCreation2(() => {
      Row.create({ space: 10 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    renderSymbolIcon(this, getDark, SYS_SYMBOL.flashlight_on_fill, 22, (th) => th.torchAccent, 1.0);

    this.observeComponentCreation2(() => {
      Column.create({ space: 2 });
      Column.layoutWeight(1);
      Column.flexShrink(1);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("手电筒无级调光");
      Text.width("100%");
      Text.fontSize(20);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const pct = Math.round((this.__torchLevel.get() * 100) / TORCH_MAX_LEVEL);
      Text.create("当前亮度 " + String(pct) + "% (" + String(this.__torchMa.get()) + " mA)");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.torchAccent);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Column.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.flexShrink(0);
      Button.width(34);
      Button.height(34);
      Button.padding(0);
      Button.backgroundColor(th.glassBtnBg);
      Button.borderRadius(17);
      if (typeof Button.accessibilityText === "function") {
        Button.accessibilityText("关闭");
      }
      Button.onClick(() => {
        try {
          const stackLen = Number(router.getLength ? router.getLength() : 0);
          if (stackLen > 1) {
            router.back();
            return;
          }
        } catch (_e) {
        }
        requestPanelClose(this, this.boundHostSessionToken, this.startedHostEmbedded);
      });
    }, Button);
    renderSymbolIcon(this, getDark, SYS_SYMBOL.xmark, 18, (th) => th.textPrimary, 1.0);
    Button.pop();
    Row.pop();

    /* Centered large rounded vertical brightness pill (0..255) */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      Column.width(104);
      Column.height(210);
      Column.padding(10);
      Column.backgroundColor(th.glassTrackBg);
      Column.borderRadius(32);
      Column.justifyContent(FlexAlign.Center);
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    if (typeof Slider !== "undefined") {
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        this.__controlSyncRev.get();
        Slider.create({
          value: this.__torchLevel.get(),
          min: 0,
          max: TORCH_MAX_LEVEL,
          step: 1,
          style: typeof SliderStyle !== "undefined" ? SliderStyle.InSet : 1,
          direction: typeof Axis !== "undefined" ? Axis.Vertical : 0,
          reverse: true
        });
        Slider.height(176);
        Slider.trackThickness(44);
        Slider.selectedColor(th.torchAccent);
        Slider.trackColor(th.glassSliderTrack);
        Slider.onChange((val: number) => {
          const rounded = Math.round(Number(val));
          if (!Number.isFinite(rounded)) return;
          const clamped = clampTorchLevel(rounded);
          if (clamped === clampTorchLevel(this.__torchLevel.get())) return;
          this.applyTorch(clamped, this.__torchCct.get());
        });
      }, Slider);
      /* Leaf component in .130 SP10 ArkUI: intentionally NO Slider.pop() */
    } else {
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("亮度 " + String(this.__torchLevel.get()) + " / 255");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.torchAccent);
      }, Text);
      Text.pop();
    }
    Column.pop();

    /* Quick brightness presets (5-col row) */
    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);

    for (let pi = 0; pi < PRESET_LEVELS.length; ++pi) {
      const lv = PRESET_LEVELS[pi];
      const lbl = PRESET_LABELS[pi];
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const active = (this.__torchLevel.get() === lv);
        Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
        Button.layoutWeight(1);
        Button.constraintSize({ minWidth: 0, minHeight: 36 });
        Button.padding({ left: 2, right: 2, top: 4, bottom: 4 });
        Button.backgroundColor(active ? th.torchAccent : th.glassBtnBg);
        Button.borderRadius(INNER_RADIUS);
        Button.onClick(() => {
          this.applyTorch(lv, this.__torchCct.get());
        });
      }, Button);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const active = (this.__torchLevel.get() === lv);
        Text.create(lbl);
        Text.width("100%");
        Text.fontSize(12);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(active ? FontWeight.Medium : 400);
        Text.fontColor(active ? th.torchAccentText : th.textPrimary);
        Text.textAlign(TextAlign.Center);
        Text.maxLines(1);
      }, Text);
      Text.pop();
      Button.pop();
    }
    Row.pop();

    /* Conditional warm-to-cool CCT Slider: STRICTLY hidden unless torchDualCctVerified === true */
    if (this.__torchDualCctVerified.get()) {
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Column.create({ space: 8 });
        Column.width("100%");
        Column.padding(14);
        Column.backgroundColor(th.glassTileBg);
        Column.borderRadius(CARD_RADIUS);
      }, Column);

      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
        Row.justifyContent(FlexAlign.SpaceBetween);
        Row.alignItems(VerticalAlign.Center);
      }, Row);

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("双色温调节");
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
        const c = clampTorchCct(this.__torchCct.get());
        const tag = c < 40 ? "偏暖" : (c > 60 ? "偏冷" : "中性");
        Text.create(tag + " (" + String(c) + "%)");
        Text.flexShrink(0);
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.accent);
        Text.maxLines(1);
      }, Text);
      Text.pop();
      Row.pop();

      if (typeof Slider !== "undefined") {
        this.observeComponentCreation2(() => {
          const th = getThemePalette(getDark());
          this.__controlSyncRev.get();
          Slider.create({
            value: clampTorchCct(this.__torchCct.get()),
            min: 0,
            max: TORCH_MAX_CCT,
            step: 1,
            style: typeof SliderStyle !== "undefined" ? SliderStyle.InSet : 1,
            direction: (typeof Axis !== "undefined" && typeof Axis.Horizontal === "number") ? Axis.Horizontal : 1
          });
          Slider.width("100%");
          Slider.trackThickness(20);
          Slider.selectedColor(th.warmTint);
          Slider.trackColor(th.coolTint);
          if (typeof Slider.blockColor === "function") {
            Slider.blockColor(th.sliderBlock);
          }
          Slider.onChange((val: number) => {
            const rounded = Math.round(Number(val));
            if (!Number.isFinite(rounded)) return;
            const clamped = clampTorchCct(rounded);
            if (clamped === clampTorchCct(this.__torchCct.get())) return;
            this.applyTorch(this.__torchLevel.get(), clamped);
          });
        }, Slider);
        /* Leaf component in .130 SP10 ArkUI: intentionally NO Slider.pop() */
      }

      this.observeComponentCreation2(() => {
        Row.create({ space: 6 });
        Row.width("100%");
      }, Row);

      const cctPresets: Array<{ label: string; val: number }> = [
        { label: "暖光", val: 0 },
        { label: "中性", val: 50 },
        { label: "冷光", val: TORCH_MAX_CCT }
      ];
      for (let ci = 0; ci < cctPresets.length; ++ci) {
        const cp = cctPresets[ci];
        this.observeComponentCreation2(() => {
          const th = getThemePalette(getDark());
          const active = clampTorchCct(this.__torchCct.get()) === cp.val;
          Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
          Button.layoutWeight(1);
          Button.flexShrink(1);
          Button.constraintSize({ minWidth: 0, minHeight: 32 });
          Button.padding({ left: 4, right: 4, top: 2, bottom: 2 });
          Button.backgroundColor(active ? th.pillSoftBg : th.surfaceBg);
          Button.borderRadius(INNER_RADIUS);
          Button.onClick(() => {
            this.applyTorch(this.__torchLevel.get(), cp.val);
          });
        }, Button);
        this.observeComponentCreation2(() => {
          const th = getThemePalette(getDark());
          const active = clampTorchCct(this.__torchCct.get()) === cp.val;
          Text.create(cp.label);
          Text.width("100%");
          Text.fontSize(12);
          Text.maxFontScale(MAX_FONT_SCALE);
          Text.fontWeight(active ? FontWeight.Medium : 400);
          Text.fontColor(active ? th.accent : th.textSecondary);
          Text.textAlign(TextAlign.Center);
          Text.maxLines(1);
        }, Text);
        Text.pop();
        Button.pop();
      }
      Row.pop();
      Column.pop();
    } else {
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("当前为双灯均衡发光模式，待硬件色温校准后可解锁色温调节");
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
        Text.textAlign(TextAlign.Center);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();
    }

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__statusNote.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(this.__torchThermalState.get() >= 2 ? th.dangerText : th.textSecondary);
      Text.textAlign(TextAlign.Center);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    Column.pop();
    Column.pop();
    Scroll.pop();
    Column.pop();
  }
}

registerNamedRoute((localStorage?: any) => new QuickTile(
  undefined,
  {},
  (localStorage && typeof localStorage === "object") ? localStorage : readSharedHostLocalStorage()
), "", {
  bundleName: "org.uniohos.device.services",
  moduleName: "entry",
  pagePath: "pages/QuickTile",
  pageFullPath: "entry/src/main/ets/pages/QuickTile",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
