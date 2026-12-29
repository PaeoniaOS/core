/* SPDX-License-Identifier: Apache-2.0
 * PowerDialog.ts - HarmonyOS 7.0 light/dark adaptive advanced power menu.
 *
 * Preserves PowerProxyRouter & hardware reboot contract:
 *   - Shutdown / Reboot / Recovery / Fastbootd / Bootloader
 *   - Mandatory two-tap confirmation before invoking any power action.
 */
import router from "@ohos:router";
import { ControlBridge } from "../model/ControlBridge";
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
import type { ThemePalette } from "../model/SafeAreaBus";
import type { PowerMenuAction } from "../model/PowerProxyRouter";
import {
  PAGE_PAD_H,
  CARD_RADIUS,
  TITLE_FP,
  SUBTITLE_FP,
  GROUP_HEADER_FP,
  MAX_FONT_SCALE,
  ROW_ICON_BOX,
  ROW_ICON_SIZE,
  SYS_SYMBOL,
  wordBreakSafe,
  sanitizeUserMessage,
  renderDivider,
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
declare const Radio: any;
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

interface PowerActionSpec {
  id: PowerMenuAction;
  title: string;
  desc: string;
  symbolId: number;
  getBg: (th: ThemePalette) => string;
  getFg: (th: ThemePalette) => string;
}

const PRIMARY_ACTIONS: PowerActionSpec[] = [
  {
    id: "shutdown",
    title: "关机",
    desc: "安全关闭设备电源",
    symbolId: SYS_SYMBOL.power,
    getBg: (th) => th.iconRedBg,
    getFg: (th) => th.iconRedFg
  },
  {
    id: "reboot",
    title: "重新启动",
    desc: "正常重启并重新进入系统",
    symbolId: SYS_SYMBOL.arrow_clockwise,
    getBg: (th) => th.iconBlueBg,
    getFg: (th) => th.iconBlueFg
  }
];

const ADVANCED_ACTIONS: PowerActionSpec[] = [
  {
    id: "recovery",
    title: "恢复模式 (Recovery)",
    desc: "重启进入系统恢复环境，用于维护与修复",
    symbolId: SYS_SYMBOL.wrench_and_screwdriver,
    getBg: (th) => th.iconIndigoBg,
    getFg: (th) => th.iconIndigoFg
  },
  {
    id: "fastbootd",
    title: "刷写模式 (Fastbootd)",
    desc: "重启进入系统动态分区刷写模式",
    symbolId: SYS_SYMBOL.bolt_fill,
    getBg: (th) => th.iconGreenBg,
    getFg: (th) => th.iconGreenFg
  },
  {
    id: "bootloader",
    title: "引导模式 (Bootloader)",
    desc: "直接重启进入底层引导模式",
    symbolId: SYS_SYMBOL.gearshape_fill,
    getBg: (th) => th.iconOrangeBg,
    getFg: (th) => th.iconOrangeFg
  }
];

function specForAction(act: string): PowerActionSpec | undefined {
  for (let i = 0; i < PRIMARY_ACTIONS.length; ++i) {
    if (PRIMARY_ACTIONS[i].id === act) return PRIMARY_ACTIONS[i];
  }
  for (let i = 0; i < ADVANCED_ACTIONS.length; ++i) {
    if (ADVANCED_ACTIONS[i].id === act) return ADVANCED_ACTIONS[i];
  }
  return undefined;
}

export class PowerDialog extends ViewPU {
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
  private __pendingAction: any;
  private __statusNote: any;
  private __isError: any;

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
    this.boundHostSessionToken = resolvePageHostSessionToken("pages/PowerDialog", lsArg, params, this, isRootRoute);
    this.bridge = new ControlBridge();
    this.obsList = [];
    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(getSafeLeftVp());
    this.__safeRightVp = this.mkObs(getSafeRightVp());
    this.__darkMode = this.mkObs(getDarkMode());
    this.__pendingAction = this.mkObs("");
    this.__statusNote = this.mkObs("选择电源选项后，需再次点击下方确认按钮才会执行");
    this.__isError = this.mkObs(false);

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

  selectPending(action: PowerMenuAction): void {
    const spec = specForAction(action);
    if (!spec) return;
    this.__pendingAction.set(action);
    this.__isError.set(false);
    this.__statusNote.set("待确认: " + spec.title + " (" + spec.desc + ")");
  }

  confirmPending(): boolean {
    const act: string = String(this.__pendingAction.get() || "");
    if (act.length === 0) {
      this.__isError.set(true);
      this.__statusNote.set("请先选择要执行的电源选项");
      return false;
    }
    const res = this.bridge.execPowerAction(act as PowerMenuAction, true);
    this.__isError.set(!res.ok);
    if (res.ok) {
      const spec = specForAction(act);
      this.__statusNote.set(sanitizeUserMessage(res.message, "正在执行: " + (spec ? spec.title : act)));
      this.__pendingAction.set("");
      return true;
    }
    this.__statusNote.set("无法执行: " + sanitizeUserMessage(res.error, "系统拒绝了本次操作"));
    return false;
  }

  cancelPending(): void {
    this.__pendingAction.set("");
    this.__isError.set(false);
    this.__statusNote.set("已取消操作");
  }

  private renderActionRow(spec: PowerActionSpec): void {
    const getDark = (): boolean => Boolean(this.__darkMode.get());
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const selected = (this.__pendingAction.get() === spec.id);
      Row.create({ space: 12 });
      Row.width("100%");
      Row.constraintSize({ minHeight: 58 });
      Row.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Row.backgroundColor(selected ? th.glassTileSelectedBg : "#00000000");
      Row.alignItems(VerticalAlign.Center);
      Row.onClick(() => { this.selectPending(spec.id); });
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.flexShrink(0);
      Column.width(ROW_ICON_BOX);
      Column.height(ROW_ICON_BOX);
      Column.backgroundColor(spec.getBg(th));
      Column.borderRadius(Math.floor(ROW_ICON_BOX / 2));
      Column.justifyContent(FlexAlign.Center);
      Column.alignItems(HorizontalAlign.Center);
    }, Column);
    renderSymbolIcon(this, getDark, spec.symbolId, ROW_ICON_SIZE, spec.getFg, 1.0);
    Column.pop();

    this.observeComponentCreation2(() => {
      Column.create({ space: 2 });
      Column.layoutWeight(1);
      Column.flexShrink(1);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const selected = (this.__pendingAction.get() === spec.id);
      Text.create(spec.title);
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(selected ? th.accent : th.textPrimary);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(spec.desc);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.maxLines(3);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    this.observeComponentCreation2(() => {
      const selected = (this.__pendingAction.get() === spec.id);
      Radio.create({ value: spec.id, group: "power_menu_action" });
      Radio.checked(selected);
      Radio.width(20);
      Radio.height(20);
      Radio.flexShrink(0);
      if (typeof Radio.margin === "function") {
        Radio.margin(0);
      }
      Radio.onChange((checked: boolean) => {
        if (Boolean(checked) && this.__pendingAction.get() !== spec.id) {
          this.selectPending(spec.id);
        }
      });
    }, Radio);
    /* Leaf component in .130 SP10 ArkUI: intentionally NO Radio.pop() */

    Row.pop();
  }

  private renderActionGroup(heading: string, items: PowerActionSpec[]): void {
    const getDark = (): boolean => Boolean(this.__darkMode.get());
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(heading);
      Text.width("100%");
      Text.fontSize(GROUP_HEADER_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.groupHeaderText);
      Text.padding({ left: 8, right: 8 });
      Text.margin({ top: 4, bottom: 2 });
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.backgroundColor(th.glassTileBg);
      Column.borderRadius(CARD_RADIUS);
      Column.clip(true);
    }, Column);

    for (let i = 0; i < items.length; ++i) {
      if (i > 0) {
        renderDivider(this, getDark, 64, 16);
      }
      this.renderActionRow(items[i]);
    }
    Column.pop();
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

    /* Adaptive light/dark frosted-glass container */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 12 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(th.glassCardBg);
      Column.borderRadius(CARD_RADIUS);
      if (typeof Column.backdropBlur === "function") {
        Column.backdropBlur(40);
      }
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("高级电源菜单");
      Text.layoutWeight(1);
      Text.flexShrink(1);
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
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.flexShrink(0);
      Button.constraintSize({ minWidth: 56, minHeight: 34 });
      Button.padding({ left: 12, right: 12, top: 4, bottom: 4 });
      Button.backgroundColor(th.glassBtnBg);
      Button.borderRadius(17);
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
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("关闭");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();
    Row.pop();

    this.renderActionGroup("常规电源操作", PRIMARY_ACTIONS);
    this.renderActionGroup("高级重启选项", ADVANCED_ACTIONS);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__statusNote.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(this.__isError.get() ? th.dangerText : th.textSecondary);
      Text.padding({ left: 4, right: 4 });
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Mandatory double-confirmation bar */
    this.observeComponentCreation2(() => {
      const hasPending = String(this.__pendingAction.get() || "").length > 0;
      Row.create({ space: 10 });
      Row.width("100%");
      Row.visibility(hasPending ? Visibility.Visible : Visibility.None);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.layoutWeight(1);
      Button.constraintSize({ minWidth: 0, minHeight: 44 });
      Button.padding({ left: 8, right: 8, top: 8, bottom: 8 });
      Button.backgroundColor(th.glassBtnBg);
      Button.borderRadius(CARD_RADIUS);
      Button.onClick(() => { this.cancelPending(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("取消");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.layoutWeight(2);
      Button.constraintSize({ minWidth: 0, minHeight: 44 });
      Button.padding({ left: 10, right: 10, top: 8, bottom: 8 });
      Button.backgroundColor(th.dangerSolidBg);
      Button.borderRadius(CARD_RADIUS);
      Button.onClick(() => { this.confirmPending(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const spec = specForAction(String(this.__pendingAction.get() || ""));
      Text.create("确认执行: " + (spec ? spec.title : ""));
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

    Row.pop();
    Column.pop();
    Column.pop();
    Scroll.pop();
    Column.pop();
  }
}

registerNamedRoute((localStorage?: any) => new PowerDialog(
  undefined,
  {},
  (localStorage && typeof localStorage === "object") ? localStorage : readSharedHostLocalStorage()
), "", {
  bundleName: "org.paeoniaos.device.services",
  moduleName: "entry",
  pagePath: "pages/PowerDialog",
  pageFullPath: "entry/src/main/ets/pages/PowerDialog",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
