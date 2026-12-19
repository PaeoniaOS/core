/* SPDX-License-Identifier: Apache-2.0
 * InstallSheet.ts - Native HarmonyOS 7.0 package installation confirmation sheet.
 * Preserves P1-19 immutable per-page requestId / LocalStorage isolation.
 */
import { ControlBridge } from "../model/ControlBridge";
import {
  claimPendingRequest,
  releaseClaimedForWindowRecreate,
  beginInstallRequestSubmission,
  updateInstallRequestStatus
} from "../model/InstallUriBus";
import type { InstallRequestRecord } from "../model/InstallUriBus";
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
  getThemePalette
} from "../model/SafeAreaBus";
import {
  PAGE_PAD_H,
  CARD_RADIUS,
  TITLE_FP,
  SUBTITLE_FP,
  MAX_FONT_SCALE,
  DIVIDER_STROKE,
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

function extractFileName(uri: string): string {
  if (!uri || uri.length === 0) return "未选择文件";
  const idx = uri.lastIndexOf("/");
  return idx >= 0 && idx + 1 < uri.length ? uri.substring(idx + 1) : uri;
}

function isApkPath(uri: string): boolean {
  const s = String(uri || "").trim().toLowerCase();
  return s.length > 4 && s.substring(s.length - 4) === ".apk";
}

export class InstallSheet extends ViewPU {
  private bridge: ControlBridge;
  private obsList: any[];
  private disposed: boolean = false;
  /* P1-19: Immutable per-page request binding so concurrent opens NEVER hijack confirmation */
  private readonly boundRequestId: string;
  private readonly boundOwnerAbilityId: string;
  private readonly boundHandoverGen: number;
  private readonly boundUri: string;
  private readonly boundFileName: string;
  private readonly boundSource: string;
  private explicitlyCancelled: boolean = false;
  private safeAreaListener: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private darkModeListener: ((dark: boolean) => void) | undefined = undefined;
  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __darkMode: any;
  private __requestIdLabel: any;
  private __pkgSource: any;
  private __pkgUri: any;
  private __pkgName: any;
  private __busy: any;
  private __isError: any;
  private __statusMsg: any;

  constructor(parent: any, params: any, localStorage: any = undefined, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, localStorage, elmtId, extraInfo);
    this.bridge = new ControlBridge();
    this.obsList = [];
    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(getSafeLeftVp());
    this.__safeRightVp = this.mkObs(getSafeRightVp());
    this.__darkMode = this.mkObs(getDarkMode());

    /* P1-19: Strict deterministic per-page binding priority:
     * 1) Explicit params.requestId -> atomic claim by ID
     * 2) Per-Ability LocalStorage ("boundInstallRequestId") -> atomic claim by ID
     * 3) Production zero-arg route factory -> atomic FIFO claimPendingRequest() (consumed on claim) */
    let boundRec: InstallRequestRecord | undefined = undefined;
    const storage = localStorage || (params && params.localStorage) || (this as any).localStorage_;
    const explicit = params && typeof params.requestId === "string" ? params.requestId.trim() : undefined;
    if (storage) {
      const id = typeof storage.get === "function" ? storage.get("boundInstallRequestId") : undefined;
      const owner = typeof storage.get === "function" ? storage.get("abilityInstanceId") : undefined;
      if (typeof id === "string" && (explicit === undefined || explicit === id)) {
        boundRec = claimPendingRequest(id, owner);
      }
    } else {
      boundRec = claimPendingRequest(explicit);
    }
    this.boundRequestId = boundRec ? boundRec.requestId : "";
    this.boundOwnerAbilityId = boundRec ? boundRec.abilityInstanceId : "";
    this.boundHandoverGen = boundRec ? boundRec.handoverGen : 0;
    this.boundUri = boundRec ? boundRec.uri : "";
    this.boundFileName = boundRec ? boundRec.fileName : extractFileName(this.boundUri);
    this.boundSource = boundRec ? boundRec.source : "未知来源";

    this.__requestIdLabel = this.mkObs(this.boundRequestId.length > 0 ? this.boundRequestId : "未绑定请求");
    this.__pkgSource = this.mkObs(this.boundSource);
    this.__pkgUri = this.mkObs(this.boundUri.length > 0 ? this.boundUri : "等待选择安装包文件");
    this.__pkgName = this.mkObs(this.boundFileName);
    this.__busy = this.mkObs(false);
    this.__isError = this.mkObs(false);
    this.__statusMsg = this.mkObs(
      this.boundUri.length > 0
        ? "请核对来源与文件名后，点击下方按钮确认安装"
        : "支持安装 .hap、.hsp、.app 与 .apk 格式的应用安装包"
    );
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
    if (!this.explicitlyCancelled && this.boundRequestId.length > 0) {
      releaseClaimedForWindowRecreate(
        this.boundRequestId,
        this.boundOwnerAbilityId,
        this.boundHandoverGen
      );
    }
    removeSafeAreaListener(this.safeAreaListener);
    removeDarkModeListener(this.darkModeListener);
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    if (!this.explicitlyCancelled && this.boundRequestId.length > 0) {
      releaseClaimedForWindowRecreate(
        this.boundRequestId,
        this.boundOwnerAbilityId,
        this.boundHandoverGen
      );
    }
    removeSafeAreaListener(this.safeAreaListener);
    removeDarkModeListener(this.darkModeListener);
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    SubscriberManager.Get().delete(this.id__());
    this.aboutToBeDeletedInternal();
  }

  cancelInstall(): void {
    if (this.__busy.get()) return;
    if (this.boundRequestId.length === 0) return;
    this.explicitlyCancelled = true;
    updateInstallRequestStatus(this.boundRequestId, "cancelled");
    if (!this.disposed) {
      this.__isError.set(false);
      this.__statusMsg.set("已取消本次安装");
    }
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  getBoundRequestId(): string {
    return this.boundRequestId;
  }

  getBoundUri(): string {
    return this.boundUri;
  }

  private confirmInstallAsync(): void {
    if (this.__busy.get()) return;
    /* P1-19: Atomically verify & lock single-submission state by boundRequestId. */
    const guard = beginInstallRequestSubmission(this.boundRequestId);
    if (!guard.ok || !guard.record || guard.record.uri.length === 0) {
      this.__isError.set(true);
      this.__statusMsg.set(sanitizeUserMessage(guard.reason || "", "未检测到有效的安装请求，已自动拒绝"));
      return;
    }
    const targetUri = guard.record.uri;
    this.__pkgUri.set(targetUri);
    this.__pkgName.set(guard.record.fileName || this.boundFileName);
    this.__busy.set(true);
    this.__isError.set(false);
    this.__statusMsg.set("正在提交安装请求并校验文件，请稍候...");

    const p = isApkPath(targetUri)
      ? this.bridge.getAnCoFusionBridge().installApkAsync(targetUri, { requestId: this.boundRequestId })
      : this.bridge.installPackageAsync(targetUri);

    p.then((res) => {
      if (this.boundRequestId.length > 0) {
        updateInstallRequestStatus(this.boundRequestId, res.ok ? "completed" : "failed");
      }
      if (this.disposed) return;
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      this.__statusMsg.set(sanitizeUserMessage(res.message || "", res.ok ? "安装完成" : "安装未完成"));
    }).catch(() => {
      if (this.boundRequestId.length > 0) {
        updateInstallRequestStatus(this.boundRequestId, "failed");
      }
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__statusMsg.set("安装过程出现异常，已自动中止");
      }
    });
  }

  private renderInfoItem(label: string, getVal: () => string, emphasize: boolean = false): void {
    this.observeComponentCreation2(() => {
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(label);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(this.__darkMode.get());
      Text.create(getVal());
      Text.width("100%");
      Text.fontSize(emphasize ? TITLE_FP : SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(emphasize ? FontWeight.Medium : 400);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();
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

    /* Fixed Top Safe-Area Header */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.flexShrink(0);
      Column.padding({
        left: PAGE_PAD_H + this.__safeLeftVp.get(),
        right: PAGE_PAD_H + this.__safeRightVp.get(),
        top: this.__safeTopVp.get(),
        bottom: 10
      });
      Column.backgroundColor(th.pageBg);
      Column.border({ width: { bottom: DIVIDER_STROKE }, color: th.divider });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("应用安装确认");
      Text.width("100%");
      Text.fontSize(20);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Column.pop();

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
        top: 16,
        bottom: this.__safeBottomVp.get() + 24
      });
    }, Column);

    /* Package Details Card */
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

    this.observeComponentCreation2(() => {
      Row.create({ space: 12 });
      Row.width("100%");
      Row.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.flexShrink(0);
      Column.width(40);
      Column.height(40);
      Column.backgroundColor(th.iconBlueBg);
      Column.borderRadius(12);
      Column.justifyContent(FlexAlign.Center);
      Column.alignItems(HorizontalAlign.Center);
    }, Column);
    renderSymbolIcon(this, getDark, SYS_SYMBOL.arrow_down_circle, 22, (th) => th.iconBlueFg, 1.0);
    Column.pop();

    this.observeComponentCreation2(() => {
      Column.create({ space: 2 });
      Column.layoutWeight(1);
      Column.flexShrink(1);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__pkgName.get()));
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("来源: " + String(this.__pkgSource.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();
    Row.pop();

    renderDivider(this, getDark, 16, 16);
    this.renderInfoItem("请求编号", () => String(this.__requestIdLabel.get()));
    renderDivider(this, getDark, 16, 16);
    this.renderInfoItem("文件位置", () => String(this.__pkgUri.get()));
    Column.pop();

    /* Security Hint & Status Card */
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
      Text.create("安全提示: 安装请求将由系统安装服务统一校验，若文件异常将自动拒绝安装。");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.warningText);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    renderDivider(this, getDark, 0, 0);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__statusMsg.get()));
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(this.__isError.get() ? th.dangerText : th.accent);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();

    /* Action Buttons */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: !busy });
      Button.width("100%");
      Button.constraintSize({ minHeight: 44 });
      Button.padding({ left: 16, right: 16, top: 10, bottom: 10 });
      Button.backgroundColor(busy ? th.disabledBg : th.accent);
      Button.borderRadius(CARD_RADIUS);
      Button.onClick(() => { this.confirmInstallAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      Text.create(busy ? "正在提交校验..." : "确认执行校验与安装");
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

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: !busy });
      Button.width("100%");
      Button.constraintSize({ minHeight: 44 });
      Button.padding({ left: 16, right: 16, top: 10, bottom: 10 });
      Button.backgroundColor(busy ? th.disabledBg : th.neutralBtnBg);
      Button.borderRadius(CARD_RADIUS);
      Button.onClick(() => { this.cancelInstall(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      Text.create("取消本次安装");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(busy ? th.disabledText : th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    Column.pop();
    Scroll.pop();
    Column.pop();
  }
}

registerNamedRoute((localStorage?: any) => new InstallSheet(undefined, {}, localStorage), "", {
  bundleName: "org.uniohos.device.services",
  moduleName: "entry",
  pagePath: "pages/InstallSheet",
  pageFullPath: "entry/src/main/ets/pages/InstallSheet",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
