/* SPDX-License-Identifier: Apache-2.0 */
import { AncoViewportBridge } from "../model/AncoViewportBridge";
import type { AncoViewportSnapshot } from "../model/AncoViewportBridge";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const AppStorage: any;
declare const Column: any;
declare const Row: any;
declare const Scroll: any;
declare const Text: any;
declare const Button: any;
declare const TextInput: any;
declare const XComponent: any;
declare const XComponentController: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const Visibility: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

export class Index extends ViewPU {
  private bridge: AncoViewportBridge;
  private xcController: any;
  private obsList: any[];
  private pollTimer: number;
  private handledLaunchSeq: number;
  private handledNotifClickSeq: number;
  private handledShareInSeq: number;

  private __statusLine: any;
  private __subStatusLine: any;
  private __showPanel: any;
  private __imeBarVisible: any;
  private __imeDraft: any;
  private __clipBanner: any;

  constructor(parent: any, params: any, __localStorage?: any, elmtId: number = -1, paramsLambda?: any, extraInfo?: any) {
    super(parent, params, __localStorage, elmtId, paramsLambda, extraInfo);
    if (typeof paramsLambda === "function") {
      this.paramsGenerator_ = paramsLambda;
    }

    this.bridge = new AncoViewportBridge();
    this.xcController = (typeof XComponentController !== "undefined") ? new XComponentController() : {};
    this.obsList = [];
    this.pollTimer = -1;
    this.handledLaunchSeq = 0;
    this.handledNotifClickSeq = 0;
    this.handledShareInSeq = 0;

    this.__statusLine = this.regObs("AnCo Android 17 | 8.26ms 零拷贝融合视口", "statusLine");
    this.__subStatusLine = this.regObs("零拷贝帧: 0 | 触控: 0 | 网络: VALIDATED | 音频: 待命", "subStatusLine");
    this.__showPanel = this.regObs(false, "showPanel");
    this.__imeBarVisible = this.regObs(false, "imeBarVisible");
    this.__imeDraft = this.regObs("", "imeDraft");
    this.__clipBanner = this.regObs("横幅通知直达 / 零拷贝分享面板 / 经典胶片色彩双栈 (Hald8Color Dual-Stack)已就绪", "clipBanner");
    this.setInitiallyProvidedValue(params);
    this.finalizeConstruction();
  }

  private regObs(initVal: any, name: string): any {
    const p = new ObservedPropertySimplePU(initVal, this, name);
    this.obsList.push(p);
    return p;
  }

  setInitiallyProvidedValue(_params: any): void {}

  updateStateVars(_params: any): void {}

  purgeVariableDependenciesOnElmtId(rmElmtId: number): void {
    for (let i = 0; i < this.obsList.length; i++) {
      this.obsList[i].purgeDependencyOnElmtId(rmElmtId);
    }
  }

  aboutToBeDeleted(): void {
    if (this.pollTimer !== -1) {
      clearInterval(this.pollTimer);
      this.pollTimer = -1;
    }
    for (let i = 0; i < this.obsList.length; i++) {
      this.obsList[i].aboutToBeDeleted();
    }
    try {
      if (typeof (this as any).aboutToBeDeletedInternal === "function") {
        (this as any).aboutToBeDeletedInternal();
      }
    } catch (_e) {
    }
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  aboutToAppear(): void {
    this.bridge.connect();
    this.checkPendingWants();
    this.refreshState();
    this.pollTimer = setInterval(() => {
      this.checkPendingWants();
      this.refreshState();
    }, 350);
  }

  aboutToDisappear(): void {
    if (this.pollTimer !== -1) {
      clearInterval(this.pollTimer);
      this.pollTimer = -1;
    }
    this.bridge.disconnect();
  }

  private checkPendingWants(): void {
    const clickSeq = Number(AppStorage.get("ancoNotifClickSeq") || 0);
    if (clickSeq > this.handledNotifClickSeq) {
      this.handledNotifClickSeq = clickSeq;
      const payload = String(AppStorage.get("ancoNotifClickPayload") || "");
      if (payload.length > 0) {
        this.bridge.dispatchNotificationClick(payload);
        this.__clipBanner.set("横幅点击 <5ms 解冻直达会话窗");
      }
    }

    const shareSeq = Number(AppStorage.get("ancoShareInSeq") || 0);
    if (shareSeq > this.handledShareInSeq) {
      this.handledShareInSeq = shareSeq;
      const sp = String(AppStorage.get("ancoShareInPayload") || "");
      if (sp.length > 0) {
        this.bridge.forwardIncomingShareToAndroid(sp);
        this.__clipBanner.set("鸿蒙分享面板已零拷贝硬链投递至容器");
      }
    }

    const seq = Number(AppStorage.get("ancoLaunchSeq") || 0);
    if (seq > this.handledLaunchSeq) {
      this.handledLaunchSeq = seq;
      const pkg = String(AppStorage.get("ancoTargetPkg") || "com.android.vending");
      const act = String(AppStorage.get("ancoTargetAct") || "com.android.vending.AssetBrowserActivity");
      this.bridge.launchAndroidPackage(pkg, act);
      this.__statusLine.set("正在运行: " + pkg);
    }
  }

  private refreshState(): void {
    const snap: AncoViewportSnapshot = this.bridge.readSnapshot();
    const banner = this.bridge.drainNativeBannerNotifications();
    const outShare = this.bridge.drainOutgoingAndroidShare(AppStorage.get("ancoAbilityCtx"));
    const pulled = this.bridge.pullAndroidClipboardToOhos();
    if (banner.length > 0) {
      this.__clipBanner.set("原生横幅通知: " + banner);
    } else if (outShare.length > 0) {
      this.__clipBanner.set("已拉起鸿蒙分享面板: " + outShare);
    } else if (pulled.length > 0) {
      this.__clipBanner.set("已同步多行剪贴板至 OHOS SA 3701 (" + String(pulled.length) + " 字符)");
    } else if (snap.lastNotify.length > 0) {
      this.__clipBanner.set("通知同步: " + snap.lastNotify);
    }
    this.bridge.syncSystemImeVisibility(snap.imeVisible);
    this.__imeBarVisible.set(snap.imeVisible);
    this.__statusLine.set(
      (snap.connected ? "零拷贝在线: " : "连接中: ") + snap.activePackage
    );
    const audLabel = snap.callPreempted ? "蜂窝来电抢占暂停" : (snap.audioActive ? "48kHz全双工" : "静音待命");
    this.__subStatusLine.set(
      "零拷贝帧: " + String(snap.zerocopyFrames) +
      " | 触控: " + String(snap.touchSent) +
      " | 网络: " + (snap.netValidated ? "VALIDATED" : "路由就绪") +
      " | 音频: " + audLabel
    );
  }

  private renderNavButton(label: string, onTap: () => void): void {
    this.observeComponentCreation2(() => {
      Button.createWithLabel(label);
      Button.layoutWeight(1);
      Button.height(34);
      Button.fontSize(12);
      Button.fontWeight(FontWeight.Medium);
      Button.fontColor("#F1F5F9");
      Button.backgroundColor("#1E293B");
      Button.borderRadius(14);
      Button.onClick(onTap);
    }, Button);
    Button.pop();
  }

  initialRender(): void {
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor("#0B111E");
    }, Column);

    /* Compact Top Capsule Header */
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.padding({ left: 12, right: 12, top: 8, bottom: 6 });
      Row.justifyContent(FlexAlign.SpaceBetween);
      Row.alignItems(VerticalAlign.Center);
      Row.backgroundColor("#111A2E");
    }, Row);

    this.observeComponentCreation2(() => {
      Column.create({ space: 2 });
      Column.alignItems(HorizontalAlign.Start);
      Column.layoutWeight(1);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create(this.__statusLine.get());
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#F8FAFC");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create(this.__subStatusLine.get());
      Text.fontSize(10);
      Text.fontColor("#94A3B8");
    }, Text);
    Text.pop();

    Column.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel(this.__showPanel.get() ? "收起工具" : "快捷面板");
      Button.height(28);
      Button.fontSize(11);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor("#2563EB");
      Button.borderRadius(14);
      Button.onClick(() => {
        this.__showPanel.set(!this.__showPanel.get());
      });
    }, Button);
    Button.pop();

    Row.pop();

    /* Collapsible Quick-Launch, Hald8Color Route-B, Clipboard & Media Sync Drawer */
    this.observeComponentCreation2(() => {
      Scroll.create();
      Scroll.width("100%");
      Scroll.height(136);
      Scroll.visibility(this.__showPanel.get() ? Visibility.Visible : Visibility.None);
    }, Scroll);

    this.observeComponentCreation2(() => {
      Column.create({ space: 6 });
      Column.width("100%");
      Column.padding({ left: 12, right: 12, top: 6, bottom: 6 });
      Column.backgroundColor("#152036");
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create(this.__clipBanner.get());
      Text.fontSize(11);
      Text.fontColor("#38BDF8");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
    }, Row);
    this.renderNavButton("Google Play", () => {
      this.bridge.launchAndroidPackage("com.android.vending", "com.android.vending.AssetBrowserActivity");
    });
    this.renderNavButton("经典胶片色彩相机 (Hald8Color Camera)", () => {
      this.bridge.launchAndroidPackage("com.android.camera", "com.android.camera.Camera");
      this.__clipBanner.set("已请求 Route-B 独享原厂经典胶片色彩相机 (Hald8Color Camera) (<120ms)");
    });
    this.renderNavButton("推送剪贴板", () => {
      this.bridge.pushPasteboardToAndroid("");
      this.__clipBanner.set("已将 OHOS SA 3701 剪贴板推送至容器");
    });
    this.renderNavButton("刷新共享库", () => {
      this.bridge.triggerSharedMediaScan("/sdcard/DijunShared");
      this.__clipBanner.set("已触发共享目录与 DCIM/Camera 扫描");
    });
    Row.pop();

    Column.pop();
    Scroll.pop();

    /* Full-Screen Zero-Copy DMA-BUF XComponent Viewport Surface */
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.layoutWeight(1);
      Column.backgroundColor("#000000");
    }, Column);

    if (typeof XComponent !== "undefined" && typeof XComponent.create === "function") {
      this.observeComponentCreation2(() => {
        XComponent.create({
          id: "dijun_anco_xc",
          type: "surface",
          libraryname: "dijun_anco_view",
          controller: this.xcController
        });
        XComponent.width("100%");
        XComponent.height("100%");
      }, XComponent);
    }

    Column.pop();

    /* OHOS <-> Android IME Input Relay Strip (auto-shown on IME_SHOW) */
    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
      Row.padding({ left: 10, right: 10, top: 6, bottom: 6 });
      Row.backgroundColor("#162238");
      Row.visibility((this.__imeBarVisible.get() || this.__showPanel.get()) ? Visibility.Visible : Visibility.None);
    }, Row);

    this.observeComponentCreation2(() => {
      TextInput.create({
        placeholder: "鸿蒙输入法直通 Android 焦点输入框...",
        text: this.__imeDraft.get()
      });
      TextInput.layoutWeight(1);
      TextInput.height(34);
      TextInput.fontSize(13);
      TextInput.fontColor("#F8FAFC");
      TextInput.backgroundColor("#0F172A");
      TextInput.onChange((val: string) => {
        this.__imeDraft.set(val);
      });
      TextInput.onSubmit(() => {
        const txt = String(this.__imeDraft.get() || "");
        if (txt.length > 0) {
          this.bridge.commitImeText(txt);
          this.__imeDraft.set("");
        } else {
          this.bridge.sendImeKey("KEY:ENTER");
        }
      });
    }, TextInput);

    this.observeComponentCreation2(() => {
      Button.createWithLabel("发送");
      Button.height(34);
      Button.fontSize(12);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor("#10B981");
      Button.borderRadius(12);
      Button.onClick(() => {
        const txt = String(this.__imeDraft.get() || "");
        if (txt.length > 0) {
          this.bridge.commitImeText(txt);
          this.__imeDraft.set("");
        }
      });
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel("退格");
      Button.height(34);
      Button.fontSize(12);
      Button.fontColor("#F8FAFC");
      Button.backgroundColor("#334155");
      Button.borderRadius(12);
      Button.onClick(() => {
        this.bridge.sendImeKey("KEY:DEL");
      });
    }, Button);
    Button.pop();

    Row.pop();

    /* Bottom Android Navigation Bar (Back / Home / Recents / Keyboard) */
    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.padding({ left: 14, right: 14, top: 6, bottom: 10 });
      Row.backgroundColor("#0F172A");
    }, Row);
    this.renderNavButton("返回", () => { this.bridge.sendImeKey("KEY:BACK"); });
    this.renderNavButton("主页", () => { this.bridge.sendImeKey("KEY:HOME"); });
    this.renderNavButton("多任务", () => { this.bridge.sendImeKey("KEY:RECENTS"); });
    this.renderNavButton("键盘", () => { this.__imeBarVisible.set(!this.__imeBarVisible.get()); });
    Row.pop();

    Column.pop();
  }
}

registerNamedRoute(() => new Index(undefined, {}), "", {
  bundleName: "com.dijun.ancoviewport",
  moduleName: "entry",
  pagePath: "pages/Index",
  pageFullPath: "entry/src/main/ets/pages/Index",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
