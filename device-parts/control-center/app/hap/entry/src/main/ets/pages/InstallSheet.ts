/* SPDX-License-Identifier: Apache-2.0 */
import { ControlBridge } from "../model/ControlBridge";
import { getPendingInstallUri } from "../model/InstallUriBus";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Column: any;
declare const Text: any;
declare const Button: any;
declare const HorizontalAlign: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

function extractFileName(uri: string): string {
  if (!uri || uri.length === 0) return "未选择文件";
  const idx = uri.lastIndexOf("/");
  return idx >= 0 && idx + 1 < uri.length ? uri.substring(idx + 1) : uri;
}

export class InstallSheet extends ViewPU {
  private bridge: ControlBridge;
  private obsList: any[];
  private disposed: boolean = false;
  private __pkgUri: any;
  private __pkgName: any;
  private __busy: any;
  private __isError: any;
  private __statusMsg: any;

  constructor(parent: any, params: any, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, undefined, elmtId, extraInfo);
    this.bridge = new ControlBridge();
    this.obsList = [];
    const uri = getPendingInstallUri();
    /* Never call installPackage() synchronously in ViewPU constructor!
     * Avoids AppFreeze and enforces explicit user confirmation before install. */
    this.__pkgUri = this.mkObs(uri.length > 0 ? uri : "等待选择安装包文件");
    this.__pkgName = this.mkObs(extractFileName(uri));
    this.__busy = this.mkObs(false);
    this.__isError = this.mkObs(false);
    this.__statusMsg = this.mkObs(
      uri.length > 0
        ? "请核对安装包来源与文件名后，点击下方按钮确认经按需代理执行安装"
        : "支持 .hap / .hsp / .app / .apk 安装包校验与代理安装"
    );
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
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    SubscriberManager.Get().delete(this.id__());
    this.aboutToBeDeletedInternal();
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  private confirmInstallAsync(): void {
    if (this.__busy.get()) return;
    const cur = getPendingInstallUri();
    if (cur.length === 0) {
      this.__isError.set(true);
      this.__statusMsg.set("未检测到待安装文件路径 (Fail-Closed 已拒绝)");
      return;
    }
    this.__pkgUri.set(cur);
    this.__pkgName.set(extractFileName(cur));
    this.__busy.set(true);
    this.__isError.set(false);
    this.__statusMsg.set("正在异步提交至本地按需代理进行校验...");

    this.bridge.installPackageAsync(cur).then((res) => {
      if (this.disposed) return;
      this.__busy.set(false);
      this.__isError.set(!res.ok);
      this.__statusMsg.set(res.message);
    }).catch(() => {
      if (!this.disposed) {
        this.__busy.set(false);
        this.__isError.set(true);
        this.__statusMsg.set("异步安装调用异常 (Fail-Closed)");
      }
    });
  }

  initialRender(): void {
    this.observeComponentCreation2(() => {
      Column.create({ space: 14 });
      Column.width("100%");
      Column.height("100%");
      Column.padding(24);
      Column.backgroundColor("#F1F3F5");
      Column.justifyContent(FlexAlign.Center);
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    this.observeComponentCreation2(() => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.padding(20);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(22);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("原生应用安装确认");
      Text.fontSize(20);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("安装包名称: " + this.__pkgName.get());
      Text.fontSize(14);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("完整路径: " + this.__pkgUri.get());
      Text.fontSize(12);
      Text.fontColor("#5A6577");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("安全提示: 严禁在应用沙箱内直接执行安装进程，安装请求须经按需特权代理校验并在异常时 Fail-Closed 拒绝。");
      Text.fontSize(12);
      Text.fontColor("#D96B16");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create(this.__statusMsg.get());
      Text.fontSize(13);
      Text.fontColor(this.__isError.get() ? "#D93025" : "#0A59F7");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const busy = this.__busy.get();
      Button.createWithLabel(busy ? "正在提交校验..." : "确认执行校验与安装");
      Button.width("100%");
      Button.height(42);
      Button.fontSize(14);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor(busy ? "#8B95A5" : "#0A59F7");
      Button.borderRadius(21);
      Button.onClick(() => { this.confirmInstallAsync(); });
    }, Button);
    Button.pop();

    Column.pop();
    Column.pop();
  }
}

registerNamedRoute(() => new InstallSheet(undefined, {}), "", {
  bundleName: "com.dijun.control",
  moduleName: "entry",
  pagePath: "pages/InstallSheet",
  pageFullPath: "entry/src/main/ets/pages/InstallSheet",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
