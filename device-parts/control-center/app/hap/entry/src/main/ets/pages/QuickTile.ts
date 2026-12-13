/* SPDX-License-Identifier: Apache-2.0 */
import { ControlBridge } from "../model/ControlBridge";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Column: any;
declare const Row: any;
declare const Text: any;
declare const Button: any;
declare const HorizontalAlign: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

const PERF_SHORT: string[] = ["省电", "均衡", "游戏", "满血"];

export class QuickTile extends ViewPU {
  private bridge: ControlBridge;
  private obsList: any[];
  private __perfMode: any;
  private __bypass80: any;
  private __torchGear: any;

  constructor(parent: any, params: any, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, undefined, elmtId, extraInfo);
    this.bridge = new ControlBridge();
    this.obsList = [];
    const st = this.bridge.loadState();
    this.__perfMode = this.mkObs(st.perfMode);
    this.__bypass80 = this.mkObs(st.bypass80);
    this.__torchGear = this.mkObs(st.torchGear);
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

  aboutToDisappear(): void {}

  aboutToBeDeleted(): void {
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    SubscriberManager.Get().delete(this.id__());
    this.aboutToBeDeletedInternal();
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  private sync(): void {
    const st = this.bridge.loadState();
    this.__perfMode.set(st.perfMode);
    this.__bypass80.set(st.bypass80);
    this.__torchGear.set(st.torchGear);
  }

  initialRender(): void {
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor("#FFFFFF");
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("玄戒快捷控制");
      Text.fontSize(15);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor("#182431");
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.justifyContent(FlexAlign.SpaceBetween);
    }, Row);

    this.observeComponentCreation2(() => {
      Button.createWithLabel("性能: " + PERF_SHORT[this.__perfMode.get()]);
      Button.layoutWeight(1);
      Button.height(36);
      Button.fontSize(12);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor("#0A59F7");
      Button.borderRadius(18);
      Button.onClick(() => {
        const st = this.bridge.loadState();
        st.perfMode = (st.perfMode + 1) % 4;
        if (this.bridge.saveGroup1(st)) this.sync();
      });
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel(this.__bypass80.get() ? "旁路: 开" : "旁路: 关");
      Button.layoutWeight(1);
      Button.height(36);
      Button.fontSize(12);
      Button.fontColor("#FFFFFF");
      Button.backgroundColor(this.__bypass80.get() ? "#00A870" : "#8B95A5");
      Button.borderRadius(18);
      Button.onClick(() => {
        const st = this.bridge.loadState();
        st.bypass80 = !st.bypass80;
        if (this.bridge.saveGroup2(st)) this.sync();
      });
    }, Button);
    Button.pop();

    this.observeComponentCreation2(() => {
      Button.createWithLabel("补光: " + String(this.__torchGear.get()) + "挡");
      Button.layoutWeight(1);
      Button.height(36);
      Button.fontSize(12);
      Button.fontColor("#182431");
      Button.backgroundColor("#E6F0FF");
      Button.borderRadius(18);
      Button.onClick(() => {
        const st = this.bridge.loadState();
        st.torchGear = (st.torchGear + 1) % 6;
        if (this.bridge.saveGroup3(st)) this.sync();
      });
    }, Button);
    Button.pop();

    Row.pop();
    Column.pop();
  }
}

registerNamedRoute(() => new QuickTile(undefined, {}), "", {
  bundleName: "com.dijun.control",
  moduleName: "entry",
  pagePath: "pages/QuickTile",
  pageFullPath: "entry/src/main/ets/pages/QuickTile",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
