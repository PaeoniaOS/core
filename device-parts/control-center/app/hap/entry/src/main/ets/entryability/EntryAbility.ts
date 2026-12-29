/* SPDX-License-Identifier: Apache-2.0 */
import {
  updateSafeArea,
  readAvoidAreaMetrics,
  configureStandaloneWindow,
  applyWindowThemeColors,
  syncColorModeFromConfig,
  getDarkMode,
  setHostEmbedded,
  setAppAbilityContext
} from "../model/SafeAreaBus";
import { resolveSectionFromWant, initSectionEntry } from "../model/SectionBus";
import UIAbility from "@ohos:app.ability.UIAbility";
import hilog from "@ohos:hilog";
import router from "@ohos:router";

declare const AppStorage: any;

export default class EntryAbility extends UIAbility {
  private mainWinRef: any = undefined;
  private avoidChangeCb: (() => void) | undefined = undefined;
  private fullScreenActive: boolean = true;
  private initialPage: string = "pages/Index";

  private updateAvoidArea(mainWin: any): void {
    try {
      const m = readAvoidAreaMetrics([mainWin], {
        hintTopVp: 0,
        embedded: false,
        fullScreenActive: this.fullScreenActive,
        fallbackTopVp: 48,
        fallbackBotVp: 16
      });
      if (typeof AppStorage !== "undefined" && typeof AppStorage.setOrCreate === "function") {
        AppStorage.setOrCreate("safeTopVp", m.topVp);
        AppStorage.setOrCreate("safeBottomVp", m.botVp);
      }
      updateSafeArea(m.topVp, m.botVp, m.leftVp, m.rightVp);
    } catch (_e) {
    }
  }

  onCreate(want: any, _launchParam: any): void {
    setHostEmbedded(false);
    setAppAbilityContext((this as any).context);
    syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
    if (typeof AppStorage !== "undefined" && typeof AppStorage.setOrCreate === "function") {
      AppStorage.setOrCreate("safeTopVp", 48);
      AppStorage.setOrCreate("safeBottomVp", 16);
    }
    updateSafeArea(48, 16, 0, 0);
    const route = resolveSectionFromWant(want);
    initSectionEntry(route.section);
    this.initialPage = route.page;
    hilog.info(0xD148, "DeviceServices", "EntryAbility v3.0.3 section=%{public}s", route.section);
  }

  onConfigurationUpdate(newConfig: any): void {
    const dark = syncColorModeFromConfig(newConfig);
    if (this.mainWinRef) {
      applyWindowThemeColors(this.mainWinRef, dark);
    }
  }

  onNewWant(want: any, _launchParam: any): void {
    setHostEmbedded(false);
    if (this.mainWinRef) {
      this.updateAvoidArea(this.mainWinRef);
    }
    const route = resolveSectionFromWant(want);
    initSectionEntry(route.section);
    this.initialPage = route.page;
    try {
      if (route.page !== "pages/Index") {
        router.pushUrl({ url: route.page });
      }
    } catch (_e) {
    }
  }

  onWindowStageCreate(windowStage: any): void {
    try {
      windowStage.getMainWindow((wErr: any, mainWin: any) => {
        if (!wErr && mainWin) {
          this.detachAvoidListener();
          this.mainWinRef = mainWin;
          this.fullScreenActive = true;
          configureStandaloneWindow(mainWin, (active: boolean) => {
            if (this.mainWinRef !== mainWin) return;
            this.fullScreenActive = active;
            this.updateAvoidArea(mainWin);
          });
          this.updateAvoidArea(mainWin);
          try {
            if (typeof mainWin.on === "function") {
              this.avoidChangeCb = () => { this.updateAvoidArea(mainWin); };
              mainWin.on("avoidAreaChange", this.avoidChangeCb);
            }
          } catch (_e2) {}
        }
      });
    } catch (_e1) {}
    windowStage.loadContent(this.initialPage, (err: any) => {
      if (err && err.code) {
        hilog.error(0xD148, "DeviceServices", "loadContent err=%{public}d", Number(err.code));
      } else if (this.mainWinRef) {
        applyWindowThemeColors(this.mainWinRef, getDarkMode());
      }
    });
  }

  private detachAvoidListener(): void {
    try {
      if (this.mainWinRef && typeof this.mainWinRef.off === "function") {
        if (this.avoidChangeCb) {
          this.mainWinRef.off("avoidAreaChange", this.avoidChangeCb);
        } else {
          this.mainWinRef.off("avoidAreaChange");
        }
      }
    } catch (_e) {
    }
    this.avoidChangeCb = undefined;
    this.mainWinRef = undefined;
  }

  onDestroy(): void {
    this.detachAvoidListener();
    setAppAbilityContext(undefined);
  }
}
