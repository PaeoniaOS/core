/* SPDX-License-Identifier: Apache-2.0 */
import { updateSafeArea } from "../model/SafeAreaBus";
import UIAbility from "@ohos:app.ability.UIAbility";
import hilog from "@ohos:hilog";
import router from "@ohos:router";

declare const AppStorage: any;
declare const px2vp: any;

function computeSafeVp(pxVal: number, minVp: number, extraVp: number): number {
  if (!pxVal || pxVal <= 0) return minVp;
  let vp = 0;
  try {
    vp = (typeof px2vp === "function") ? Number(px2vp(pxVal)) : (pxVal / 4.0);
  } catch (_e) {
    vp = pxVal / 4.0;
  }
  const res = Math.ceil(vp) + extraVp;
  return res > minVp ? res : minVp;
}

export default class EntryAbility extends UIAbility {
  private mainWinRef: any = undefined;
  private initialPage: string = "pages/Index";

  private updateAvoidArea(mainWin: any): void {
    try {
      let topPx = 0;
      let botPx = 0;
      if (mainWin && typeof mainWin.getWindowAvoidArea === "function") {
        const sysArea = mainWin.getWindowAvoidArea(0);
        if (sysArea && sysArea.topRect && Number(sysArea.topRect.height) > topPx) {
          topPx = Number(sysArea.topRect.height);
        }
        if (sysArea && sysArea.bottomRect && Number(sysArea.bottomRect.height) > botPx) {
          botPx = Number(sysArea.bottomRect.height);
        }
        const cutArea = mainWin.getWindowAvoidArea(1);
        if (cutArea && cutArea.topRect) {
          const cutEnd = Number(cutArea.topRect.top || 0) + Number(cutArea.topRect.height || 0);
          if (cutEnd > topPx) topPx = cutEnd;
        }
        const navArea = mainWin.getWindowAvoidArea(4);
        if (navArea && navArea.bottomRect && Number(navArea.bottomRect.height) > botPx) {
          botPx = Number(navArea.bottomRect.height);
        }
      }
      const topVp = computeSafeVp(topPx, 48, 8);
      const botVp = computeSafeVp(botPx, 16, 4);
      AppStorage.setOrCreate("safeTopVp", topVp);
      AppStorage.setOrCreate("safeBottomVp", botVp);
      updateSafeArea(topVp, botVp);
    } catch (_e) {
    }
  }

  private resolveTargetPage(want: any): string {
    try {
      const mkey = want && want.parameters ? String(want.parameters.menuKey || want.parameters.page || "") : "";
      if (mkey === "dijun_feedback_and_logs" || mkey === "pages/FeedbackLogPage") {
        return "pages/FeedbackLogPage";
      }
    } catch (_e) {
    }
    return "pages/Index";
  }

  onCreate(want: any, _launchParam: any): void {
    AppStorage.setOrCreate("safeTopVp", 48);
    AppStorage.setOrCreate("safeBottomVp", 16);
    this.initialPage = this.resolveTargetPage(want);
    hilog.info(0xD148, "DijunControl", "Settings embedded EntryAbility v2.1.0 onCreate");
  }

  onNewWant(want: any, _launchParam: any): void {
    const target = this.resolveTargetPage(want);
    this.initialPage = target;
    try {
      if (target === "pages/FeedbackLogPage") {
        router.pushUrl({ url: "pages/FeedbackLogPage" });
      }
    } catch (_e) {
    }
  }

  onWindowStageCreate(windowStage: any): void {
    try {
      windowStage.getMainWindow((wErr: any, mainWin: any) => {
        if (!wErr && mainWin) {
          this.mainWinRef = mainWin;
          this.updateAvoidArea(mainWin);
          try {
            if (typeof mainWin.on === "function") {
              mainWin.on("avoidAreaChange", () => { this.updateAvoidArea(mainWin); });
            }
          } catch (_e2) {
          }
        }
      });
    } catch (_e1) {
    }
    windowStage.loadContent(this.initialPage, (err: any) => {
      if (err && err.code) {
        hilog.error(0xD148, "DijunControl", "loadContent err=%{public}d", Number(err.code));
      }
    });
  }

  onDestroy(): void {
    try {
      if (this.mainWinRef && typeof this.mainWinRef.off === "function") {
        this.mainWinRef.off("avoidAreaChange");
      }
    } catch (_e) {
    }
    this.mainWinRef = undefined;
  }
}
