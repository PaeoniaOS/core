/* SPDX-License-Identifier: Apache-2.0 */
import {
  createInstallRequest,
  revokeUnclaimedRequest,
  cancelAbilityRequest,
  prepareClaimedRequestForWindowRecreate,
  getInstallRequest
} from "../model/InstallUriBus";
import type { InstallRequestRecord } from "../model/InstallUriBus";
import {
  updateSafeArea,
  readAvoidAreaMetrics,
  configureStandaloneWindow,
  applyWindowThemeColors,
  syncColorModeFromConfig,
  getDarkMode
} from "../model/SafeAreaBus";
import UIAbility from "@ohos:app.ability.UIAbility";
import hilog from "@ohos:hilog";

declare const AppStorage: any;
declare const LocalStorage: any;

interface PerWindowInstallStorage {
  get(key: string): any;
  setOrCreate(key: string, val: any): boolean;
}

function createPerAbilityLocalStorage(requestId: string): any {
  const initData: Record<string, string> = { boundInstallRequestId: requestId };
  if (typeof LocalStorage === "function") {
    try {
      return new LocalStorage(initData);
    } catch (_e) {
    }
  }
  const map: Map<string, any> = new Map();
  map.set("boundInstallRequestId", requestId);
  const fallback: PerWindowInstallStorage = {
    get: (k: string): any => map.get(k),
    setOrCreate: (k: string, v: any): boolean => {
      map.set(k, v);
      return true;
    }
  };
  return fallback;
}

let nextAbilityId = 0;

export default class PackageDirectInstallAbility extends UIAbility {
  private mainWinRef: any = undefined;
  private avoidChangeCb: (() => void) | undefined = undefined;
  private fullScreenActive: boolean = true;
  private readonly abilityInstanceId = "pkg-owner-" + String(++nextAbilityId);
  private destroyed = false;
  private windowLoadGeneration: number = 0;
  private activeRequestId: string = "";
  private abilityStorage: any = undefined;

  getBoundRequestId(): string {
    return this.activeRequestId;
  }

  getLocalStorage(): any {
    return this.abilityStorage;
  }

  private bindRequest(id: string): void {
    this.activeRequestId = id;
    if (!this.abilityStorage) this.abilityStorage = createPerAbilityLocalStorage(id);
    this.abilityStorage.setOrCreate("abilityInstanceId", this.abilityInstanceId);
    this.abilityStorage.setOrCreate("boundInstallRequestId", id);
  }

  private captureWantRequest(want: any): InstallRequestRecord | undefined {
    try {
      let uri = "";
      if (want && typeof want.uri === "string" && want.uri.length > 0) {
        uri = want.uri;
      } else if (want && want.parameters && typeof want.parameters.uri === "string") {
        uri = want.parameters.uri;
      }
      if (this.destroyed || !uri.trim()) return undefined;

      const params = (want && want.parameters && typeof want.parameters === "object")
        ? want.parameters
        : {};
      const callerBundle = typeof params["ohos.aafwk.param.callerBundleName"] === "string"
        ? params["ohos.aafwk.param.callerBundleName"]
        : (typeof params.source === "string" ? params.source : "");
      const displayName = typeof params.displayName === "string"
        ? params.displayName
        : (typeof params.fileName === "string" ? params.fileName : "");
      const fileSize = typeof params.fileSize === "number" ? params.fileSize : 0;
      const userId = typeof params.userId === "number" ? params.userId : 100;

      /* P1-19: Allocate an isolated requestId & per-Ability LocalStorage (NEVER shared AppStorage!)
       * so concurrent Ability instances NEVER overwrite each other's target package. */
      this.windowLoadGeneration += 1;
      cancelAbilityRequest(this.activeRequestId, this.abilityInstanceId, false);
      const rec = createInstallRequest({
        uri,
        fileName: displayName,
        source: callerBundle || "external_want",
        fileSizeBytes: fileSize,
        userId
      }, this.abilityInstanceId);
      this.bindRequest(rec.requestId);
      return rec;
    } catch (_e) {
      return undefined;
    }
  }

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

  onCreate(want: any, _launchParam: any): void {
    /* Never clobber active SettingsMenuExtAbility hostEmbedded / session state! */
    syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
    updateSafeArea(48, 16, 0, 0);
    this.captureWantRequest(want);
    hilog.info(0xD148, "DeviceServices", "PackageDirectInstallAbility onCreate");
  }

  onConfigurationUpdate(newConfig: any): void {
    const dark = syncColorModeFromConfig(newConfig);
    if (this.mainWinRef) {
      applyWindowThemeColors(this.mainWinRef, dark);
    }
  }

  onNewWant(want: any, _launchParam: any): void {
    this.captureWantRequest(want);
    if (this.mainWinRef) {
      this.updateAvoidArea(this.mainWinRef);
    }
  }

  onWindowStageCreate(windowStage: any): void {
    if (this.destroyed) return;
    const loadGen = ++this.windowLoadGeneration;
    const rec = getInstallRequest(this.activeRequestId);
    const canBind = Boolean(
      rec &&
      rec.abilityInstanceId === this.abilityInstanceId &&
      !rec.submitted &&
      rec.status === "pending" &&
      (!rec.claimed || prepareClaimedRequestForWindowRecreate(rec.requestId, this.abilityInstanceId))
    );
    const boundId = canBind && rec ? rec.requestId : "";
    this.bindRequest(boundId);
    try {
      windowStage.getMainWindow((wErr: any, mainWin: any) => {
        if (!this.destroyed && !wErr && mainWin) {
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
          } catch (_e2) {
          }
        }
      });
    } catch (_e1) {
    }
    const capturedReqId = boundId;
    const loadCb = (err: any): void => {
      const hasErr = Boolean(
        err && (
          (typeof err.code === "number" && err.code !== 0) ||
          (typeof err.code === "string" && err.code !== "" && err.code !== "0") ||
          (typeof err === "number" && err !== 0) ||
          (err instanceof Error)
        )
      );
      if (hasErr) {
        const errCode = (err && typeof err.code === "number") ? err.code : -1;
        hilog.error(0xD148, "DeviceServices", "InstallSheet load err=%{public}d", Number(errCode));
        if (loadGen === this.windowLoadGeneration &&
            capturedReqId.length > 0 &&
            capturedReqId === this.activeRequestId) {
          revokeUnclaimedRequest(capturedReqId, this.abilityInstanceId);
          this.bindRequest("");
        }
      } else if (!this.destroyed && this.mainWinRef) {
        applyWindowThemeColors(this.mainWinRef, getDarkMode());
      }
    };
    if (this.abilityStorage !== undefined && typeof windowStage.loadContent === "function") {
      try {
        windowStage.loadContent("pages/InstallSheet", this.abilityStorage, loadCb);
        return;
      } catch (_e2) {
      }
    }
    if (loadGen === this.windowLoadGeneration &&
        capturedReqId.length > 0 &&
        capturedReqId === this.activeRequestId) {
      revokeUnclaimedRequest(capturedReqId, this.abilityInstanceId);
      this.bindRequest("");
    }
  }

  onDestroy(): void {
    this.destroyed = true;
    this.windowLoadGeneration += 1;
    this.detachAvoidListener();
    cancelAbilityRequest(this.activeRequestId, this.abilityInstanceId, true);
    this.bindRequest("");
  }
}
