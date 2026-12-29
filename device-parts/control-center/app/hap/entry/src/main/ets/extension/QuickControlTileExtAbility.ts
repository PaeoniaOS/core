/* SPDX-License-Identifier: Apache-2.0 */
import UIExtensionAbility from "@ohos:app.ability.UIExtensionAbility";
import hilog from "@ohos:hilog";
import {
  HOST_FLOATING_TILE_KEY,
  applyTransparentWindowBg,
  syncColorModeFromConfig,
  registerHostSession,
  unregisterHostSession,
  createHostSessionLocalStorage
} from "../model/SafeAreaBus";
import { stopSystemTorchShutoffWatch } from "../model/CameraTorchSync";

export default class QuickControlTileExtAbility extends UIExtensionAbility {
  private activeSessions: Array<{ session: any; transparentBg: boolean }> = [];

  onCreate(): void {
    syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
    hilog.info(0xD148, "DeviceServices", "QuickControlTileExtAbility v3.1.0 onCreate");
  }

  onConfigurationUpdate(newConfig: any): void {
    syncColorModeFromConfig(newConfig);
    for (let i = 0; i < this.activeSessions.length; ++i) {
      if (this.activeSessions[i].transparentBg) {
        applyTransparentWindowBg(this.activeSessions[i].session);
      }
    }
  }

  onSessionCreate(want: any, session: any): void {
    try {
      syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
      let page = "pages/QuickTile";
      if (want && want.parameters && String(want.parameters.tileMode || "") === "power") {
        page = "pages/PowerDialog";
      }
      const isTransparent = page === "pages/QuickTile";
      let storage: any = undefined;
      let token = "";
      if (session !== undefined && session !== null) {
        for (let i = this.activeSessions.length - 1; i >= 0; --i) {
          if (this.activeSessions[i].session === session) {
            this.activeSessions.splice(i, 1);
          }
        }
        this.activeSessions.push({ session, transparentBg: isTransparent });
        token = registerHostSession(
          "panel",
          "QuickControlTileExtAbility",
          page,
          session,
          (this as any).context
        );
        storage = createHostSessionLocalStorage(
          token,
          isTransparent ? { [HOST_FLOATING_TILE_KEY]: "1" } : undefined
        );
      }
      if (session && typeof session.loadContent === "function") {
        try {
          if (storage !== undefined) {
            session.loadContent(page, storage);
          } else {
            session.loadContent(page);
          }
        } catch (_loadErr) {
          for (let i = this.activeSessions.length - 1; i >= 0; --i) {
            if (this.activeSessions[i].session === session) {
              this.activeSessions.splice(i, 1);
            }
          }
          if (token.length > 0) {
            unregisterHostSession(token);
          }
          return;
        }
      }
      /* Apply transparent window background strictly AFTER loadContent creates uiContent
       * (calling setWindowBackgroundColor earlier fails with ret=6 on .130 SP10). */
      if (isTransparent) {
        applyTransparentWindowBg(session);
      }
    } catch (_err) {
    }
  }

  onSessionDestroy(session: any): void {
    if (session !== undefined && session !== null) {
      for (let i = this.activeSessions.length - 1; i >= 0; --i) {
        if (this.activeSessions[i].session === session) {
          this.activeSessions.splice(i, 1);
        }
      }
      unregisterHostSession(session);
      return;
    }
    this.clearOwnedSessions();
  }

  private clearOwnedSessions(): void {
    for (let i = this.activeSessions.length - 1; i >= 0; --i) {
      unregisterHostSession(this.activeSessions[i].session);
    }
    this.activeSessions.length = 0;
  }

  onDestroy(): void {
    stopSystemTorchShutoffWatch();
    this.clearOwnedSessions();
  }
}
