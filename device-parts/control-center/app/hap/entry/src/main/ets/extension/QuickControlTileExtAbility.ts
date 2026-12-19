/* SPDX-License-Identifier: Apache-2.0 */
import UIExtensionAbility from "@ohos:app.ability.UIExtensionAbility";
import hilog from "@ohos:hilog";
import {
  syncColorModeFromConfig,
  registerHostSession,
  unregisterHostSession,
  createHostSessionLocalStorage
} from "../model/SafeAreaBus";

export default class QuickControlTileExtAbility extends UIExtensionAbility {
  private activeSessions: any[] = [];

  onCreate(): void {
    syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
    hilog.info(0xD148, "DeviceServices", "QuickControlTileExtAbility v3.0.1 onCreate");
  }

  onConfigurationUpdate(newConfig: any): void {
    syncColorModeFromConfig(newConfig);
  }

  onSessionCreate(want: any, session: any): void {
    try {
      syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
      let page = "pages/QuickTile";
      if (want && want.parameters && String(want.parameters.tileMode || "") === "power") {
        page = "pages/PowerDialog";
      }
      let storage: any = undefined;
      let token = "";
      if (session !== undefined && session !== null) {
        for (let i = this.activeSessions.length - 1; i >= 0; --i) {
          if (this.activeSessions[i] === session) {
            this.activeSessions.splice(i, 1);
          }
        }
        this.activeSessions.push(session);
        token = registerHostSession(
          "panel",
          "QuickControlTileExtAbility",
          page,
          session,
          (this as any).context
        );
        storage = createHostSessionLocalStorage(token);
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
            if (this.activeSessions[i] === session) {
              this.activeSessions.splice(i, 1);
            }
          }
          if (token.length > 0) {
            unregisterHostSession(token);
          }
        }
      }
    } catch (_err) {
    }
  }

  onSessionDestroy(session: any): void {
    if (session !== undefined && session !== null) {
      for (let i = this.activeSessions.length - 1; i >= 0; --i) {
        if (this.activeSessions[i] === session) {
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
      unregisterHostSession(this.activeSessions[i]);
    }
    this.activeSessions.length = 0;
  }

  onDestroy(): void {
    this.clearOwnedSessions();
  }
}
