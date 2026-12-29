/* SPDX-License-Identifier: Apache-2.0
 * LocalBackupExtAbility.ts - Independent UIExtensionAbility embedded in
 * System Settings -> System & Updates -> Local Encrypted Backup & Restore.
 * Zero desktop launcher icon (type sys/commonUI, metadata.launcher.hidden=true).
 */
import UIExtensionAbility from "@ohos:app.ability.UIExtensionAbility";
import hilog from "@ohos:hilog";
import {
  updateSafeArea,
  readAvoidAreaMetrics,
  parseStatusBarHintVp,
  applyWindowThemeColors,
  syncColorModeFromConfig,
  registerHostSession,
  unregisterHostSession,
  createHostSessionLocalStorage
} from "../model/SafeAreaBus";

export const LOCAL_BACKUP_EXTENSION_NAME = "LocalBackupExtAbility";
export const LOCAL_BACKUP_SETTINGS_PARENT = "system_and_updates";
export const LOCAL_BACKUP_PAGE_ROUTE = "pages/LocalBackupPage";

interface LocalBackupSessionEntry {
  session: any;
  token: string;
  listenProxy: any;
  avoidCb: (() => void) | undefined;
  hintTopVp: number;
  fullscreenHostHint: boolean;
  proxies: any[];
}

export default class LocalBackupExtAbility extends UIExtensionAbility {
  private sessions: LocalBackupSessionEntry[] = [];

  private detachEntry(entry: LocalBackupSessionEntry): void {
    try {
      if (entry.listenProxy && typeof entry.listenProxy.off === "function") {
        if (entry.avoidCb) {
          entry.listenProxy.off("avoidAreaChange", entry.avoidCb);
        } else {
          entry.listenProxy.off("avoidAreaChange");
        }
      }
    } catch (_e) {
    }
    entry.listenProxy = undefined;
    entry.avoidCb = undefined;
  }

  private syncAvoidArea(entry: LocalBackupSessionEntry): void {
    try {
      const m = readAvoidAreaMetrics(entry.proxies, {
        hintTopVp: entry.hintTopVp,
        embedded: true,
        fullscreenHostHint: entry.fullscreenHostHint,
        fallbackTopVp: 48,
        fallbackBotVp: 16
      });
      updateSafeArea(m.topVp, m.botVp, m.leftVp, m.rightVp);
    } catch (_e) {
    }
  }

  onCreate(): void {
    syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
    hilog.info(0xD149, "LocalBackup", "LocalBackupExtAbility onCreate (zero desktop icon)");
  }

  onConfigurationUpdate(newConfig: any): void {
    const dark = syncColorModeFromConfig(newConfig);
    for (let i = 0; i < this.sessions.length; ++i) {
      applyWindowThemeColors(this.sessions[i].session, dark);
    }
  }

  onSessionCreate(want: any, session: any): void {
    try {
      for (let i = this.sessions.length - 1; i >= 0; --i) {
        if (this.sessions[i].session === session) {
          this.detachEntry(this.sessions[i]);
          unregisterHostSession(this.sessions[i].token);
          this.sessions.splice(i, 1);
        }
      }

      const dark = syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
      const normWant: Record<string, any> =
        want && typeof want === "object" ? Object.assign({}, want) : {};
      const wp: Record<string, any> =
        normWant.parameters && typeof normWant.parameters === "object"
          ? Object.assign({}, normWant.parameters)
          : {};
      if (!wp.parentKey) {
        wp.parentKey = LOCAL_BACKUP_SETTINGS_PARENT;
      }
      const hintTopVp = parseStatusBarHintVp(wp.statusBarHeight || 0);
      const fullscreenHostHint = Boolean(
        ("statusBarHeight" in wp) || ("navigationMode" in wp) || ("startReason" in wp)
      );

      const proxies: any[] = [];
      let hostProxy: any = undefined;
      let winProxy: any = undefined;
      try {
        if (session && typeof session.getUIExtensionHostWindowProxy === "function") {
          hostProxy = session.getUIExtensionHostWindowProxy();
          if (hostProxy) proxies.push(hostProxy);
        }
      } catch (_eHost) {
      }
      try {
        if (session && typeof session.getUIExtensionWindowProxy === "function") {
          winProxy = session.getUIExtensionWindowProxy();
          if (winProxy && winProxy !== hostProxy) proxies.push(winProxy);
        }
      } catch (_eWin) {
      }

      const token = session
        ? registerHostSession("settings", LOCAL_BACKUP_EXTENSION_NAME, LOCAL_BACKUP_PAGE_ROUTE, session, (this as any).context)
        : "";
      const storage = token.length > 0
        ? createHostSessionLocalStorage(token, { parentKey: String(wp.parentKey) })
        : undefined;

      const entry: LocalBackupSessionEntry = {
        session,
        token,
        listenProxy: undefined,
        avoidCb: undefined,
        hintTopVp,
        fullscreenHostHint,
        proxies
      };
      this.sessions.push(entry);
      this.syncAvoidArea(entry);

      const listenerTarget = (hostProxy && typeof hostProxy.on === "function")
        ? hostProxy
        : ((winProxy && typeof winProxy.on === "function") ? winProxy : undefined);
      if (listenerTarget) {
        try {
          entry.listenProxy = listenerTarget;
          entry.avoidCb = () => {
            if (this.sessions.length > 0 && this.sessions[this.sessions.length - 1] === entry) {
              this.syncAvoidArea(entry);
            }
          };
          listenerTarget.on("avoidAreaChange", entry.avoidCb);
        } catch (_eOn) {
          entry.listenProxy = undefined;
          entry.avoidCb = undefined;
        }
      }

      if (session && typeof session.loadContent === "function") {
        try {
          if (storage !== undefined) {
            session.loadContent(LOCAL_BACKUP_PAGE_ROUTE, storage);
          } else {
            session.loadContent(LOCAL_BACKUP_PAGE_ROUTE);
          }
        } catch (loadErr) {
          this.detachEntry(entry);
          this.sessions.pop();
          if (token.length > 0) unregisterHostSession(token);
          throw loadErr;
        }
      }
      applyWindowThemeColors(session, dark);
      hilog.info(0xD149, "LocalBackup", "LocalBackupExtAbility loaded %{public}s", LOCAL_BACKUP_PAGE_ROUTE);
    } catch (_err) {
      hilog.error(0xD149, "LocalBackup", "LocalBackupExtAbility onSessionCreate failed");
    }
  }

  onSessionDestroy(session: any): void {
    if (session !== undefined && session !== null) {
      for (let i = this.sessions.length - 1; i >= 0; --i) {
        if (this.sessions[i].session === session) {
          this.detachEntry(this.sessions[i]);
          unregisterHostSession(this.sessions[i].token || this.sessions[i].session);
          this.sessions.splice(i, 1);
        }
      }
      return;
    }
    this.clearAll();
  }

  private clearAll(): void {
    for (let i = this.sessions.length - 1; i >= 0; --i) {
      this.detachEntry(this.sessions[i]);
      unregisterHostSession(this.sessions[i].token || this.sessions[i].session);
    }
    this.sessions.length = 0;
  }

  onDestroy(): void {
    this.clearAll();
  }

  getActiveSessionCount(): number {
    return this.sessions.length;
  }
}
