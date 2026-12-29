/* SPDX-License-Identifier: Apache-2.0
 * EuiccManagerUIExtension.ts - Standalone HarmonyOS UIExtensionAbility
 * embedded in System Settings -> Mobile Network -> eSIM Physical Card Manager.
 *
 * ZERO desktop launcher icon (strictly UIExtensionAbility, type sys/commonUI).
 * Does NOT touch SettingsMenuExtAbility or any other station page.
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

export const EUICC_MANAGER_PAGE_PATH = "euicc/EuiccManagerPage";
export const EUICC_MANAGER_ABILITY_NAME = "EuiccManagerUIExtension";

interface EuiccExtSessionEntry {
  session: any;
  token: string;
  listenProxy: any;
  avoidCb: (() => void) | undefined;
  hintTopVp: number;
  fullscreenHostHint: boolean;
  proxies: any[];
}

export default class EuiccManagerUIExtension extends UIExtensionAbility {
  private sessions: EuiccExtSessionEntry[] = [];

  private detachEntry(entry: EuiccExtSessionEntry): void {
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

  private syncAvoidArea(entry: EuiccExtSessionEntry): void {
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
    hilog.info(0xD149, "EuiccManager", "EuiccManagerUIExtension onCreate");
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
      const wp = (want && want.parameters && typeof want.parameters === "object")
        ? want.parameters
        : undefined;
      const hintTopVp = parseStatusBarHintVp(wp ? wp.statusBarHeight : 0);
      const fullscreenHostHint = Boolean(
        wp && (("statusBarHeight" in wp) || ("navigationMode" in wp) || ("startReason" in wp))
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
        ? registerHostSession("settings", EUICC_MANAGER_ABILITY_NAME, EUICC_MANAGER_PAGE_PATH, session, (this as any).context)
        : "";
      const initialSlot = (wp && (wp.slot === 1 || wp.slot === "1")) ? "1" : "0";
      const storage = token.length > 0
        ? createHostSessionLocalStorage(token, { euiccInitialSlot: initialSlot })
        : undefined;

      const entry: EuiccExtSessionEntry = {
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
            session.loadContent(EUICC_MANAGER_PAGE_PATH, storage);
          } else {
            session.loadContent(EUICC_MANAGER_PAGE_PATH);
          }
        } catch (loadErr) {
          this.detachEntry(entry);
          this.sessions.pop();
          if (token.length > 0) unregisterHostSession(token);
          throw loadErr;
        }
      }
      applyWindowThemeColors(session, dark);
    } catch (_err) {
      hilog.error(0xD149, "EuiccManager", "onSessionCreate failed");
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
}
