/* SPDX-License-Identifier: Apache-2.0 */
import UIExtensionAbility from "@ohos:app.ability.UIExtensionAbility";
import hilog from "@ohos:hilog";
import {
  updateSafeArea,
  readAvoidAreaMetrics,
  parseStatusBarHintVp,
  applyWindowThemeColors,
  applyTransparentWindowBg,
  syncColorModeFromConfig,
  setHostEmbedded,
  setExtensionSession,
  getActiveExtensionSession,
  clearExtensionSession,
  setActiveExtensionContext,
  clearActiveExtensionContext,
  registerHostSession,
  unregisterHostSession,
  createHostSessionLocalStorage
} from "../model/SafeAreaBus";
import { resolveSectionFromWant, initSectionEntry } from "../model/SectionBus";

declare const AppStorage: any;

interface ExtSessionEntry {
  session: any;
  proxies: any[];
  listenProxy: any;
  avoidCb: (() => void) | undefined;
  hintTopVp: number;
  fullscreenHostHint: boolean;
  transparentBg: boolean;
}

export default class SettingsMenuExtAbility extends UIExtensionAbility {
  private sessionEntries: ExtSessionEntry[] = [];

  private detachEntry(entry: ExtSessionEntry): void {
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
    entry.avoidCb = undefined;
    entry.listenProxy = undefined;
  }

  private syncEntryAvoidArea(entry: ExtSessionEntry): void {
    try {
      const m = readAvoidAreaMetrics(entry.proxies, {
        hintTopVp: entry.hintTopVp,
        embedded: true,
        fullscreenHostHint: entry.fullscreenHostHint,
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

  onCreate(): void {
    setActiveExtensionContext((this as any).context);
    syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
    hilog.info(0xD148, "DeviceServices", "SettingsMenuExtAbility v3.0.3 onCreate");
  }

  onConfigurationUpdate(newConfig: any): void {
    const dark = syncColorModeFromConfig(newConfig);
    for (let i = 0; i < this.sessionEntries.length; ++i) {
      const ent = this.sessionEntries[i];
      if (ent.transparentBg) {
        applyTransparentWindowBg(ent.session);
      } else {
        applyWindowThemeColors(ent.session, dark);
      }
    }
  }

  onSessionCreate(want: any, session: any): void {
    try {
      /* Deduplicate if the same session reference is recreated */
      for (let i = this.sessionEntries.length - 1; i >= 0; --i) {
        if (this.sessionEntries[i].session === session) {
          this.detachEntry(this.sessionEntries[i]);
          this.sessionEntries.splice(i, 1);
        }
      }

      const dark = syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);

      const wp = (want && want.parameters && typeof want.parameters === "object")
        ? want.parameters
        : undefined;
      const hintTopVp = parseStatusBarHintVp(wp ? wp.statusBarHeight : 0);
      const fullscreenHostHint = Boolean(
        wp && (
          ("statusBarHeight" in wp) ||
          ("navigationMode" in wp) ||
          ("startReason" in wp)
        )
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

      const entry: ExtSessionEntry = {
        session,
        proxies,
        listenProxy: undefined,
        avoidCb: undefined,
        hintTopVp,
        fullscreenHostHint,
        transparentBg: false
      };
      this.sessionEntries.push(entry);

      setHostEmbedded(true);
      setExtensionSession(session);
      setActiveExtensionContext((this as any).context);
      this.syncEntryAvoidArea(entry);

      const listenerTarget = (hostProxy && typeof hostProxy.on === "function")
        ? hostProxy
        : ((winProxy && typeof winProxy.on === "function") ? winProxy : undefined);
      if (listenerTarget) {
        try {
          entry.listenProxy = listenerTarget;
          entry.avoidCb = () => {
            if (getActiveExtensionSession() === entry.session &&
                this.sessionEntries.length > 0 &&
                this.sessionEntries[this.sessionEntries.length - 1] === entry) {
              this.syncEntryAvoidArea(entry);
            }
          };
          listenerTarget.on("avoidAreaChange", entry.avoidCb);
        } catch (_eOn) {
          entry.listenProxy = undefined;
          entry.avoidCb = undefined;
        }
      }

      const route = resolveSectionFromWant(want);
      initSectionEntry(route.section);
      entry.transparentBg = (route.page === "pages/QuickTile");
      let panelStorage: any = undefined;
      let panelToken = "";
      if (session && (route.page === "pages/PowerDialog" || route.page === "pages/QuickTile")) {
        const ctxExtName = ((this as any).context &&
          (this as any).context.extensionAbilityInfo &&
          typeof (this as any).context.extensionAbilityInfo.name === "string")
          ? (this as any).context.extensionAbilityInfo.name
          : "";
        const abName = ctxExtName.length > 0
          ? ctxExtName
          : ((want && want.abilityName === "SettingsUIExtAbility")
            ? "SettingsUIExtAbility"
            : "SettingsMenuExtAbility");
        panelToken = registerHostSession("settings", abName, route.page, session, (this as any).context);
        panelStorage = createHostSessionLocalStorage(panelToken);
      }
      if (session && typeof session.loadContent === "function") {
        try {
          if (panelStorage !== undefined) {
            session.loadContent(route.page, panelStorage);
          } else {
            session.loadContent(route.page);
          }
        } catch (loadErr) {
          if (panelToken.length > 0) {
            unregisterHostSession(panelToken);
          }
          throw loadErr;
        }
      }
      /* Apply window background color strictly AFTER loadContent creates uiContent
       * (calling setWindowBackgroundColor earlier fails with ret=6 on .130 SP10). */
      if (entry.transparentBg) {
        applyTransparentWindowBg(session);
      } else {
        applyWindowThemeColors(session, dark);
      }
    } catch (_err) {
    }
  }

  onSessionDestroy(session: any): void {
    let removedAny = false;
    let clearedGlobal = false;
    if (session !== undefined && session !== null) {
      for (let i = this.sessionEntries.length - 1; i >= 0; --i) {
        if (this.sessionEntries[i].session === session) {
          this.detachEntry(this.sessionEntries[i]);
          this.sessionEntries.splice(i, 1);
          removedAny = true;
        }
      }
      clearedGlobal = clearExtensionSession(session);
      unregisterHostSession(session);
    } else {
      for (let i = this.sessionEntries.length - 1; i >= 0; --i) {
        const ent = this.sessionEntries[i];
        this.detachEntry(ent);
        unregisterHostSession(ent.session);
        if (clearExtensionSession(ent.session)) {
          clearedGlobal = true;
        }
        removedAny = true;
      }
      this.sessionEntries.length = 0;
    }

    const remainingActive = getActiveExtensionSession();
    if (remainingActive !== undefined) {
      setHostEmbedded(true);
      if (removedAny && this.sessionEntries.length > 0) {
        const top = this.sessionEntries[this.sessionEntries.length - 1];
        if (top.session === remainingActive) {
          this.syncEntryAvoidArea(top);
        }
      }
    } else if (this.sessionEntries.length > 0) {
      const top = this.sessionEntries[this.sessionEntries.length - 1];
      setExtensionSession(top.session);
      setHostEmbedded(true);
      if (removedAny) {
        this.syncEntryAvoidArea(top);
      }
    } else if (removedAny || clearedGlobal) {
      setHostEmbedded(false);
    }
  }

  onDestroy(): void {
    for (let i = this.sessionEntries.length - 1; i >= 0; --i) {
      const ent = this.sessionEntries[i];
      this.detachEntry(ent);
      unregisterHostSession(ent.session);
      clearExtensionSession(ent.session);
    }
    this.sessionEntries.length = 0;
    clearActiveExtensionContext((this as any).context);
    if (getActiveExtensionSession() === undefined) {
      setHostEmbedded(false);
    }
  }
}
