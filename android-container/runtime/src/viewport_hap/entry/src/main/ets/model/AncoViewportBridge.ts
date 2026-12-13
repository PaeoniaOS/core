/* SPDX-License-Identifier: Apache-2.0 */
import hilog from "@ohos:hilog";
import pasteboard from "@ohos:pasteboard";
import inputMethod from "@ohos:inputMethod";
import notificationManager from "@ohos:notificationManager";
import wantAgent from "@ohos:app.ability.wantAgent";
import ancoView from "@app:com.dijun.ancoviewport/entry/dijun_anco_view";

export interface AncoViewportSnapshot {
  ok: boolean;
  connected: boolean;
  framesRendered: number;
  zerocopyFrames: number;
  vsyncPeriodNs: number;
  slotsCached: number;
  touchSent: number;
  imeVisible: boolean;
  audioActive: boolean;
  callPreempted: boolean;
  netValidated: boolean;
  activePackage: string;
  lastClipText: string;
  lastNotify: string;
}

function hashKeyToNotifId(key: string): number {
  let h = 2166136261;
  for (let i = 0; i < key.length; i++) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return 48000 + (Math.abs(h) % 10000);
}

export class AncoViewportBridge {
  private lastImeShown: boolean = false;
  private lastPushedClip: string = "";

  connect(
    vpSock: string = "/data/virt_service/ipc_run/viewport_consumer.sock",
    touchSock: string = "/data/virt_service/ipc_run/viewport_touch.sock",
    imeSock: string = "/data/virt_service/ipc_run/ime.sock"
  ): boolean {
    try {
      if (ancoView && typeof ancoView.connectViewport === "function") {
        return Boolean(ancoView.connectViewport(vpSock, touchSock, imeSock));
      }
    } catch (e) {
      hilog.warn(0xD146, "DijunAncoViewport", "connectViewport warn=%{public}s", String(e));
    }
    return false;
  }

  disconnect(): void {
    try {
      if (ancoView && typeof ancoView.disconnectViewport === "function") {
        ancoView.disconnectViewport();
      }
    } catch (_e) {
    }
  }

  launchAndroidPackage(pkg: string, activity: string = ".MainActivity"): boolean {
    try {
      if (ancoView && typeof ancoView.sendControlLine === "function") {
        return Boolean(ancoView.sendControlLine("LAUNCH:" + pkg + "/" + activity));
      }
    } catch (_e) {
    }
    return false;
  }

  dispatchNotificationClick(payload: string): boolean {
    if (!payload || payload.length === 0) {
      return false;
    }
    try {
      if (ancoView && typeof ancoView.sendControlLine === "function") {
        return Boolean(ancoView.sendControlLine("NOTIFY_CLICK:" + payload));
      }
    } catch (_e) {
    }
    return false;
  }

  forwardIncomingShareToAndroid(payload: string): boolean {
    if (!payload || payload.length === 0) {
      return false;
    }
    try {
      if (ancoView && typeof ancoView.sendControlLine === "function") {
        return Boolean(ancoView.sendControlLine("SHARE_IN:" + payload));
      }
    } catch (_e) {
    }
    return false;
  }

  commitImeText(text: string): boolean {
    if (!text || text.length === 0) {
      return false;
    }
    try {
      if (ancoView && typeof ancoView.sendControlLine === "function") {
        return Boolean(ancoView.sendControlLine("COMMIT:" + text));
      }
    } catch (_e) {
    }
    return false;
  }

  sendImeKey(keyCmd: string): boolean {
    try {
      if (ancoView && typeof ancoView.sendControlLine === "function") {
        return Boolean(ancoView.sendControlLine(keyCmd));
      }
    } catch (_e) {
    }
    return false;
  }

  triggerSharedMediaScan(dirPath: string = "/sdcard/DijunShared"): boolean {
    try {
      if (ancoView && typeof ancoView.sendControlLine === "function") {
        return Boolean(ancoView.sendControlLine("MEDIA_SCAN:" + dirPath));
      }
    } catch (_e) {
    }
    return false;
  }

  /* Drain NOTIFY_V2 / NOTIFY_CANCEL queue and publish/cancel native HarmonyOS social banners */
  drainNativeBannerNotifications(): string {
    let lastBannerSummary = "";
    for (let step = 0; step < 8; step++) {
      let raw = "";
      try {
        if (ancoView && typeof ancoView.popPendingNotifJson === "function") {
          raw = String(ancoView.popPendingNotifJson() || "");
        }
      } catch (_e) {
      }
      if (raw.length < 4) {
        break;
      }
      try {
        const ev = JSON.parse(raw);
        const key = String(ev.key || "");
        if (key.length === 0) {
          continue;
        }
        const nid = hashKeyToNotifId(key);
        if (ev.cancel) {
          if (notificationManager && typeof notificationManager.cancel === "function") {
            notificationManager.cancel(nid).catch(() => {});
          }
          continue;
        }
        const title = String(ev.title || ev.pkg || "应用消息");
        const text = String(ev.text || "");
        const pkg = String(ev.pkg || "");
        const slot = Number(ev.slot || 0);
        lastBannerSummary = title + ": " + text;

        if (wantAgent && typeof wantAgent.getWantAgent === "function" &&
            notificationManager && typeof notificationManager.publish === "function") {
          const waInfo: any = {
            wants: [
              {
                bundleName: "com.dijun.ancoviewport",
                abilityName: "EntryAbility",
                action: "dijun.want.action.ANCO_NOTIFY_CLICK",
                parameters: {
                  ancoNotifSlot: slot,
                  ancoNotifKey: key,
                  ancoPackage: pkg
                }
              }
            ],
            actionType: 1,
            requestCode: nid
          };
          wantAgent.getWantAgent(waInfo).then((agentObj: any) => {
            const req: any = {
              id: nid,
              notificationSlotType: 2,
              content: {
                notificationContentType: 0,
                normal: {
                  title: title,
                  text: text,
                  additionalText: pkg
                }
              },
              wantAgent: agentObj
            };
            notificationManager.publish(req).catch(() => {});
          }).catch(() => {});
        }
      } catch (_err) {
      }
    }
    return lastBannerSummary;
  }

  /* Drain reverse SHARE_OUT from Android container and invoke HarmonyOS system share sheet */
  drainOutgoingAndroidShare(abilityCtx: any): string {
    try {
      if (ancoView && typeof ancoView.popPendingAndroidShare === "function") {
        const raw = String(ancoView.popPendingAndroidShare() || "");
        if (raw.length > 0) {
          const parts = raw.split("|");
          const hostPath = String(parts[0] || "");
          const mime = String(parts[1] || "*/*");
          const shareTxt = String(parts[2] || "");
          if (abilityCtx && typeof abilityCtx.startAbility === "function") {
            const wantObj: any = {
              action: "ohos.want.action.sendData",
              type: mime,
              uri: hostPath.length > 0 ? ("file://" + hostPath) : "",
              parameters: {
                "shareText": shareTxt
              }
            };
            abilityCtx.startAbility(wantObj).catch(() => {});
          }
          return hostPath.length > 0 ? hostPath : shareTxt;
        }
      }
    } catch (_e) {
    }
    return "";
  }

  pushPasteboardToAndroid(explicitText: string = ""): void {
    if (explicitText && explicitText.length > 0) {
      this.lastPushedClip = explicitText;
      try {
        if (ancoView && typeof ancoView.pushClipboardText === "function") {
          ancoView.pushClipboardText(explicitText);
        }
      } catch (_e) {
      }
      return;
    }
    try {
      if (pasteboard && typeof pasteboard.getSystemPasteboard === "function") {
        const sysPb = pasteboard.getSystemPasteboard();
        if (sysPb && typeof sysPb.getData === "function") {
          sysPb.getData().then((pd: any) => {
            if (pd && typeof pd.getPrimaryText === "function") {
              const txt = String(pd.getPrimaryText() || "");
              if (txt.length > 0 && txt !== this.lastPushedClip) {
                this.lastPushedClip = txt;
                if (ancoView && typeof ancoView.pushClipboardText === "function") {
                  ancoView.pushClipboardText(txt);
                }
              }
            }
          }).catch(() => {});
        }
      }
    } catch (_e) {
    }
  }

  pullAndroidClipboardToOhos(): string {
    try {
      if (ancoView && typeof ancoView.popPendingAndroidClip === "function") {
        const incoming = String(ancoView.popPendingAndroidClip() || "");
        if (incoming.length > 0 && incoming !== this.lastPushedClip) {
          this.lastPushedClip = incoming;
          if (pasteboard && typeof pasteboard.createData === "function" &&
              typeof pasteboard.getSystemPasteboard === "function") {
            const pd = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, incoming);
            const sysPb = pasteboard.getSystemPasteboard();
            if (sysPb && typeof sysPb.setData === "function") {
              sysPb.setData(pd).catch(() => {});
            }
          }
          return incoming;
        }
      }
    } catch (_e) {
    }
    return "";
  }

  syncSystemImeVisibility(imeVisible: boolean): void {
    if (imeVisible === this.lastImeShown) {
      return;
    }
    this.lastImeShown = imeVisible;
    try {
      if (inputMethod && typeof inputMethod.getController === "function") {
        const ctrl = inputMethod.getController();
        if (ctrl) {
          if (imeVisible && typeof ctrl.showTextInput === "function") {
            ctrl.showTextInput().catch(() => {});
          } else if (!imeVisible && typeof ctrl.hideTextInput === "function") {
            ctrl.hideTextInput().catch(() => {});
          }
        }
      }
    } catch (_e) {
    }
  }

  readSnapshot(): AncoViewportSnapshot {
    const fallback: AncoViewportSnapshot = {
      ok: true,
      connected: false,
      framesRendered: 0,
      zerocopyFrames: 0,
      vsyncPeriodNs: 8264463,
      slotsCached: 0,
      touchSent: 0,
      imeVisible: false,
      audioActive: false,
      callPreempted: false,
      netValidated: false,
      activePackage: "com.android.vending",
      lastClipText: "",
      lastNotify: ""
    };
    try {
      if (ancoView && typeof ancoView.getViewportStatusJson === "function") {
        const raw = String(ancoView.getViewportStatusJson() || "");
        if (raw.length > 2) {
          const obj = JSON.parse(raw);
          fallback.connected = Boolean(obj.connected);
          fallback.framesRendered = Number(obj.frames_rendered || 0);
          fallback.zerocopyFrames = Number(obj.zerocopy_frames || 0);
          fallback.vsyncPeriodNs = Number(obj.vsync_period_ns || 8264463);
          fallback.slotsCached = Number(obj.slots_cached || 0);
          fallback.touchSent = Number(obj.touch_sent || 0);
          fallback.imeVisible = Boolean(obj.ime_visible);
          fallback.audioActive = Boolean(obj.audio_active);
          fallback.callPreempted = Boolean(obj.call_preempted);
          fallback.netValidated = Boolean(obj.net_validated);
          fallback.activePackage = String(obj.active_package || "com.android.vending");
          fallback.lastClipText = String(obj.last_clip || "");
          fallback.lastNotify = String(obj.last_notify || "");
        }
      }
    } catch (_err) {
    }
    return fallback;
  }
}
