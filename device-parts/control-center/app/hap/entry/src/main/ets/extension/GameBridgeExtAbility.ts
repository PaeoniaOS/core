/* SPDX-License-Identifier: Apache-2.0
 * GameBridgeExtAbility.ts - Zero-extra-daemon event-driven Game Assistant bridge.
 *
 * Lifecycle & Contract A Invariants (P0-06 / P1-03 / P2-07):
 *   - Subscribes to donor GAME_STATUS_CHANGE_UNI / GAME_STATUS_PROPERTY_CHANGE_UNI
 *     and SettingsData keys without patching AppAssistant.hap or GameService.hap.
 *   - Renews active foreground game lease every 5000 ms (mono_ms refresh < ttl_ms=15000);
 *     stops renewal timer immediately on exit/background so idle wakeup == 0.
 *   - Recovers cleanly from subscription failures (bounded resubscribe backoff) and
 *     abnormal service exit (startup safe-zero reset + teardown active=0,event_type=exit).
 */
import ServiceExtensionAbility from "@ohos:app.ability.ServiceExtensionAbility";
import commonEventManager from "@ohos:commonEventManager";
import settings from "@ohos:settings";
import hilog from "@ohos:hilog";
import { ControlBridge } from "../model/ControlBridge";
import {
  DIJUN_R4P10_GAME_CONTRACT,
  GAME_EVENT_STATUS_CHANGE,
  GAME_EVENT_PROPERTY_CHANGE,
  SETTINGS_KEY_PERF_MODE,
  SETTINGS_KEY_PERF_DETAIL,
  SETTINGS_KEY_SCHED_PERF_DETAIL,
  SETTINGS_KEY_BYPASS_DETAIL,
  SETTINGS_KEY_SCHED_BYPASS_DETAIL,
  SETTINGS_KEY_SHORTEN_AIBAR,
  SETTINGS_KEY_FORBID_KNUCKLE,
  GameBridgeStateMachine
} from "../model/GameBridgeLogic";

const WATCHED_SETTINGS_KEYS: string[] = [
  SETTINGS_KEY_PERF_MODE,
  SETTINGS_KEY_PERF_DETAIL,
  SETTINGS_KEY_SCHED_PERF_DETAIL,
  SETTINGS_KEY_BYPASS_DETAIL,
  SETTINGS_KEY_SCHED_BYPASS_DETAIL,
  SETTINGS_KEY_SHORTEN_AIBAR,
  SETTINGS_KEY_FORBID_KNUCKLE
];

export interface GameBridgeExtDeps {
  commonEventApi?: any;
  settingsApi?: any;
  bridge?: ControlBridge;
  renewIntervalMs?: number;
  resubscribeDelayMs?: number;
  maxResubscribeAttempts?: number;
}

export interface GameBridgeLifecycleMetrics {
  created: boolean;
  destroyed: boolean;
  subscribed: boolean;
  subscribeAttempts: number;
  resubscribeCount: number;
  renewCount: number;
  syncCount: number;
  lastSyncOk: boolean;
  renewTimerActive: boolean;
}

export default class GameBridgeExtAbility extends ServiceExtensionAbility {
  private bridge: ControlBridge;
  private ceApi: any;
  private settingsApi: any;
  private fsm: GameBridgeStateMachine = new GameBridgeStateMachine();
  private subscriber: any = undefined;
  private renewTimer: any = undefined;
  private resubscribeTimer: any = undefined;
  private renewIntervalMs: number;
  private resubscribeDelayMs: number;
  private maxResubscribeAttempts: number;
  private created: boolean = false;
  private destroyed: boolean = false;
  private subscribed: boolean = false;
  private subscribeAttempts: number = 0;
  private resubscribeCount: number = 0;
  private renewCount: number = 0;
  private syncCount: number = 0;
  private lastSyncOk: boolean = false;

  constructor(deps?: GameBridgeExtDeps) {
    super();
    this.bridge = (deps && deps.bridge) ? deps.bridge : new ControlBridge();
    this.ceApi = (deps && deps.commonEventApi) ? deps.commonEventApi : commonEventManager;
    this.settingsApi = (deps && deps.settingsApi) ? deps.settingsApi : settings;
    this.renewIntervalMs = (deps && typeof deps.renewIntervalMs === "number" && deps.renewIntervalMs > 0)
      ? deps.renewIntervalMs
      : DIJUN_R4P10_GAME_CONTRACT.RENEW_INTERVAL_MS;
    this.resubscribeDelayMs = (deps && typeof deps.resubscribeDelayMs === "number" && deps.resubscribeDelayMs > 0)
      ? deps.resubscribeDelayMs
      : 1000;
    this.maxResubscribeAttempts = (deps && typeof deps.maxResubscribeAttempts === "number" && deps.maxResubscribeAttempts > 0)
      ? deps.maxResubscribeAttempts
      : 5;
  }

  getLifecycleMetrics(): GameBridgeLifecycleMetrics {
    return {
      created: this.created,
      destroyed: this.destroyed,
      subscribed: this.subscribed,
      subscribeAttempts: this.subscribeAttempts,
      resubscribeCount: this.resubscribeCount,
      renewCount: this.renewCount,
      syncCount: this.syncCount,
      lastSyncOk: this.lastSyncOk,
      renewTimerActive: this.renewTimer !== undefined
    };
  }

  private syncNow(): boolean {
    const payload = this.fsm.serializeKvPayload();
    const res = this.bridge.syncGameBridge(payload);
    this.syncCount += 1;
    this.lastSyncOk = Boolean(res && res.ok);
    try {
      if (hilog && typeof hilog.info === "function") {
        hilog.info(0xD148, "DeviceGameBridge", "sync ok=%{public}d active=%{public}d rate=%{public}d",
          res.ok ? 1 : 0, res.active ? 1 : 0, res.touchReportRateHz);
      }
    } catch (_hErr) {}
    return this.lastSyncOk;
  }

  private stopRenewTimer(): void {
    if (this.renewTimer !== undefined) {
      clearInterval(this.renewTimer);
      this.renewTimer = undefined;
    }
  }

  private updateRenewTimerState(): void {
    if (this.destroyed) {
      this.stopRenewTimer();
      return;
    }
    const snap = this.fsm.getSnapshot();
    if (snap.active) {
      if (this.renewTimer === undefined) {
        this.renewTimer = setInterval(() => {
          if (this.destroyed) {
            this.stopRenewTimer();
            return;
          }
          const cur = this.fsm.getSnapshot();
          if (!cur.active) {
            this.stopRenewTimer();
            return;
          }
          this.refreshWatchedSettings();
          this.fsm.prepareLeaseRenewal();
          this.renewCount += 1;
          this.syncNow();
        }, this.renewIntervalMs);
      }
    } else {
      this.stopRenewTimer();
    }
  }

  private clearResubscribeTimer(): void {
    if (this.resubscribeTimer !== undefined) {
      clearTimeout(this.resubscribeTimer);
      this.resubscribeTimer = undefined;
    }
  }

  private detachSubscriber(): void {
    const oldSub = this.subscriber;
    this.subscriber = undefined;
    this.subscribed = false;
    try {
      if (oldSub && this.ceApi && typeof this.ceApi.unsubscribe === "function") {
        this.ceApi.unsubscribe(oldSub, () => {});
      }
    } catch (_e) {}
  }

  private scheduleResubscribe(): void {
    if (this.destroyed || this.resubscribeTimer !== undefined) return;
    if (this.resubscribeCount >= this.maxResubscribeAttempts) return;
    this.resubscribeCount += 1;
    this.resubscribeTimer = setTimeout(() => {
      this.resubscribeTimer = undefined;
      if (!this.destroyed) {
        this.establishSubscription();
      }
    }, this.resubscribeDelayMs);
  }

  private establishSubscription(): void {
    if (this.destroyed) return;
    this.detachSubscriber();
    this.subscribeAttempts += 1;
    try {
      if (!this.ceApi || typeof this.ceApi.createSubscriber !== "function" ||
          typeof this.ceApi.subscribe !== "function") {
        this.scheduleResubscribe();
        return;
      }
      const info = {
        events: [GAME_EVENT_STATUS_CHANGE, GAME_EVENT_PROPERTY_CHANGE]
      };
      this.ceApi.createSubscriber(info, (err: any, sub: any) => {
        if (this.destroyed) return;
        if (err || !sub) {
          this.scheduleResubscribe();
          return;
        }
        this.subscriber = sub;
        this.subscribed = true;
        try {
          this.ceApi.subscribe(sub, (sErr: any, data: any) => {
            if (this.destroyed) return;
            if (sErr) {
              this.detachSubscriber();
              this.scheduleResubscribe();
              return;
            }
            if (!data) return;
            this.refreshWatchedSettings();
            const ev = String(data.event || "");
            this.fsm.onCommonEvent(ev, data.parameters || {});
            this.syncNow();
            this.updateRenewTimerState();
          });
        } catch (_subErr) {
          this.detachSubscriber();
          this.scheduleResubscribe();
        }
      });
    } catch (_e) {
      this.scheduleResubscribe();
    }
  }

  triggerResubscribe(): void {
    if (this.destroyed) return;
    this.detachSubscriber();
    this.scheduleResubscribe();
  }

  private refreshWatchedSettings(): void {
    try {
      const ctx = (this as any).context;
      if (!ctx || !this.settingsApi || typeof this.settingsApi.getValueSync !== "function") return;
      for (let i = 0; i < WATCHED_SETTINGS_KEYS.length; ++i) {
        const k = WATCHED_SETTINGS_KEYS[i];
        try {
          const v = this.settingsApi.getValueSync(ctx, k, "");
          if (typeof v === "string" && v.length > 0) {
            this.fsm.onSettingsKeyChange(k, v);
          }
        } catch (_kErr) {}
      }
    } catch (_e) {}
  }

  onCreate(_want: any): void {
    this.created = true;
    this.destroyed = false;
    try {
      if (hilog && typeof hilog.info === "function") {
        hilog.info(0xD148, "DeviceGameBridge", "GameBridgeExtAbility v3.1.0 onCreate");
      }
    } catch (_hErr) {}
    /* Recovery after possible abnormal exit: publish safe zero before accepting new events */
    this.fsm.resetSafeZero("exit");
    this.refreshWatchedSettings();
    this.syncNow();
    this.establishSubscription();
  }

  onRequest(want: any, _startId: number): void {
    if (this.destroyed) return;
    try {
      if (want && want.parameters) {
        const ev = String(want.parameters.event || want.action || "");
        if (ev === GAME_EVENT_STATUS_CHANGE || ev === GAME_EVENT_PROPERTY_CHANGE) {
          this.refreshWatchedSettings();
          this.fsm.onCommonEvent(ev, want.parameters);
          this.syncNow();
          this.updateRenewTimerState();
        }
      }
      if (!this.subscribed && this.resubscribeTimer === undefined) {
        this.establishSubscription();
      }
    } catch (_e) {}
  }

  onDestroy(): void {
    this.destroyed = true;
    this.stopRenewTimer();
    this.clearResubscribeTimer();
    this.detachSubscriber();
    /* Safe zero on service teardown so touch rate, render_tid & bypass never stay latched */
    this.fsm.resetSafeZero("exit");
    this.syncNow();
  }
}
