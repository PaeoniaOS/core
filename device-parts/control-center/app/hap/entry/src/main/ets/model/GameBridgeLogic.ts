/* SPDX-License-Identifier: Apache-2.0
 * GameBridgeLogic.ts - Zero-patch event-driven bridge logic aligned 1:1 with
 * bsp/include/dijun_r4p10_contracts.h Contract A v1.
 *
 * Hard Invariants (P0-06 / P1-03 / P1-11):
 *   - Emits canonical Contract A keys ONLY: schema_version=1, ttl_ms=15000, active,
 *     event_type (none|launch|scene|fps_change|exit), pid, uid, render_tid, min_fps,
 *     max_fps, perf_mode (0..3), game_bypass_enable, game_bypass_soc_min ([20, 95]).
 *   - NEVER emits deprecated keys (timestamp_ms, bypass_soc_min, bypass_threshold, bypass_enable).
 *   - Clears stale render_tid / min_fps / max_fps immediately on game switch OR exit.
 *   - Zero direct /sys/ writes; single-writer daemons consume /data/vendor/dijun/game_bridge.state.
 */

export const GAME_EVENT_STATUS_CHANGE = "usual.event.gameservice.GAME_STATUS_CHANGE_UNI";
export const GAME_EVENT_PROPERTY_CHANGE = "usual.event.gameservice.GAME_STATUS_PROPERTY_CHANGE_UNI";

export const SETTINGS_KEY_PERF_MODE = "settings.game.performanceMode";
export const SETTINGS_KEY_PERF_DETAIL = "settings.game.performanceMode.detail";
export const SETTINGS_KEY_SCHED_PERF_DETAIL = "settings.gameSchedule.performanceMode.detail";
export const SETTINGS_KEY_BYPASS_DETAIL = "settings.game.bypassCharge.detail";
export const SETTINGS_KEY_SCHED_BYPASS_DETAIL = "settings.gameSchedule.bypassCharge.detail";
export const SETTINGS_KEY_SHORTEN_AIBAR = "settings.gameassistant.shortenAibarTouchHotAreaSwitch";
export const SETTINGS_KEY_FORBID_KNUCKLE = "settings.gameassistant.forbid_finger_knuckle";

export const DIJUN_R4P10_GAME_CONTRACT = {
  SCHEMA_VERSION: 1,
  TTL_DEFAULT_MS: 15000,
  TTL_MIN_MS: 3000,
  TTL_MAX_MS: 60000,
  RENEW_INTERVAL_MS: 5000,
  PERF_MODE_MIN: 0,
  PERF_MODE_MAX: 3,
  GAME_BYPASS_SOC_DEFAULT: 80,
  GAME_BYPASS_SOC_MIN: 20,
  GAME_BYPASS_SOC_MAX: 95,
  DEPRECATED_KEYS: ["timestamp_ms", "bypass_soc_min", "bypass_threshold", "bypass_enable"] as const
};

export type GameEventType = "none" | "launch" | "scene" | "fps_change" | "exit";

/* Exact OS4.0.5.0 odm/etc/touch/gameturbotool-fastinput.json 31-entry (30 unique) list */
export const OS4_FASTINPUT_300HZ_GAMES: string[] = [
  "com.tencent.tmgp.sgame",
  "com.tencent.tmgp.pubgmhd",
  "com.tencent.lolm",
  "com.tencent.tmgp.cf",
  "com.tencent.tmgp.cod",
  "com.tencent.tmgp.speedmobile",
  "com.tencent.tmgp.supercell.brawlstars",
  "com.tencent.tmgp.WePop",
  "com.netease.mc.mi",
  "com.miHoYo.ys.mi",
  "com.miHoYo.GenshinImpact",
  "com.miHoYo.Yuanshen",
  "com.miHoYo.hkrpg",
  "com.mengguitg.mi",
  "com.fy.fcds.mi",
  "com.pokemon.awakening.mi",
  "com.carrot.carrotfantasy",
  "com.qiqi.game.dmmtwo.mi",
  "xtdyd.adh.mi",
  "com.hshuochairenwangzhe.mi",
  "com.zouchumigong02.mi",
  "com.qidian.dldl.mi",
  "com.fy.jldzz.mi",
  "com.outfit7.mytalkingtomfriends.mi",
  "com.je.skgame",
  "tldhz.adh.mi",
  "com.wonder.hxhcr.mi",
  "com.imangi.templerun2",
  "com.outfit7.herodash.mi",
  "com.kiloo.subwaysurf"
];

export interface GameBridgeSnapshot {
  schemaVersion: number;       /* 1 */
  ttlMs: number;               /* 15000 */
  active: boolean;
  eventType: GameEventType;    /* none|launch|scene|fps_change|exit */
  bundle: string;
  pid: number;
  uid: number;
  renderTid: number;
  minFps: number;
  maxFps: number;
  perfMode: number;            /* 0..3 */
  gameBypassEnable: boolean;
  gameBypassSocMin: number;    /* clamped [20, 95], default 80 */
  shortenAibar: boolean;
  forbidKnuckle: boolean;
  fastinput300Hz: boolean;
  touchReportRateHz: number;   /* 135 / 240 / 300 */
}

export function isOs4FastinputGame(bundle: string): boolean {
  if (!bundle) return false;
  return OS4_FASTINPUT_300HZ_GAMES.indexOf(bundle) >= 0;
}

export function clampGameBypassSocMin(pct: number): number {
  if (typeof pct !== "number" || pct !== pct) return DIJUN_R4P10_GAME_CONTRACT.GAME_BYPASS_SOC_DEFAULT;
  if (pct < DIJUN_R4P10_GAME_CONTRACT.GAME_BYPASS_SOC_MIN) return DIJUN_R4P10_GAME_CONTRACT.GAME_BYPASS_SOC_MIN;
  if (pct > DIJUN_R4P10_GAME_CONTRACT.GAME_BYPASS_SOC_MAX) return DIJUN_R4P10_GAME_CONTRACT.GAME_BYPASS_SOC_MAX;
  return Math.round(pct);
}

/* Backward-compatible alias for unit callers */
export function clampBypassThreshold(pct: number): number {
  return clampGameBypassSocMin(pct);
}

export function emptyGameBridgeSnapshot(): GameBridgeSnapshot {
  return {
    schemaVersion: DIJUN_R4P10_GAME_CONTRACT.SCHEMA_VERSION,
    ttlMs: DIJUN_R4P10_GAME_CONTRACT.TTL_DEFAULT_MS,
    active: false,
    eventType: "none",
    bundle: "",
    pid: 0,
    uid: 0,
    renderTid: 0,
    minFps: 0,
    maxFps: 0,
    perfMode: 0,
    gameBypassEnable: false,
    gameBypassSocMin: DIJUN_R4P10_GAME_CONTRACT.GAME_BYPASS_SOC_DEFAULT,
    shortenAibar: false,
    forbidKnuckle: false,
    fastinput300Hz: false,
    touchReportRateHz: 135
  };
}

export class GameBridgeStateMachine {
  private state: GameBridgeSnapshot = emptyGameBridgeSnapshot();

  getSnapshot(): GameBridgeSnapshot {
    return { ...this.state };
  }

  onCommonEvent(eventName: string, params: any): GameBridgeSnapshot {
    const p = (params && typeof params === "object") ? params : {};
    if (eventName === GAME_EVENT_STATUS_CHANGE) {
      const rawType = p.type;
      const evNum = Number(rawType || 0) | 0;
      const evStr = typeof rawType === "string" ? rawType.trim().toLowerCase() : "";
      const isEnter = (evNum === 1 || evStr === "launch" || evStr === "scene");
      const isLeave = (evNum === 3 || evNum === 4 || evStr === "exit" || evStr === "background");
      const bundle = typeof p.bundleName === "string" ? p.bundleName.trim() : "";
      const pid = Number(p.pid || 0) | 0;
      const uid = Number(p.uid || 0) | 0;

      if (isEnter && bundle.length > 0 && pid > 0) {
        const switchedGame = (!this.state.active ||
                              this.state.bundle !== bundle ||
                              this.state.pid !== pid);
        if (switchedGame) {
          /* P0-06 / P1-03: Immediately purge stale render_tid & FPS attributes on game switch */
          this.state.renderTid = 0;
          this.state.minFps = 0;
          this.state.maxFps = 0;
        }
        this.state.active = true;
        this.state.eventType = switchedGame ? "launch" : "scene";
        this.state.bundle = bundle;
        this.state.pid = pid;
        this.state.uid = uid > 0 ? uid : 0;
        this.state.fastinput300Hz = isOs4FastinputGame(bundle);
        this.state.touchReportRateHz = this.state.fastinput300Hz ? 300 : 240;
      } else if (isLeave) {
        /* Background or Exit: clear render_tid/FPS and emit active=0, event_type=exit */
        this.resetSafeZero("exit");
      }
    } else if (eventName === GAME_EVENT_PROPERTY_CHANGE) {
      if (this.state.active) {
        let updated = false;
        if (typeof p.renderThreadId === "number" && p.renderThreadId > 0) {
          this.state.renderTid = p.renderThreadId | 0;
          updated = true;
        }
        if (typeof p.gameMinFps === "number" && p.gameMinFps >= 0 && p.gameMinFps <= 240) {
          this.state.minFps = p.gameMinFps | 0;
          updated = true;
        }
        if (typeof p.gameMaxFps === "number" && p.gameMaxFps >= 0 && p.gameMaxFps <= 240) {
          this.state.maxFps = p.gameMaxFps | 0;
          updated = true;
        }
        if (updated) {
          this.state.eventType = "fps_change";
        }
      }
    }
    return this.getSnapshot();
  }

  onSettingsKeyChange(key: string, rawVal: string): GameBridgeSnapshot {
    const v = String(rawVal || "").trim();
    if (key === SETTINGS_KEY_PERF_MODE ||
        key === SETTINGS_KEY_PERF_DETAIL ||
        key === SETTINGS_KEY_SCHED_PERF_DETAIL) {
      let mode = 0;
      if (v === "3" || v === "EXTREME" || v === "TURBO" || v.indexOf("\"mode\":3") >= 0) {
        mode = 3;
      } else if (v === "2" || v === "GEEK" || v === "HIGH_PERFORMANCE" || v.indexOf("\"mode\":2") >= 0) {
        mode = 2;
      } else if (v === "1" || v === "GAME" || v === "PERFORMANCE" || v.indexOf("\"mode\":1") >= 0) {
        mode = 1;
      }
      this.state.perfMode = mode;
    } else if (key === SETTINGS_KEY_BYPASS_DETAIL || key === SETTINGS_KEY_SCHED_BYPASS_DETAIL) {
      try {
        const obj = JSON.parse(v);
        if (obj && typeof obj === "object") {
          if (obj.BYPASS_CHARGE_ENABLE !== undefined) {
            this.state.gameBypassEnable = Boolean(
              Number(obj.BYPASS_CHARGE_ENABLE) === 1 || obj.BYPASS_CHARGE_ENABLE === true
            );
          }
          if (obj.BYPASS_CHARGING_THRESHOLD !== undefined) {
            this.state.gameBypassSocMin = clampGameBypassSocMin(Number(obj.BYPASS_CHARGING_THRESHOLD));
          }
        }
      } catch (_e) {
        if (v === "1" || v === "true") this.state.gameBypassEnable = true;
        else if (v === "0" || v === "false") this.state.gameBypassEnable = false;
      }
    } else if (key === SETTINGS_KEY_SHORTEN_AIBAR) {
      this.state.shortenAibar = (v === "1" || v === "true");
    } else if (key === SETTINGS_KEY_FORBID_KNUCKLE) {
      this.state.forbidKnuckle = (v === "1" || v === "true");
    }
    return this.getSnapshot();
  }

  /* Heartbeat renewal while active: keeps current game identity & upgrades eventType if needed */
  prepareLeaseRenewal(): GameBridgeSnapshot {
    if (this.state.active && (this.state.eventType === "none" || this.state.eventType === "exit")) {
      this.state.eventType = "scene";
    }
    return this.getSnapshot();
  }

  resetSafeZero(eventType: GameEventType = "exit"): GameBridgeSnapshot {
    const keepSocMin = this.state.gameBypassSocMin;
    this.state = emptyGameBridgeSnapshot();
    this.state.eventType = (eventType === "none" || eventType === "exit") ? eventType : "exit";
    this.state.gameBypassSocMin = clampGameBypassSocMin(keepSocMin);
    return this.getSnapshot();
  }

  serializeKvPayload(): string {
    const s = this.state;
    const isActive = s.active && s.pid > 0 && s.bundle.length > 0;
    const ev: GameEventType = isActive
      ? ((s.eventType === "launch" || s.eventType === "scene" || s.eventType === "fps_change") ? s.eventType : "launch")
      : ((s.eventType === "none") ? "none" : "exit");
    return (
      "schema_version=" + String(DIJUN_R4P10_GAME_CONTRACT.SCHEMA_VERSION) + "\n" +
      "ttl_ms=" + String(DIJUN_R4P10_GAME_CONTRACT.TTL_DEFAULT_MS) + "\n" +
      "active=" + (isActive ? "1" : "0") + "\n" +
      "event_type=" + ev + "\n" +
      "bundle=" + (isActive ? s.bundle : "") + "\n" +
      "pid=" + String(isActive ? s.pid : 0) + "\n" +
      "uid=" + String(isActive ? s.uid : 0) + "\n" +
      "render_tid=" + String(isActive ? s.renderTid : 0) + "\n" +
      "min_fps=" + String(isActive ? s.minFps : 0) + "\n" +
      "max_fps=" + String(isActive ? s.maxFps : 0) + "\n" +
      "perf_mode=" + String(isActive ? s.perfMode : 0) + "\n" +
      "game_bypass_enable=" + (isActive && s.gameBypassEnable ? "1" : "0") + "\n" +
      "game_bypass_soc_min=" + String(clampGameBypassSocMin(s.gameBypassSocMin)) + "\n" +
      "shorten_aibar=" + (s.shortenAibar ? "1" : "0") + "\n" +
      "forbid_knuckle=" + (s.forbidKnuckle ? "1" : "0") + "\n"
    );
  }
}
