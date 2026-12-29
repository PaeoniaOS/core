/* SPDX-License-Identifier: Apache-2.0
 * QuickTile.ts - Apple iOS / HyperOS native frosted-glass vertical liquid light pillar panel:
 *   - Floating mode (SceneBoard SubPageLayout): 100% transparent root & window so host
 *     frosted glass material and wallpaper shine through seamlessly
 *   - No redundant X close button in floating mode (dismiss via outside tap / host gesture;
 *     hideSubPage protocol preserved inside closePanel)
 *   - Top centered soft circular frosted flashlight toggle badge (explicit border radius,
 *     zero sharp square frame) + title + compact status
 *   - Fuller vertical liquid light pillar (112 x 206 vp, radius 34 vp) built with Stack +
 *     linearGradient (warm white -> soft warm gold) and arc-conforming fading top meniscus
 *   - True bidirectional Control Center sync via CameraTorchSync (@ohos:multimedia.camera)
 *     paired with owner=system/sync_off single power_cnt ownership in dijun_ctrl_agent
 *   - Distinct thermal state handling: NORMAL(0), WARN_DERATE(1), CRIT_CLAMP(2), SHUTOFF(3),
 *     SENSOR_UNAVAILABLE(4) with real effective cap reflected in pillar & percentage
 *   - Linear haptic detent ONLY when committed hardware level crosses a 16-level boundary
 *   - Zero POSIX/C error tokens in UI copy; raw diagnostics logged solely via hilog
 */
import hilog from "@ohos:hilog";
import router from "@ohos:router";
import vibrator from "@ohos:vibrator";
import { ControlBridge } from "../model/ControlBridge";
import type { TorchSyncMode } from "../model/ControlBridge";
import {
  CameraTorchSync,
  TORCH_MODE_OFF,
  TORCH_MODE_ON,
  isOpaqueSystemClickOnLevel,
  resolveExternalTorchTargetLevel,
  startSystemTorchShutoffWatch,
  stopSystemTorchShutoffWatch,
  detachSystemTorchShutoffUiCallback,
  startBackgroundTorchClickRestore,
  stopBackgroundTorchClickRestore,
  notifyBackgroundTorchPanelState,
  consumePendingBackgroundShutoffNotice
} from "../model/CameraTorchSync";
import type { SystemTorchStatus, TorchShutoffPollSnapshot } from "../model/CameraTorchSync";
import {
  TORCH_MAX_LEVEL,
  TORCH_MAX_CCT,
  TORCH_THERM_STATE_NORMAL,
  TORCH_THERM_STATE_WARN_DERATE,
  TORCH_THERM_STATE_CRIT_CLAMP,
  TORCH_THERM_STATE_SHUTOFF,
  TORCH_THERM_STATE_SENSOR_UNAVAILABLE,
  clampTorchLevel,
  clampTorchCct,
  shouldTriggerHapticDetent,
  solveTorchChannels
} from "../model/TorchMath";
import {
  getHostEmbedded,
  getHostContextForSession,
  isFloatingTileSession,
  readSharedHostLocalStorage,
  resolvePageHostSessionToken,
  requestPanelClose,
  getSafeTopVp,
  getSafeBottomVp,
  getSafeLeftVp,
  getSafeRightVp,
  addSafeAreaListener,
  removeSafeAreaListener,
  getDarkMode,
  addDarkModeListener,
  removeDarkModeListener,
  getThemePalette
} from "../model/SafeAreaBus";
import {
  PAGE_PAD_H,
  CARD_RADIUS,
  INNER_RADIUS,
  TITLE_FP,
  SUBTITLE_FP,
  MAX_FONT_SCALE,
  SYS_SYMBOL,
  wordBreakSafe,
  sanitizeUserMessage,
  renderSymbolIcon
} from "../model/NativeUiKit";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Stack: any;
declare const Column: any;
declare const Row: any;
declare const Scroll: any;
declare const Text: any;
declare const Button: any;
declare const ButtonType: any;
declare const Slider: any;
declare const SliderStyle: any;
declare const Axis: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const Alignment: any;
declare const FlexAlign: any;
declare const GradientDirection: any;
declare const TouchType: any;
declare const HitTestMode: any;
declare const FontWeight: any;
declare const TextAlign: any;
declare const TextOverflow: any;
declare const BarState: any;
declare const EdgeEffect: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

const FAIL_NOTICE_THROTTLE_MS: number = 800;
const MOVE_COMMIT_THROTTLE_MS: number = 24;
const THERMAL_CAP_REPROBE_MS: number = 500;
const EXTERNAL_SYNC_SUPPRESS_MS: number = 900;
const DEFAULT_UNAVAILABLE_DEBOUNCE_MS: number = 900;
const DEFAULT_OFF_CONFIRM_DELAY_MS: number = 280;
const DEFAULT_RESTORE_LEVEL: number = 128;
const PILLAR_EDGE_DEADZONE_VP: number = 6;
const PILLAR_MIN_LIT_HEIGHT_VP: number = 8;
const PILLAR_TICK_COUNT: number = 4;

let unavailableDebounceMs: number = DEFAULT_UNAVAILABLE_DEBOUNCE_MS;
let offConfirmDelayMs: number = DEFAULT_OFF_CONFIRM_DELAY_MS;
let externalSyncSuppressMs: number = EXTERNAL_SYNC_SUPPRESS_MS;

export function setTorchSyncDebounceForTest(
  unavailMs?: number,
  offConfirmMs?: number,
  suppressMs?: number
): void {
  unavailableDebounceMs = (typeof unavailMs === "number" && Number.isFinite(unavailMs) && unavailMs >= 0)
    ? Math.round(unavailMs)
    : DEFAULT_UNAVAILABLE_DEBOUNCE_MS;
  offConfirmDelayMs = (typeof offConfirmMs === "number" && Number.isFinite(offConfirmMs) && offConfirmMs >= 0)
    ? Math.round(offConfirmMs)
    : DEFAULT_OFF_CONFIRM_DELAY_MS;
  externalSyncSuppressMs = (typeof suppressMs === "number" && Number.isFinite(suppressMs) && suppressMs >= 0)
    ? Math.round(suppressMs)
    : EXTERNAL_SYNC_SUPPRESS_MS;
}

/* SceneBoard Control Center SubPageLayout portrait window budget: 398 vp.
 * Total height: 14+52+8+22+2+18+14+206+12+22+14 = 384 vp (14 vp headroom). */
export const QUICK_TILE_COMPACT_BUDGET_VP: number = 398;
export const QUICK_TILE_COMPACT_LAYOUT = {
  padTopVp: 14,
  padBottomVp: 14,
  padHVp: 16,
  badgeSizeVp: 52,
  badgeRadiusVp: 26,
  headerGapVp: 8,
  titleHeightVp: 22,
  subtitleGapVp: 2,
  subtitleHeightVp: 18,
  anchorToPillarGapVp: 14,
  pillarWidthVp: 112,
  pillarHeightVp: 206,
  pillarRadiusVp: 34,
  pillarToStatusGapVp: 12,
  statusHeightVp: 22
} as const;

export interface PillarMeniscusSpec {
  visible: boolean;
  widthVp: number;
  heightVp: number;
  topMarginVp: number;
  opacity: number;
}

export function computeQuickTileCompactHeightVp(): number {
  const l = QUICK_TILE_COMPACT_LAYOUT;
  return l.padTopVp +
    l.badgeSizeVp + l.headerGapVp +
    l.titleHeightVp + l.subtitleGapVp +
    l.subtitleHeightVp + l.anchorToPillarGapVp +
    l.pillarHeightVp + l.pillarToStatusGapVp +
    l.statusHeightVp + l.padBottomVp;
}

export function mapTouchYToTorchLevel(localYVp: number, pillarHeightVp: number): number {
  const h = (typeof pillarHeightVp === "number" && Number.isFinite(pillarHeightVp) && pillarHeightVp > 0)
    ? pillarHeightVp
    : QUICK_TILE_COMPACT_LAYOUT.pillarHeightVp;
  const y = Number(localYVp);
  if (!Number.isFinite(y)) return 0;
  if (y >= h - PILLAR_EDGE_DEADZONE_VP) return 0;
  if (y <= PILLAR_EDGE_DEADZONE_VP) return TORCH_MAX_LEVEL;
  const usable = Math.max(1, h - 2 * PILLAR_EDGE_DEADZONE_VP);
  const ratio = (h - PILLAR_EDGE_DEADZONE_VP - y) / usable;
  return clampTorchLevel(Math.round(ratio * TORCH_MAX_LEVEL));
}

export function computePillarFillHeightVp(level: number, pillarHeightVp: number): number {
  const clamped = clampTorchLevel(level);
  if (clamped <= 0) return 0;
  const h = Math.max(0, pillarHeightVp);
  const scaled = (clamped / TORCH_MAX_LEVEL) * h;
  return Math.min(h, Math.max(PILLAR_MIN_LIT_HEIGHT_VP, scaled));
}

export function computePillarFillTopRadiusVp(fillHeightVp: number, pillarHeightVp: number, pillarRadiusVp: number): number {
  if (fillHeightVp <= 0) return 0;
  const baseRadius = Math.min(12, Math.max(4, fillHeightVp * 0.45));
  const distFromTop = Math.max(0, pillarHeightVp - fillHeightVp);
  if (distFromTop >= pillarRadiusVp) {
    return Math.round(baseRadius * 10) / 10;
  }
  const t = 1.0 - (distFromTop / Math.max(1, pillarRadiusVp));
  const smooth = t * t * (3.0 - 2.0 * t);
  const r = baseRadius + (pillarRadiusVp - baseRadius) * smooth;
  return Math.round(Math.min(pillarRadiusVp, r) * 10) / 10;
}

export function computePillarMeniscusSpec(
  level: number,
  pillarWidthVp: number,
  pillarHeightVp: number,
  pillarRadiusVp: number
): PillarMeniscusSpec {
  const clamped = clampTorchLevel(level);
  if (clamped <= 0 || clamped >= TORCH_MAX_LEVEL) {
    return { visible: false, widthVp: 0, heightVp: 0, topMarginVp: 0, opacity: 0 };
  }
  const fillH = computePillarFillHeightVp(clamped, pillarHeightVp);
  const fillRatio = fillH / Math.max(1, pillarHeightVp);
  /* Fade meniscus gently out in the 90%..97% approach into the top capsule dome so
   * there is NEVER an abrupt flat white bar clipped against the rounded upper arc. */
  if (fillRatio >= 0.96 || fillH < 14) {
    return { visible: false, widthVp: 0, heightVp: 0, topMarginVp: 0, opacity: 0 };
  }
  const topMarginVp = 5;
  const crestDistFromTop = (pillarHeightVp - fillH) + topMarginVp;
  let chordW = pillarWidthVp;
  if (crestDistFromTop < pillarRadiusVp) {
    const dy = Math.max(0, pillarRadiusVp - crestDistFromTop);
    const inside = Math.max(0, pillarRadiusVp * pillarRadiusVp - dy * dy);
    chordW = Math.max(0, pillarWidthVp - 2 * pillarRadiusVp) + 2 * Math.sqrt(inside);
  }
  const nominalW = pillarWidthVp * 0.68;
  const safeArcW = Math.max(0, chordW - 24);
  let fade = 1.0;
  if (fillRatio > 0.86) {
    fade = Math.max(0, (0.96 - fillRatio) / 0.10);
  }
  const widthVp = Math.round(Math.min(nominalW, safeArcW) * (0.45 + 0.55 * fade) * 10) / 10;
  if (widthVp < 12 || fade <= 0.02) {
    return { visible: false, widthVp: 0, heightVp: 0, topMarginVp: 0, opacity: 0 };
  }
  return {
    visible: true,
    widthVp,
    heightVp: Math.round((1.5 + 0.8 * fade) * 10) / 10,
    topMarginVp,
    opacity: Math.round(fade * 100) / 100
  };
}

export function mapTorchErrorToUserMessage(code: number, rawError: string, targetLevel: number): string {
  const txt = String(rawError || "");
  if (code === -16 || txt.indexOf("相机正在占用") >= 0 || txt.indexOf("camera_active") >= 0 || txt.indexOf("已安全退让") >= 0) {
    return "补光灯正被相机占用";
  }
  if (code === -110 || txt.indexOf("超时") >= 0 || txt.indexOf("timeout") >= 0) {
    return "补光灯正忙，请稍后重试";
  }
  if (txt.indexOf("温度过高") >= 0) {
    return "温度过高，已自动关闭手电筒";
  }
  if (txt.indexOf("温度较高") >= 0) {
    return "温度较高，已限制亮度以保护设备";
  }
  return targetLevel > 0 ? "暂时无法开启手电筒" : "暂时无法调节亮度";
}

function formatTempTag(flashThermDeciC: number): string {
  if (typeof flashThermDeciC !== "number" || !Number.isFinite(flashThermDeciC) ||
      flashThermDeciC < -400 || flashThermDeciC > 1500) {
    return "";
  }
  const wholeC = Math.round(flashThermDeciC / 10);
  return "（" + String(wholeC) + "°C）";
}

export function formatTorchThermalNotice(
  state: number,
  maxLevel: number = TORCH_MAX_LEVEL,
  flashThermDeciC: number = -9999,
  isLit: boolean = true
): string {
  if (state === TORCH_THERM_STATE_SHUTOFF) {
    return "温度过高" + formatTempTag(flashThermDeciC) + "，已自动关闭手电筒";
  }
  if (!isLit) {
    return "";
  }
  const capPct = brightnessPct(clampTorchLevel(maxLevel));
  if (state === TORCH_THERM_STATE_CRIT_CLAMP) {
    const capPart = (maxLevel < TORCH_MAX_LEVEL && capPct > 0)
      ? ("亮度已限至 " + String(capPct) + "% 以保护设备")
      : "已限制亮度以保护设备";
    return "温度较高" + formatTempTag(flashThermDeciC) + "，" + capPart;
  }
  if (state === TORCH_THERM_STATE_WARN_DERATE) {
    /* P1-2: Minor 1%..5% thermal derating (capPct >= 95%, e.g. 99% at 253/255)
     * silently caps brightness without showing an intrusive warning banner. */
    if (capPct >= 95) {
      return "";
    }
    const capPart = (maxLevel < TORCH_MAX_LEVEL && capPct > 0)
      ? ("最高亮度已限至 " + String(capPct) + "%")
      : "已适度降低最大亮度";
    return "设备偏温" + formatTempTag(flashThermDeciC) + "，" + capPart;
  }
  if (state === TORCH_THERM_STATE_SENSOR_UNAVAILABLE) {
    const capPart = (maxLevel < TORCH_MAX_LEVEL && capPct > 0)
      ? ("已安全限流至 " + String(capPct) + "%")
      : "已启用安全限流";
    return "温度检测暂不可用，" + capPart;
  }
  return "";
}

function brightnessPct(level: number): number {
  const clamped = clampTorchLevel(level);
  if (clamped <= 0) return 0;
  return Math.max(1, Math.round((clamped * 100) / TORCH_MAX_LEVEL));
}

function clampDisplayLevel(level: number, maxLevel: number): number {
  const l = clampTorchLevel(level);
  if (l <= 0) return 0;
  const cap = clampTorchLevel(maxLevel);
  if (cap <= 0) return 0;
  return l > cap ? cap : l;
}

function buildCompactSubtitle(level: number, maxLevel: number = TORCH_MAX_LEVEL): string {
  const shown = clampDisplayLevel(level, maxLevel);
  if (shown <= 0) return "已关闭";
  return "已开启  " + String(brightnessPct(shown)) + "%";
}

function buildIdleStatusNote(
  level: number,
  thermalState: number,
  isFloating: boolean,
  maxLevel: number = TORCH_MAX_LEVEL,
  flashThermDeciC: number = -9999
): string {
  const isLit = clampTorchLevel(level) > 0;
  const therm = formatTorchThermalNotice(thermalState, maxLevel, flashThermDeciC, isLit);
  if (therm.length > 0) return therm;
  if (isFloating) return "";
  return !isLit ? "轻点徽标或上滑光柱开启" : "";
}

function nowMsSafe(): number {
  return Date.now();
}

function resolveAlignmentBottom(): number {
  if (typeof Alignment !== "undefined" && typeof Alignment.Bottom === "number") {
    return Alignment.Bottom;
  }
  return 7;
}

function resolveGradientTop(): number {
  if (typeof GradientDirection !== "undefined" && typeof GradientDirection.Top === "number") {
    return GradientDirection.Top;
  }
  return 1;
}

function resolveHitTestNone(): number {
  if (typeof HitTestMode !== "undefined" && typeof HitTestMode.None === "number") {
    return HitTestMode.None;
  }
  return 3;
}

function resolveTouchTypeVal(kind: "down" | "up" | "move" | "cancel"): number {
  if (typeof TouchType !== "undefined") {
    if (kind === "down" && typeof TouchType.Down === "number") return TouchType.Down;
    if (kind === "up" && typeof TouchType.Up === "number") return TouchType.Up;
    if (kind === "move" && typeof TouchType.Move === "number") return TouchType.Move;
    if (kind === "cancel" && typeof TouchType.Cancel === "number") return TouchType.Cancel;
  }
  if (kind === "down") return 0;
  if (kind === "up") return 1;
  if (kind === "move") return 2;
  return 3;
}

export class QuickTile extends ViewPU {
  private bridge: ControlBridge;
  private cameraSync: CameraTorchSync;
  private obsList: any[];
  private disposed: boolean = false;
  private readonly startedHostEmbedded: boolean;
  private readonly floatingTileMode: boolean;
  private readonly boundHostSessionToken: string;
  private safeAreaListener: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private darkModeListener: ((dark: boolean) => void) | undefined = undefined;
  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __darkMode: any;
  private __torchLevel: any;
  private __visualLevel: any;
  private __torchMaxLevel: any;
  private __torchCct: any;
  private __torchMa: any;
  private __torchDualCctVerified: any;
  private __torchThermalState: any;
  private __torchFlashThermDeciC: any;
  private __statusNote: any;
  private __statusIsError: any;
  private __controlSyncRev: any;
  private hapticTickCount: number = 0;
  private lastNonZeroLevel: number = DEFAULT_RESTORE_LEVEL;
  private lastNonZeroCct: number = 50;
  private hasPersistedRememberedLevel: boolean = false;
  private lastFailNoticeMs: number = 0;
  private lastFailNoticeText: string = "";
  private failNoticeCount: number = 0;
  private pillarDragging: boolean = false;
  private lastMoveCommitMs: number = 0;
  private lastCommittedMoveTarget: number = -1;
  private systemTorchActive: boolean = false;
  private suppressExternalSyncUntilMs: number = 0;
  private expectedSystemActive: boolean = false;
  private torchOpInFlight: boolean = false;
  private pendingTorchOp: { level: number; cct: number } | undefined = undefined;
  private unavailableTimer: any = undefined;
  private pendingSettleReconcileTimer: any = undefined;
  private pendingReconcileTorchRatio: number = 1.0;

  constructor(parent: any, params: any, localStorage: any = undefined, elmtId: number = -1, extraInfo: any = undefined) {
    const lsArg = (localStorage && typeof localStorage === "object") ? localStorage : undefined;
    const resolvedId = typeof localStorage === "number" ? localStorage : elmtId;
    super(parent, lsArg, resolvedId, extraInfo);
    this.startedHostEmbedded = getHostEmbedded();
    let isRootRoute = true;
    try {
      isRootRoute = Number(router.getLength ? router.getLength() : 0) <= 1;
    } catch (_e) {
    }
    this.boundHostSessionToken = resolvePageHostSessionToken("pages/QuickTile", lsArg, params, this, isRootRoute);
    this.floatingTileMode = isFloatingTileSession(this.boundHostSessionToken, this, lsArg);
    this.bridge = new ControlBridge();
    stopBackgroundTorchClickRestore();
    this.cameraSync = new CameraTorchSync(getHostContextForSession(this.boundHostSessionToken, this));
    this.obsList = [];

    const st = this.bridge.loadState();
    let initLevel = clampTorchLevel(st.torchLevel);
    let initDualCct = Boolean(st.torchDualCctVerified);
    const rawRemCct = (st as any).torchRememberedCct;
    let initCct = initDualCct
      ? clampTorchCct((typeof rawRemCct === "number" && Number.isFinite(rawRemCct) && rawRemCct >= 0) ? rawRemCct : st.torchCct)
      : 50;
    this.lastNonZeroCct = initDualCct ? initCct : 50;
    let initMa = st.torchMa;
    let initThermState = st.torchThermalState;
    let initMaxLevel = clampTorchLevel(st.torchMaxLevel > 0 ? st.torchMaxLevel : TORCH_MAX_LEVEL);
    let initThermDeciC = st.torchFlashThermDeciC;
    if (st.torchRememberedLevel > 0) {
      this.lastNonZeroLevel = clampTorchLevel(st.torchRememberedLevel);
      this.hasPersistedRememberedLevel = true;
    } else if (initLevel > 0) {
      this.lastNonZeroLevel = initLevel;
    }
    const bgShutoffNotice = consumePendingBackgroundShutoffNotice();
    const wasShutoff = (initThermState === TORCH_THERM_STATE_SHUTOFF || Boolean(st.torchShutoffLatched));

    /* Reconcile Control Center system torch state against persisted private state on open:
     *   - Persisted >=75C SHUTOFF latch:
     *       * If Control Center is still stuck ON: deactivate first, clear latch via sync_off,
     *         and show the one-shot shutoff notice (NEVER auto-reignite at 255).
     *       * If Control Center is already OFF (or unavailable): run read-only live thermal
     *         probe; if temperature has cooled below unlock threshold, clear latch & auto-unlock!
     *   - System OFF + stale private level > 0: clear immediately (eliminates 18% ghost state)
     *   - System ON + private level == 0: adopt ON state using persisted remembered level (when set)
     *     and apply thermal-guarded 256-level budget */
    if (this.cameraSync.isAvailable()) {
      const sysMode = this.cameraSync.getTorchMode();
      if (wasShutoff) {
        this.systemTorchActive = false;
        this.expectedSystemActive = false;
        stopSystemTorchShutoffWatch();
        if (sysMode === TORCH_MODE_ON) {
          this.suppressExternalSyncUntilMs = nowMsSafe() + externalSyncSuppressMs;
          const offRes = this.cameraSync.deactivateSystemTorch();
          if (offRes.ok) {
            /* sync_off drops power_owner cleanly while preserving shutoff_latched=1 in
             * dijun_ctrl_agent until flash < 70 C && chassis < 50 C (5 C hysteresis). */
            const syncOffRes = this.bridge.setTorch(0, 50, "sync_off");
            if (syncOffRes.ok && syncOffRes.shutoffLatched &&
                initThermDeciC <= -400 && syncOffRes.flashThermDeciC > -400) {
              initThermDeciC = syncOffRes.flashThermDeciC;
            }
          } else {
            this.logSyncIssue("QuickTile reopen shutoff deactivate failed err=" + offRes.error);
          }
          initLevel = 0;
          initMa = 0;
          initThermState = TORCH_THERM_STATE_SHUTOFF;
          initMaxLevel = 0;
        } else {
          const probe = this.bridge.setTorch(0, 50, "probe");
          initLevel = 0;
          initMa = 0;
          if (probe.ok && probe.thermalState !== TORCH_THERM_STATE_SHUTOFF &&
              !probe.shutoffLatched && probe.maxLevel > 0) {
            this.bridge.setTorch(0, 50, "sync_off");
            initThermState = TORCH_THERM_STATE_NORMAL;
            initMaxLevel = clampTorchLevel(probe.maxLevel);
            initThermDeciC = probe.flashThermDeciC;
          } else {
            initThermState = TORCH_THERM_STATE_SHUTOFF;
            initMaxLevel = 0;
            if (probe.ok && probe.flashThermDeciC > -400) {
              initThermDeciC = probe.flashThermDeciC;
            }
          }
        }
      } else if (sysMode === TORCH_MODE_OFF) {
        this.systemTorchActive = false;
        this.expectedSystemActive = false;
        stopSystemTorchShutoffWatch();
        if (initLevel > 0) {
          this.bridge.setTorch(0, 50, "sync_off");
          initLevel = 0;
          initMa = 0;
          initThermState = TORCH_THERM_STATE_NORMAL;
          initMaxLevel = TORCH_MAX_LEVEL;
        }
        if (bgShutoffNotice) {
          initLevel = 0;
          initMa = 0;
          initThermState = TORCH_THERM_STATE_SHUTOFF;
          initMaxLevel = 0;
          initThermDeciC = bgShutoffNotice.flashThermDeciC;
        }
      } else if (sysMode === TORCH_MODE_ON) {
        this.systemTorchActive = true;
        this.expectedSystemActive = true;
        const hadPersistedOnReopen = this.hasPersistedRememberedLevel;
        let reopenSyncMode: TorchSyncMode = "system";
        if (initLevel <= 0) {
          /* P1-13: Dispatch atomic system_restore so dijun_ctrl_agent restores persisted
           * remembered brightness (or safe 128) without overwriting torch_state.conf. */
          initLevel = hadPersistedOnReopen ? this.lastNonZeroLevel : DEFAULT_RESTORE_LEVEL;
          reopenSyncMode = "system_restore";
        }
        const syncRes = this.bridge.setTorch(initLevel, initDualCct ? initCct : 50, reopenSyncMode);
        if (syncRes.ok) {
          initLevel = clampTorchLevel(syncRes.level);
          initCct = syncRes.dualCctVerified ? syncRes.cct : 50;
          initMa = syncRes.effMa;
          initDualCct = syncRes.dualCctVerified;
          initThermState = syncRes.thermalState;
          initMaxLevel = clampTorchLevel(syncRes.maxLevel);
          initThermDeciC = syncRes.flashThermDeciC;
          if (initThermState === TORCH_THERM_STATE_SHUTOFF || syncRes.shutoffLatched || syncRes.effMa === 0) {
            this.suppressExternalSyncUntilMs = nowMsSafe() + externalSyncSuppressMs;
            this.expectedSystemActive = false;
            const offRes = this.cameraSync.deactivateSystemTorch();
            if (offRes.ok) {
              this.bridge.setTorch(0, 50, "sync_off");
            }
            this.systemTorchActive = false;
            stopSystemTorchShutoffWatch();
            initLevel = 0;
            initMa = 0;
            initMaxLevel = 0;
            initThermState = TORCH_THERM_STATE_SHUTOFF;
          } else if (initLevel > 0 && hadPersistedOnReopen) {
            this.lastNonZeroLevel = initLevel;
            this.hasPersistedRememberedLevel = true;
          }
          if (initDualCct) {
            this.lastNonZeroCct = clampTorchCct(initCct);
          } else {
            this.lastNonZeroCct = 50;
          }
        }
      }
    } else {
      this.logSyncIssue("QuickTile camera sync unavailable reason=" + (this.cameraSync.getLastError() || "unknown"));
      if (wasShutoff) {
        const probe = this.bridge.setTorch(0, 50, "probe");
        initLevel = 0;
        initMa = 0;
        if (probe.ok && probe.thermalState !== TORCH_THERM_STATE_SHUTOFF &&
            !probe.shutoffLatched && probe.maxLevel > 0) {
          this.bridge.setTorch(0, 50, "sync_off");
          initThermState = TORCH_THERM_STATE_NORMAL;
          initMaxLevel = clampTorchLevel(probe.maxLevel);
          initThermDeciC = probe.flashThermDeciC;
        } else {
          initThermState = TORCH_THERM_STATE_SHUTOFF;
          initMaxLevel = 0;
          if (probe.ok && probe.flashThermDeciC > -400) {
            initThermDeciC = probe.flashThermDeciC;
          }
        }
      } else if (bgShutoffNotice && initLevel <= 0) {
        initThermState = TORCH_THERM_STATE_SHUTOFF;
        initMaxLevel = 0;
        initThermDeciC = bgShutoffNotice.flashThermDeciC;
      }
    }

    if (initLevel <= 0 && initThermState !== TORCH_THERM_STATE_SHUTOFF) {
      initThermState = TORCH_THERM_STATE_NORMAL;
      initMaxLevel = TORCH_MAX_LEVEL;
    }
    const initDisplayLevel = clampDisplayLevel(initLevel, initMaxLevel);
    if (initDisplayLevel > 0) {
      this.lastNonZeroLevel = initDisplayLevel;
    }
    this.__safeTopVp = this.mkObs(this.floatingTileMode ? 0 : getSafeTopVp());
    this.__safeBottomVp = this.mkObs(this.floatingTileMode ? 0 : getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(this.floatingTileMode ? 0 : getSafeLeftVp());
    this.__safeRightVp = this.mkObs(this.floatingTileMode ? 0 : getSafeRightVp());
    this.__darkMode = this.mkObs(getDarkMode());
    this.__torchLevel = this.mkObs(initDisplayLevel);
    this.__visualLevel = this.mkObs(initDisplayLevel);
    this.__torchMaxLevel = this.mkObs(initMaxLevel);
    this.__torchCct = this.mkObs(initCct);
    this.__torchMa = this.mkObs(initMa);
    this.__torchDualCctVerified = this.mkObs(initDualCct);
    this.__torchThermalState = this.mkObs(initThermState);
    this.__torchFlashThermDeciC = this.mkObs(initThermDeciC);
    this.__statusNote = this.mkObs(
      buildIdleStatusNote(initDisplayLevel, initThermState, this.floatingTileMode, initMaxLevel, initThermDeciC)
    );
    this.__statusIsError = this.mkObs(false);
    this.__controlSyncRev = this.mkObs(0);

    if (this.cameraSync.isAvailable()) {
      this.cameraSync.subscribeTorchStatus((ev: SystemTorchStatus) => {
        this.handleExternalTorchStatus(ev);
      });
      if (this.systemTorchActive && initDisplayLevel > 0) {
        this.ensureShutoffWatcherActive();
      }
    }

    if (!this.floatingTileMode) {
      this.safeAreaListener = (topVp: number, botVp: number, leftVp: number, rightVp: number) => {
        if (!this.disposed) {
          this.__safeTopVp.set(topVp);
          this.__safeBottomVp.set(botVp);
          this.__safeLeftVp.set(leftVp);
          this.__safeRightVp.set(rightVp);
        }
      };
      addSafeAreaListener(this.safeAreaListener);
    }
    this.darkModeListener = (dark: boolean) => {
      if (!this.disposed) {
        this.__darkMode.set(dark);
      }
    };
    addDarkModeListener(this.darkModeListener);

    this.setInitiallyProvidedValue(params);
    this.finalizeConstruction();
  }

  private mkObs(v: any): any {
    const p = new ObservedPropertySimplePU(v, this, "");
    this.obsList.push(p);
    return p;
  }

  setInitiallyProvidedValue(_params: any): void {}
  updateStateVars(_params: any): void {}

  purgeVariableDependenciesOnElmtId(rmElmtId: number): void {
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].purgeDependencyOnElmtId(rmElmtId);
    }
  }

  private logSyncIssue(msg: string): void {
    try {
      if (hilog && typeof hilog.warn === "function") {
        hilog.warn(0xD148, "DeviceServices", "%{public}s", msg);
      }
    } catch (_eLog) {
    }
  }

  private ensureShutoffWatcherActive(): void {
    if (!this.cameraSync.isAvailable() || !this.systemTorchActive) return;
    const bridgeRef = this.bridge;
    startSystemTorchShutoffWatch(
      this.cameraSync,
      () => bridgeRef.loadState(),
      () => {
        /* Reconcile power_owner=none; dijun_ctrl_agent preserves shutoff_latched=1 while hot. */
        bridgeRef.setTorch(0, 50, "sync_off");
      },
      (snap: TorchShutoffPollSnapshot) => {
        if (this.disposed) return;
        this.systemTorchActive = false;
        this.expectedSystemActive = false;
        this.pillarDragging = false;
        const decC = (typeof snap.torchFlashThermDeciC === "number" && Number.isFinite(snap.torchFlashThermDeciC))
          ? Math.round(snap.torchFlashThermDeciC)
          : -9999;
        this.__torchLevel.set(0);
        this.__visualLevel.set(0);
        this.__torchMa.set(0);
        this.__torchMaxLevel.set(0);
        this.__torchThermalState.set(TORCH_THERM_STATE_SHUTOFF);
        this.__torchFlashThermDeciC.set(decC);
        this.__statusIsError.set(false);
        this.__statusNote.set(
          buildIdleStatusNote(0, TORCH_THERM_STATE_SHUTOFF, this.floatingTileMode, 0, decC)
        );
      }
    );
  }

  private clearSyncDebounceTimers(): void {
    if (this.unavailableTimer !== undefined) {
      try { clearTimeout(this.unavailableTimer); } catch (_e1) {}
      this.unavailableTimer = undefined;
    }
    if (this.pendingSettleReconcileTimer !== undefined) {
      try { clearTimeout(this.pendingSettleReconcileTimer); } catch (_e2) {}
      this.pendingSettleReconcileTimer = undefined;
    }
  }

  private handOffTorchListenerOnClose(): void {
    if (!this.cameraSync.isAvailable()) {
      this.cameraSync.unsubscribe();
      return;
    }
    const bgBridge = this.bridge;
    const bgSync = this.cameraSync;
    const started = startBackgroundTorchClickRestore(
      bgSync,
      this.systemTorchActive,
      (_ratio: number) => {
        /* P1-13: Control Center single-click OFF -> ON(1.0) while QuickTile is closed.
         * Dispatch system_restore to dijun_ctrl_agent; thermal shutoff takes priority. */
        const restoreCct = this.__torchDualCctVerified.get() ? clampTorchCct(this.lastNonZeroCct) : 50;
        const r = bgBridge.setTorch(TORCH_MAX_LEVEL, restoreCct, "system_restore");
        if (r.ok && (r.thermalState === TORCH_THERM_STATE_SHUTOFF || r.shutoffLatched || r.effMa === 0)) {
          notifyBackgroundTorchPanelState(false, externalSyncSuppressMs, false);
          const offR = bgSync.deactivateSystemTorch();
          if (offR.ok) {
            bgBridge.setTorch(0, 50, "sync_off");
          }
        }
      },
      (wasActive: boolean) => {
        if (wasActive) {
          bgBridge.setTorch(0, 50, "sync_off");
        }
      }
    );
    if (!started) {
      this.cameraSync.unsubscribe();
    }
  }

  aboutToDisappear(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.clearSyncDebounceTimers();
    this.handOffTorchListenerOnClose();
    if (this.systemTorchActive) {
      detachSystemTorchShutoffUiCallback();
    } else {
      stopSystemTorchShutoffWatch();
    }
    removeSafeAreaListener(this.safeAreaListener);
    removeDarkModeListener(this.darkModeListener);
  }

  aboutToBeDeleted(): void {
    const alreadyDisposed = this.disposed;
    this.disposed = true;
    this.clearSyncDebounceTimers();
    if (!alreadyDisposed) {
      this.handOffTorchListenerOnClose();
    }
    if (this.systemTorchActive) {
      detachSystemTorchShutoffUiCallback();
    } else {
      stopSystemTorchShutoffWatch();
    }
    removeSafeAreaListener(this.safeAreaListener);
    removeDarkModeListener(this.darkModeListener);
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    SubscriberManager.Get().delete(this.id__());
    this.aboutToBeDeletedInternal();
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  isCctSliderVisible(): boolean {
    return Boolean(this.__torchDualCctVerified.get());
  }

  isFloatingTileMode(): boolean {
    return this.floatingTileMode;
  }

  getHapticTickCount(): number {
    return this.hapticTickCount;
  }

  getFailNoticeCount(): number {
    return this.failNoticeCount;
  }

  getVisualLevel(): number {
    return clampTorchLevel(this.__visualLevel.get());
  }

  getMaxAllowedLevel(): number {
    return clampTorchLevel(this.__torchMaxLevel.get());
  }

  getThermalState(): number {
    return Number(this.__torchThermalState.get() || 0);
  }

  isSystemTorchSynced(): boolean {
    return this.systemTorchActive;
  }

  isPillarDragging(): boolean {
    return this.pillarDragging;
  }

  getStatusNote(): string {
    return String(this.__statusNote.get() || "");
  }

  getRememberedLevel(): number {
    return clampTorchLevel(this.lastNonZeroLevel);
  }

  getRememberedCct(): number {
    return this.__torchDualCctVerified.get() ? clampTorchCct(this.lastNonZeroCct) : 50;
  }

  private getActiveCct(): number {
    return this.__torchDualCctVerified.get() ? clampTorchCct(this.lastNonZeroCct) : 50;
  }

  private commitExternalTorchOff(cameraPreempted: boolean): void {
    if (this.disposed) return;
    const wasLit = clampTorchLevel(this.__torchLevel.get()) > 0 || this.systemTorchActive;
    this.systemTorchActive = false;
    this.expectedSystemActive = false;
    this.pillarDragging = false;
    stopSystemTorchShutoffWatch();
    let syncShutoff = false;
    let syncThermDeciC = Number(this.__torchFlashThermDeciC.get() || -9999);
    if (cameraPreempted || wasLit) {
      const syncRes = this.bridge.setTorch(0, 50, "sync_off");
      if (syncRes.ok && (syncRes.shutoffLatched || syncRes.thermalState === TORCH_THERM_STATE_SHUTOFF)) {
        syncShutoff = true;
        if (syncRes.flashThermDeciC > -400) {
          syncThermDeciC = syncRes.flashThermDeciC;
        }
      }
    }
    this.__torchLevel.set(0);
    this.__visualLevel.set(0);
    this.__torchMa.set(0);
    if (syncShutoff) {
      this.__torchMaxLevel.set(0);
      this.__torchThermalState.set(TORCH_THERM_STATE_SHUTOFF);
      this.__torchFlashThermDeciC.set(syncThermDeciC);
      this.__statusIsError.set(false);
      this.__statusNote.set(
        buildIdleStatusNote(0, TORCH_THERM_STATE_SHUTOFF, this.floatingTileMode, 0, syncThermDeciC)
      );
      return;
    }
    this.__torchMaxLevel.set(TORCH_MAX_LEVEL);
    this.__torchThermalState.set(TORCH_THERM_STATE_NORMAL);
    if (cameraPreempted) {
      this.__statusIsError.set(true);
      this.__statusNote.set("补光灯正被相机占用");
    } else {
      this.__statusIsError.set(false);
      this.__statusNote.set(buildIdleStatusNote(0, TORCH_THERM_STATE_NORMAL, this.floatingTileMode));
    }
  }

  private adoptExternalTorchOn(torchRatio: number): void {
    if (this.disposed) return;
    this.systemTorchActive = true;
    this.expectedSystemActive = true;
    if (clampTorchLevel(this.__torchLevel.get()) <= 0 && !this.pillarDragging) {
      const opaqueClick = isOpaqueSystemClickOnLevel(torchRatio);
      let rememberedForRestore = this.hasPersistedRememberedLevel ? this.lastNonZeroLevel : 0;
      if (opaqueClick && rememberedForRestore <= 0) {
        const fresh = this.bridge.loadState();
        if (fresh.torchRememberedLevel > 0) {
          this.lastNonZeroLevel = clampTorchLevel(fresh.torchRememberedLevel);
          this.hasPersistedRememberedLevel = true;
          rememberedForRestore = this.lastNonZeroLevel;
        }
      }
      const hadRealRemembered = (rememberedForRestore > 0);
      const targetLvl = resolveExternalTorchTargetLevel(
        torchRatio,
        rememberedForRestore,
        this.lastNonZeroLevel > 0 ? this.lastNonZeroLevel : DEFAULT_RESTORE_LEVEL
      );
      const verified = Boolean(this.__torchDualCctVerified.get());
      const c = verified ? clampTorchCct(this.lastNonZeroCct) : 50;
      const res = this.bridge.setTorch(
        opaqueClick ? TORCH_MAX_LEVEL : targetLvl,
        c,
        opaqueClick ? "system_restore" : "system"
      );
      if (res.ok) {
        const isShutoff = (res.thermalState === TORCH_THERM_STATE_SHUTOFF || res.shutoffLatched || res.effMa === 0);
        if (isShutoff) {
          this.suppressExternalSyncUntilMs = nowMsSafe() + externalSyncSuppressMs;
          this.expectedSystemActive = false;
          const offRes = this.cameraSync.deactivateSystemTorch();
          if (offRes.ok) {
            this.bridge.setTorch(0, 50, "sync_off");
          }
          this.systemTorchActive = false;
          stopSystemTorchShutoffWatch();
        } else {
          this.ensureShutoffWatcherActive();
        }
        const effMax = isShutoff ? 0 : clampTorchLevel(res.maxLevel);
        const shown = isShutoff ? 0 : clampDisplayLevel(res.level, effMax);
        if (shown > 0 && (hadRealRemembered || !isOpaqueSystemClickOnLevel(torchRatio))) {
          this.lastNonZeroLevel = shown;
          this.hasPersistedRememberedLevel = true;
        }
        if (res.dualCctVerified && shown > 0) {
          this.lastNonZeroCct = clampTorchCct(res.cct);
        }
        this.__torchCct.set(res.dualCctVerified ? clampTorchCct(this.lastNonZeroCct) : 50);
        this.__torchLevel.set(shown);
        this.__visualLevel.set(shown);
        this.__torchMaxLevel.set(effMax);
        this.__torchMa.set(isShutoff ? 0 : res.effMa);
        this.__torchThermalState.set(isShutoff ? TORCH_THERM_STATE_SHUTOFF : res.thermalState);
        this.__torchFlashThermDeciC.set(res.flashThermDeciC);
        this.__statusIsError.set(false);
        this.__statusNote.set(
          buildIdleStatusNote(
            shown,
            isShutoff ? TORCH_THERM_STATE_SHUTOFF : res.thermalState,
            this.floatingTileMode,
            effMax,
            res.flashThermDeciC
          )
        );
      }
    }
  }

  private handleExternalTorchStatus(ev: SystemTorchStatus): void {
    if (this.disposed || !ev) return;
    /* Serialize strictly against self-initiated applyTorch() IPC so synchronous
     * camera_service callbacks NEVER re-enter or roll back an in-flight transition. */
    if (this.torchOpInFlight) return;
    const now = nowMsSafe();
    if (!ev.isTorchAvailable) {
      /* Debounce transient xrisp-rproc recovery unavailable glitches (12ms..800ms):
       * NEVER immediately call sync_off or blank UI until unavailability persists. */
      if (this.unavailableTimer === undefined) {
        const delay = unavailableDebounceMs;
        if (delay <= 0) {
          this.commitExternalTorchOff(true);
        } else {
          this.unavailableTimer = setTimeout(() => {
            this.unavailableTimer = undefined;
            if (this.disposed || this.torchOpInFlight) return;
            this.commitExternalTorchOff(true);
          }, delay);
        }
      }
      return;
    }

    if (this.unavailableTimer !== undefined) {
      try { clearTimeout(this.unavailableTimer); } catch (_eClr) {}
      this.unavailableTimer = undefined;
    }

    if (now < this.suppressExternalSyncUntilMs) {
      if (ev.isTorchActive === this.expectedSystemActive) {
        if (this.pendingSettleReconcileTimer !== undefined) {
          try { clearTimeout(this.pendingSettleReconcileTimer); } catch (_eClr2) {}
          this.pendingSettleReconcileTimer = undefined;
        }
        return;
      }
      /* Conflicting broadcast inside self-initiated 900ms settle window (either a transient
       * false-OFF bounce after self-ON, OR a real external re-ON right after self-OFF).
       * Never drop silently: schedule deferred getTorchMode() reconciliation at window end. */
      if (ev.isTorchActive) {
        this.pendingReconcileTorchRatio = ev.torchLevel;
      }
      if (this.pendingSettleReconcileTimer === undefined) {
        const waitMs = Math.max(offConfirmDelayMs, this.suppressExternalSyncUntilMs - now);
        this.pendingSettleReconcileTimer = setTimeout(() => {
          this.pendingSettleReconcileTimer = undefined;
          if (this.disposed || this.torchOpInFlight) return;
          const liveMode = this.cameraSync.getTorchMode();
          if (liveMode === TORCH_MODE_OFF && this.expectedSystemActive) {
            this.commitExternalTorchOff(false);
          } else if (liveMode === TORCH_MODE_ON && !this.expectedSystemActive) {
            this.adoptExternalTorchOn(this.pendingReconcileTorchRatio);
          }
        }, waitMs);
      }
      return;
    }

    if (this.pendingSettleReconcileTimer !== undefined) {
      try { clearTimeout(this.pendingSettleReconcileTimer); } catch (_eClr3) {}
      this.pendingSettleReconcileTimer = undefined;
    }

    if (!ev.isTorchActive) {
      this.commitExternalTorchOff(false);
      return;
    }
    this.adoptExternalTorchOn(ev.torchLevel);
  }

  closePanel(): void {
    try {
      const stackLen = Number(router.getLength ? router.getLength() : 0);
      if (stackLen > 1) {
        router.back();
        return;
      }
    } catch (_e) {
    }
    requestPanelClose(this, this.boundHostSessionToken, this.startedHostEmbedded);
  }

  toggleTorch(): boolean {
    const cur = clampTorchLevel(this.__torchLevel.get());
    const cct = this.getActiveCct();
    if (cur > 0) {
      this.lastNonZeroLevel = cur;
      return this.applyTorch(0, cct);
    }
    const target = clampTorchLevel(this.lastNonZeroLevel > 0 ? this.lastNonZeroLevel : DEFAULT_RESTORE_LEVEL);
    return this.applyTorch(target, cct);
  }

  private emitHapticDetent(): void {
    this.hapticTickCount += 1;
    try {
      if (vibrator && typeof vibrator.startVibration === "function") {
        vibrator.startVibration(
          { type: "preset", effectId: "haptic.clock.timer", count: 1 },
          { usage: "touch" }
        );
      }
    } catch (_e) {
    }
  }

  applyTorch(nextLevel: number, nextCct: number): boolean {
    const l = clampTorchLevel(nextLevel);
    const c = clampTorchCct(nextCct);
    if (this.torchOpInFlight) {
      this.pendingTorchOp = { level: l, cct: c };
      return true;
    }
    this.torchOpInFlight = true;
    this.pendingTorchOp = undefined;
    let curL = l;
    let curC = c;
    let lastOk = false;
    try {
      for (let pass = 0; pass < 4; ++pass) {
        this.clearSyncDebounceTimers();
        lastOk = this.applyTorchOnce(curL, curC);
        const queued = this.pendingTorchOp;
        this.pendingTorchOp = undefined;
        if (!queued || (queued.level === curL && queued.cct === curC)) {
          break;
        }
        curL = queued.level;
        curC = queued.cct;
      }
    } finally {
      this.torchOpInFlight = false;
      this.pendingTorchOp = undefined;
    }
    return lastOk;
  }

  private applyTorchOnce(nextLevel: number, nextCct: number): boolean {
    const prevLevel = clampTorchLevel(this.__torchLevel.get());
    const l = clampTorchLevel(nextLevel);
    const verified = Boolean(this.__torchDualCctVerified.get());
    const c = verified ? clampTorchCct(nextCct) : 50;
    const hasSysSync = this.cameraSync.isAvailable();
    let activatedSystemHere = false;
    let syncMode: TorchSyncMode = "agent";
    let res: any;

    if (l > 0) {
      if (hasSysSync) {
        if (!this.systemTorchActive) {
          /* P1-3(1): Read-only thermal & camera-contention probe STRICTLY BEFORE
           * activateSystemTorch so >=75C SHUTOFF never flashes and low/derated starts
           * pass the thermally-clamped level to camera_service. */
          const probe = this.bridge.setTorch(l, c, "probe");
          if (!probe.ok) {
            this.reportTorchFailure(prevLevel, verified, Number(probe.code || -1), String(probe.error || ""), l);
            return false;
          }
          if (probe.thermalState === TORCH_THERM_STATE_SHUTOFF || probe.effMa === 0) {
            stopSystemTorchShutoffWatch();
            this.systemTorchActive = false;
            this.expectedSystemActive = false;
            this.lastFailNoticeMs = 0;
            this.lastFailNoticeText = "";
            this.__torchLevel.set(0);
            this.__visualLevel.set(0);
            this.__torchMaxLevel.set(0);
            this.__torchMa.set(0);
            this.__torchThermalState.set(TORCH_THERM_STATE_SHUTOFF);
            this.__torchFlashThermDeciC.set(probe.flashThermDeciC);
            this.__statusIsError.set(false);
            this.__statusNote.set(
              buildIdleStatusNote(0, TORCH_THERM_STATE_SHUTOFF, this.floatingTileMode, 0, probe.flashThermDeciC)
            );
            return true;
          }
          const startLevel = clampDisplayLevel(l, probe.maxLevel > 0 ? probe.maxLevel : TORCH_MAX_LEVEL);
          this.suppressExternalSyncUntilMs = nowMsSafe() + externalSyncSuppressMs;
          this.expectedSystemActive = true;
          const sysRes = this.cameraSync.activateSystemTorch(startLevel > 0 ? startLevel : l);
          if (sysRes.ok) {
            this.systemTorchActive = true;
            activatedSystemHere = true;
            syncMode = "system";
          } else if (sysRes.cameraBusy) {
            this.expectedSystemActive = false;
            this.reportTorchFailure(prevLevel, verified, -16, "camera_active", l);
            return false;
          } else {
            this.expectedSystemActive = false;
            this.logSyncIssue("QuickTile activateSystemTorch fallback err=" + sysRes.error);
            syncMode = "agent";
          }
        } else {
          syncMode = "system";
        }
      }
      res = this.bridge.setTorch(l, c, syncMode);
      if (syncMode === "system") {
        notifyBackgroundTorchPanelState(l > 0, externalSyncSuppressMs, this.pillarDragging);
      } else if (syncMode === "sync_off" || syncMode === "force_off") {
        notifyBackgroundTorchPanelState(false, externalSyncSuppressMs, false);
      }
    } else if (hasSysSync && this.systemTorchActive) {
      /* P1-3(2): Deactivate system channel FIRST. On success issue state-only sync_off;
       * on failure log error and issue force_off so agent unconditionally writes LED=0 + power=0
       * (zero dead fallback code, zero power_cnt leak). */
      stopSystemTorchShutoffWatch();
      this.suppressExternalSyncUntilMs = nowMsSafe() + externalSyncSuppressMs;
      this.expectedSystemActive = false;
      const offRes = this.cameraSync.deactivateSystemTorch();
      this.systemTorchActive = false;
      if (offRes.ok) {
        syncMode = "sync_off";
        res = this.bridge.setTorch(0, c, "sync_off");
      } else {
        this.logSyncIssue("QuickTile deactivateSystemTorch failed, invoking force_off err=" + offRes.error);
        syncMode = "force_off";
        res = this.bridge.setTorch(0, c, "force_off");
      }
    } else {
      stopSystemTorchShutoffWatch();
      res = this.bridge.setTorch(0, c, "agent");
    }

    if (res.ok) {
      const isShutoff = (res.thermalState === TORCH_THERM_STATE_SHUTOFF || res.shutoffLatched || (l > 0 && res.effMa === 0));
      if (isShutoff && hasSysSync && this.systemTorchActive) {
        stopSystemTorchShutoffWatch();
        this.suppressExternalSyncUntilMs = nowMsSafe() + externalSyncSuppressMs;
        this.expectedSystemActive = false;
        const offRes = this.cameraSync.deactivateSystemTorch();
        if (offRes.ok) {
          /* Reconcile power_owner=none; dijun_ctrl_agent keeps shutoff_latched=1 while hot. */
          this.bridge.setTorch(0, c, "sync_off");
        }
        this.systemTorchActive = false;
      }
      const nextMaxLevel = (l === 0 && !isShutoff) ? TORCH_MAX_LEVEL : (isShutoff ? 0 : clampTorchLevel(res.maxLevel));
      const nextThermState = (l === 0 && !isShutoff) ? TORCH_THERM_STATE_NORMAL : (isShutoff ? TORCH_THERM_STATE_SHUTOFF : res.thermalState);
      const committedLevel = isShutoff ? 0 : clampDisplayLevel(res.level, nextMaxLevel);
      if (committedLevel > 0 && this.systemTorchActive) {
        this.ensureShutoffWatcherActive();
      } else if (committedLevel <= 0) {
        stopSystemTorchShutoffWatch();
      }
      /* Trigger linear detent ONLY after hardware confirms a real boundary crossing */
      if (shouldTriggerHapticDetent(prevLevel, committedLevel)) {
        this.emitHapticDetent();
      }
      if (committedLevel > 0) {
        this.lastNonZeroLevel = committedLevel;
        this.hasPersistedRememberedLevel = true;
        if (res.dualCctVerified) {
          this.lastNonZeroCct = clampTorchCct(res.cct);
        }
      }
      this.lastFailNoticeMs = 0;
      this.lastFailNoticeText = "";
      this.__torchLevel.set(committedLevel);
      this.__visualLevel.set(committedLevel);
      this.__torchMaxLevel.set(nextMaxLevel);
      this.__torchCct.set(res.dualCctVerified ? clampTorchCct(this.lastNonZeroCct) : 50);
      this.__torchMa.set(res.effMa);
      this.__torchDualCctVerified.set(res.dualCctVerified);
      this.__torchThermalState.set(nextThermState);
      this.__torchFlashThermDeciC.set(res.flashThermDeciC);
      this.__statusIsError.set(false);
      this.__statusNote.set(
        buildIdleStatusNote(committedLevel, nextThermState, this.floatingTileMode, nextMaxLevel, res.flashThermDeciC)
      );
      return true;
    }

    if (activatedSystemHere && hasSysSync) {
      stopSystemTorchShutoffWatch();
      this.suppressExternalSyncUntilMs = nowMsSafe() + externalSyncSuppressMs;
      this.expectedSystemActive = false;
      const rbOff = this.cameraSync.deactivateSystemTorch();
      this.systemTorchActive = false;
      if (!rbOff.ok) {
        this.logSyncIssue("QuickTile rollback deactivate failed, invoking force_off err=" + rbOff.error);
        this.bridge.setTorch(0, c, "force_off");
      }
    } else if (syncMode === "system" && (res.code === -22 || res.code === -5)) {
      stopSystemTorchShutoffWatch();
      this.systemTorchActive = false;
      this.expectedSystemActive = false;
    }

    this.reportTorchFailure(prevLevel, verified, Number(res.code || -1), String(res.error || ""), l);
    return false;
  }

  private reportTorchFailure(prevLevel: number, verified: boolean, code: number, rawError: string, targetLevel: number): void {
    /* Raw technical error goes strictly to hilog; UI shows friendly Chinese copy only */
    try {
      if (hilog && typeof hilog.error === "function") {
        hilog.error(
          0xD148,
          "DeviceServices",
          "QuickTile setTorch failed code=%{public}d level=%{public}d err=%{public}s",
          code,
          targetLevel,
          rawError
        );
      }
    } catch (_eLog) {
    }

    /* Failure path: zero haptic jitter, snap liquid pillar back, throttle repeated UI notices */
    const plan = solveTorchChannels(prevLevel, this.__torchCct.get(), verified);
    this.__torchMa.set(Math.round(plan.effTotalMa));
    this.__visualLevel.set(prevLevel);
    this.__controlSyncRev.set(Number(this.__controlSyncRev.get() || 0) + 1);
    const friendly = sanitizeUserMessage(
      mapTorchErrorToUserMessage(code, rawError, targetLevel),
      "暂时无法调节亮度"
    );
    const now = nowMsSafe();
    if (this.lastFailNoticeMs > 0 && now < this.lastFailNoticeMs) {
      this.lastFailNoticeMs = 0;
    }
    const shouldUpdate = (friendly !== this.lastFailNoticeText) ||
      (this.lastFailNoticeMs === 0) ||
      (now - this.lastFailNoticeMs >= FAIL_NOTICE_THROTTLE_MS);
    if (shouldUpdate) {
      this.lastFailNoticeMs = now;
      this.lastFailNoticeText = friendly;
      this.failNoticeCount += 1;
      this.__statusIsError.set(true);
      this.__statusNote.set(friendly);
    }
  }

  handlePillarTouch(
    touchType: number,
    localYVp: number,
    pillarHeightVp: number = QUICK_TILE_COMPACT_LAYOUT.pillarHeightVp
  ): boolean {
    const downVal = resolveTouchTypeVal("down");
    const upVal = resolveTouchTypeVal("up");
    const moveVal = resolveTouchTypeVal("move");
    const cancelVal = resolveTouchTypeVal("cancel");

    if (touchType === cancelVal) {
      this.pillarDragging = false;
      this.lastCommittedMoveTarget = -1;
      this.__visualLevel.set(clampTorchLevel(this.__torchLevel.get()));
      return false;
    }

    const target = mapTouchYToTorchLevel(localYVp, pillarHeightVp);
    const previewMax = clampTorchLevel(this.__torchMaxLevel.get());
    const previewTarget = clampDisplayLevel(target, previewMax > 0 ? previewMax : TORCH_MAX_LEVEL);
    if (touchType === downVal) {
      this.pillarDragging = true;
      this.lastMoveCommitMs = nowMsSafe();
      this.lastCommittedMoveTarget = target;
      this.__visualLevel.set(previewTarget);
      return this.applyTorch(target, this.__torchCct.get());
    }

    if (touchType === moveVal) {
      if (!this.pillarDragging) return false;
      this.__visualLevel.set(previewTarget);
      const committed = clampTorchLevel(this.__torchLevel.get());
      const now = nowMsSafe();
      if (previewTarget === committed) {
        /* P1-4: Deduplicate on previewTarget under active thermal cap (e.g. maxLevel=128)
         * so 120Hz drags in the capped top zone never spam blocking IPC every frame; allow
         * at most a bounded 500ms re-probe in case temperature has cooled down. */
        if (target > previewTarget && previewMax < TORCH_MAX_LEVEL &&
            now - this.lastMoveCommitMs >= THERMAL_CAP_REPROBE_MS) {
          this.lastMoveCommitMs = now;
          this.lastCommittedMoveTarget = target;
          return this.applyTorch(target, this.__torchCct.get());
        }
        return true;
      }
      const atBottomTransition = (target === 0 && committed > 0);
      const atUncappedTopTransition = (previewTarget === TORCH_MAX_LEVEL &&
        committed < TORCH_MAX_LEVEL &&
        target !== this.lastCommittedMoveTarget);
      if (atBottomTransition || atUncappedTopTransition ||
          (Math.abs(previewTarget - committed) >= 2 && now - this.lastMoveCommitMs >= MOVE_COMMIT_THROTTLE_MS)) {
        this.lastMoveCommitMs = now;
        this.lastCommittedMoveTarget = target;
        return this.applyTorch(target, this.__torchCct.get());
      }
      return true;
    }

    if (touchType === upVal) {
      const wasDragging = this.pillarDragging;
      this.pillarDragging = false;
      this.lastCommittedMoveTarget = -1;
      if (!wasDragging) return false;
      const committed = clampTorchLevel(this.__torchLevel.get());
      const now = nowMsSafe();
      if (previewTarget === committed &&
          (target <= previewTarget || now - this.lastMoveCommitMs < THERMAL_CAP_REPROBE_MS)) {
        this.__visualLevel.set(committed);
        return true;
      }
      return this.applyTorch(target, this.__torchCct.get());
    }

    return false;
  }

  private handlePillarTouchEvent(ev: any, pillarHeightVp: number): void {
    if (!ev) return;
    try {
      if (typeof ev.stopPropagation === "function") {
        ev.stopPropagation();
      }
    } catch (_eStop) {
    }
    const evType = Number(ev.type);
    if (evType === resolveTouchTypeVal("cancel")) {
      this.handlePillarTouch(evType, Number.NaN, pillarHeightVp);
      return;
    }
    const tList = (ev.touches && ev.touches.length > 0)
      ? ev.touches
      : ((ev.changedTouches && ev.changedTouches.length > 0) ? ev.changedTouches : undefined);
    const localY = (tList && tList[0] && typeof tList[0].y === "number")
      ? tList[0].y
      : (typeof ev.y === "number" ? ev.y : Number.NaN);
    if (!Number.isFinite(localY)) return;
    this.handlePillarTouch(evType, localY, pillarHeightVp);
  }

  private renderToggleBadge(getDark: () => boolean, sizeVp: number, radiusVp: number, iconSizeVp: number): void {
    const circleR = Math.max(radiusVp, Math.floor(sizeVp / 2));
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const lvl = clampDisplayLevel(this.__visualLevel.get(), this.__torchMaxLevel.get());
      const isLit = lvl > 0;
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.width(sizeVp);
      Button.height(sizeVp);
      Button.padding(0);
      Button.backgroundColor(isLit ? th.torchBadgeOnBg : th.torchBadgeOffBg);
      /* Always pass explicit radius inside border() AND set borderRadius() after border()
       * so ArkUI .130 JsBorder never resets Button corners back to 0 (sharp square). */
      if (typeof Button.border === "function") {
        Button.border({
          width: 0.75,
          color: isLit ? th.torchBadgeOnBorder : th.torchBadgeOffBorder,
          radius: circleR
        });
      }
      Button.borderRadius(circleR);
      if (typeof Button.clip === "function") {
        Button.clip(true);
      }
      if (typeof Button.shadow === "function") {
        if (isLit) {
          Button.shadow({ radius: 18, color: th.torchGlowShadow, offsetX: 0, offsetY: 0 });
        } else {
          Button.shadow({ radius: 0, color: "#00000000", offsetX: 0, offsetY: 0 });
        }
      }
      if (typeof Button.accessibilityText === "function") {
        Button.accessibilityText(isLit ? "关闭手电筒" : "开启手电筒");
      }
      Button.onClick(() => {
        this.toggleTorch();
      });
    }, Button);
    renderSymbolIcon(
      this,
      getDark,
      SYS_SYMBOL.flashlight_on_fill,
      iconSizeVp,
      (th) => (clampDisplayLevel(this.__visualLevel.get(), this.__torchMaxLevel.get()) > 0
        ? th.torchBadgeOnFg
        : th.torchBadgeOffFg),
      1.0
    );
    Button.pop();
  }

  private renderLiquidLightPillar(getDark: () => boolean, isFloating: boolean): void {
    const l = QUICK_TILE_COMPACT_LAYOUT;
    const pillarW = isFloating ? l.pillarWidthVp : 118;
    const pillarH = isFloating ? l.pillarHeightVp : 240;
    const pillarR = isFloating ? l.pillarRadiusVp : 36;
    const tickSpacingWidth = Math.round(pillarW * 0.26);

    /* Wrapper holds outer soft glow shadow without clipping it */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const lvl = clampDisplayLevel(this.__visualLevel.get(), this.__torchMaxLevel.get());
      Column.create();
      Column.width(pillarW);
      Column.height(pillarH);
      Column.borderRadius(pillarR);
      Column.backgroundColor("#00000000");
      if (typeof Column.shadow === "function") {
        if (lvl > 0) {
          Column.shadow({ radius: 22, color: th.torchGlowShadow, offsetX: 0, offsetY: 2 });
        } else {
          Column.shadow({ radius: 0, color: "#00000000", offsetX: 0, offsetY: 0 });
        }
      }
    }, Column);

    /* Main frosted glass trough with bottom-anchored liquid fill */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Stack.create({ alignContent: resolveAlignmentBottom() });
      Stack.width(pillarW);
      Stack.height(pillarH);
      Stack.backgroundColor(th.torchGlassTrackBg);
      if (typeof Stack.border === "function") {
        Stack.border({ width: 1, color: th.torchGlassBorder, radius: pillarR });
      }
      Stack.borderRadius(pillarR);
      if (typeof Stack.clip === "function") {
        Stack.clip(true);
      }
      if (typeof Stack.accessibilityText === "function") {
        const lvl = clampDisplayLevel(this.__visualLevel.get(), this.__torchMaxLevel.get());
        Stack.accessibilityText(lvl > 0 ? ("手电筒亮度 " + String(brightnessPct(lvl)) + "%") : "手电筒已关闭，上滑开启");
      }
      if (typeof Stack.onTouch === "function") {
        Stack.onTouch((ev: any) => {
          this.handlePillarTouchEvent(ev, pillarH);
        });
      }
      Stack.onClick(() => {});
    }, Stack);

    /* Bottom-up warm-white to soft warm-gold liquid column */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const lvl = clampDisplayLevel(this.__visualLevel.get(), this.__torchMaxLevel.get());
      const fillH = computePillarFillHeightVp(lvl, pillarH);
      const topR = computePillarFillTopRadiusVp(fillH, pillarH, pillarR);
      Column.create();
      Column.width("100%");
      Column.height(fillH);
      if (lvl > 0) {
        if (typeof Column.linearGradient === "function") {
          Column.linearGradient({
            direction: resolveGradientTop(),
            colors: [
              [th.torchFillBottom, 0.0],
              [th.torchFillMid, 0.55],
              [th.torchFillTop, 1.0]
            ]
          });
        } else {
          Column.backgroundColor(th.torchFillTop);
        }
        Column.borderRadius({ topLeft: topR, topRight: topR, bottomLeft: 0, bottomRight: 0 });
      } else {
        Column.backgroundColor("#00000000");
        Column.borderRadius(0);
      }
      Column.justifyContent(FlexAlign.Start);
      Column.alignItems(HorizontalAlign.Center);
      if (typeof Column.hitTestBehavior === "function") {
        Column.hitTestBehavior(resolveHitTestNone());
      }
    }, Column);

    /* Arc-conforming meniscus highlight shimmer that narrows and gently fades out near 95%..100% */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const lvl = clampDisplayLevel(this.__visualLevel.get(), this.__torchMaxLevel.get());
      const ms = computePillarMeniscusSpec(lvl, pillarW, pillarH, pillarR);
      Column.create();
      Column.width(ms.visible ? ms.widthVp : 0);
      Column.height(ms.visible ? ms.heightVp : 0);
      Column.margin({ top: ms.visible ? ms.topMarginVp : 0 });
      Column.borderRadius(ms.visible ? (ms.heightVp / 2) : 0);
      Column.backgroundColor(ms.visible ? th.torchMeniscusHighlight : "#00000000");
      if (typeof Column.opacity === "function") {
        Column.opacity(ms.visible ? ms.opacity : 0);
      }
      if (typeof Column.hitTestBehavior === "function") {
        Column.hitTestBehavior(resolveHitTestNone());
      }
    }, Column);
    Column.pop();
    Column.pop();

    /* Subtle horizontal level tick marks (pure visual guide, never intercepts touch) */
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.justifyContent(FlexAlign.SpaceEvenly);
      Column.alignItems(HorizontalAlign.Center);
      if (typeof Column.hitTestBehavior === "function") {
        Column.hitTestBehavior(resolveHitTestNone());
      }
    }, Column);

    for (let ti = 0; ti < PILLAR_TICK_COUNT; ++ti) {
      const tickRatioFromBottom = (PILLAR_TICK_COUNT - ti) / (PILLAR_TICK_COUNT + 1);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const lvl = clampDisplayLevel(this.__visualLevel.get(), this.__torchMaxLevel.get());
        const litRatio = lvl / TORCH_MAX_LEVEL;
        const covered = litRatio >= tickRatioFromBottom;
        Column.create();
        Column.width(tickSpacingWidth);
        Column.height(1);
        Column.borderRadius(0.5);
        Column.backgroundColor(covered ? th.torchTickLitColor : th.torchTickColor);
        if (typeof Column.hitTestBehavior === "function") {
          Column.hitTestBehavior(resolveHitTestNone());
        }
      }, Column);
      Column.pop();
    }
    Column.pop();

    Stack.pop();
    Column.pop();
  }

  private renderCctCard(getDark: () => boolean, isFloating: boolean): void {
    const l = QUICK_TILE_COMPACT_LAYOUT;
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      if (isFloating) {
        Column.layoutWeight(1);
        Column.flexShrink(1);
        Column.height(l.pillarHeightVp);
        Column.padding({ left: 10, right: 10, top: 12, bottom: 12 });
        Column.justifyContent(FlexAlign.SpaceBetween);
      } else {
        Column.width("100%");
        Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      }
      Column.backgroundColor(th.torchGlassTrackBg);
      if (typeof Column.border === "function") {
        Column.border({ width: 1, color: th.torchGlassBorder, radius: CARD_RADIUS });
      }
      Column.borderRadius(CARD_RADIUS);
      Column.onClick(() => {});
    }, Column);

    if (isFloating) {
      this.observeComponentCreation2(() => {
        Column.create({ space: 2 });
        Column.width("100%");
        Column.alignItems(HorizontalAlign.Start);
      }, Column);

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("双色温调节");
        Text.width("100%");
        Text.fontSize(13);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.textPrimary);
        Text.maxLines(1);
        Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const c = clampTorchCct(this.__torchCct.get());
        const tag = c < 40 ? "偏暖" : (c > 60 ? "偏冷" : "中性");
        Text.create(tag + " (" + String(c) + "%)");
        Text.width("100%");
        Text.fontSize(12);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.accent);
        Text.maxLines(1);
        Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      }, Text);
      Text.pop();
      Column.pop();
    } else {
      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
        Row.justifyContent(FlexAlign.SpaceBetween);
        Row.alignItems(VerticalAlign.Center);
      }, Row);

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        Text.create("双色温调节");
        Text.layoutWeight(1);
        Text.flexShrink(1);
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(th.textPrimary);
        Text.maxLines(1);
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const c = clampTorchCct(this.__torchCct.get());
        const tag = c < 40 ? "偏暖" : (c > 60 ? "偏冷" : "中性");
        Text.create(tag + " (" + String(c) + "%)");
        Text.flexShrink(0);
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.accent);
        Text.maxLines(1);
      }, Text);
      Text.pop();
      Row.pop();
    }

    if (typeof Slider !== "undefined") {
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        this.__controlSyncRev.get();
        Slider.create({
          value: clampTorchCct(this.__torchCct.get()),
          min: 0,
          max: TORCH_MAX_CCT,
          step: 1,
          style: typeof SliderStyle !== "undefined" ? SliderStyle.InSet : 1,
          direction: (typeof Axis !== "undefined" && typeof Axis.Horizontal === "number") ? Axis.Horizontal : 1
        });
        Slider.width("100%");
        Slider.trackThickness(20);
        Slider.selectedColor(th.warmTint);
        Slider.trackColor(th.coolTint);
        if (typeof Slider.blockColor === "function") {
          Slider.blockColor(th.sliderBlock);
        }
        Slider.onChange((val: number) => {
          const rounded = Math.round(Number(val));
          if (!Number.isFinite(rounded)) return;
          if (!Boolean(this.__torchDualCctVerified.get())) return;
          const clamped = clampTorchCct(rounded);
          if (clamped === clampTorchCct(this.__torchCct.get())) return;
          if (clampTorchLevel(this.__torchLevel.get()) === 0) {
            this.lastNonZeroCct = clamped;
            this.__torchCct.set(clamped);
            const saveRes = this.bridge.setTorch(0, clamped, "agent");
            if (saveRes.ok && saveRes.dualCctVerified) {
              const effCct = clampTorchCct(saveRes.cct);
              this.lastNonZeroCct = effCct;
              this.__torchCct.set(effCct);
            }
            return;
          }
          this.applyTorch(this.__torchLevel.get(), clamped);
        });
      }, Slider);
      /* Leaf component in .130 SP10 ArkUI: intentionally NO Slider.pop() */
    }

    this.observeComponentCreation2(() => {
      Row.create({ space: isFloating ? 4 : 6 });
      Row.width("100%");
    }, Row);

    const cctPresets: Array<{ label: string; val: number }> = [
      { label: "暖光", val: 0 },
      { label: "中性", val: 50 },
      { label: "冷光", val: TORCH_MAX_CCT }
    ];
    for (let ci = 0; ci < cctPresets.length; ++ci) {
      const cp = cctPresets[ci];
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const active = clampTorchCct(this.__torchCct.get()) === cp.val;
        Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
        Button.layoutWeight(1);
        Button.flexShrink(1);
        Button.constraintSize({ minWidth: 0, minHeight: isFloating ? 28 : 32 });
        Button.padding({ left: 2, right: 2, top: 2, bottom: 2 });
        Button.backgroundColor(active ? th.pillSoftBg : th.surfaceBg);
        Button.borderRadius(INNER_RADIUS);
        Button.onClick(() => {
          if (!Boolean(this.__torchDualCctVerified.get())) return;
          const nextCct = clampTorchCct(cp.val);
          if (clampTorchLevel(this.__torchLevel.get()) === 0) {
            this.lastNonZeroCct = nextCct;
            this.__torchCct.set(nextCct);
            const saveRes = this.bridge.setTorch(0, nextCct, "agent");
            if (saveRes.ok && saveRes.dualCctVerified) {
              const effCct = clampTorchCct(saveRes.cct);
              this.lastNonZeroCct = effCct;
              this.__torchCct.set(effCct);
            }
            return;
          }
          this.applyTorch(this.__torchLevel.get(), nextCct);
        });
      }, Button);
      this.observeComponentCreation2(() => {
        const th = getThemePalette(getDark());
        const active = clampTorchCct(this.__torchCct.get()) === cp.val;
        Text.create(cp.label);
        Text.width("100%");
        Text.fontSize(12);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(active ? FontWeight.Medium : 400);
        Text.fontColor(active ? th.accent : th.textSecondary);
        Text.textAlign(TextAlign.Center);
        Text.maxLines(1);
      }, Text);
      Text.pop();
      Button.pop();
    }
    Row.pop();
    Column.pop();
  }

  private renderStatusLine(getDark: () => boolean, isFloating: boolean): void {
    const l = QUICK_TILE_COMPACT_LAYOUT;
    this.observeComponentCreation2(() => {
      Row.create();
      Row.width("100%");
      if (isFloating) {
        Row.height(l.statusHeightVp);
        Row.padding({ left: 8, right: 8, top: 0, bottom: 0 });
      } else {
        Row.constraintSize({ minHeight: 24 });
        Row.padding({ left: 16, right: 16, top: 4, bottom: 4 });
      }
      Row.backgroundColor("#00000000");
      Row.alignItems(VerticalAlign.Center);
      Row.justifyContent(FlexAlign.Center);
    }, Row);

    /* Subtle translucent dark glass capsule strictly when displaying error/thermal alerts,
     * preserving light/dark frosted glass contrast while remaining 100% transparent in idle. */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const isErr = Boolean(this.__statusIsError.get());
      const thermState = Number(this.__torchThermalState.get() || 0);
      const isHotDanger = (thermState === TORCH_THERM_STATE_CRIT_CLAMP || thermState === TORCH_THERM_STATE_SHUTOFF);
      const isWarmWarn = (thermState === TORCH_THERM_STATE_WARN_DERATE ||
        thermState === TORCH_THERM_STATE_SENSOR_UNAVAILABLE);
      const note = String(this.__statusNote.get() || "");
      const showPill = note.length > 0 && (isErr || isHotDanger || isWarmWarn);
      Row.create();
      if (showPill) {
        Row.padding({ left: 10, right: 10, top: isFloating ? 2 : 3, bottom: isFloating ? 2 : 3 });
        Row.backgroundColor((isErr || isHotDanger) ? th.torchStatusDangerPillBg : th.torchStatusWarnPillBg);
        if (typeof Row.border === "function") {
          Row.border({ width: 0.5, color: th.torchStatusPillBorder, radius: 11 });
        }
        Row.borderRadius(11);
        if (typeof Row.clip === "function") {
          Row.clip(true);
        }
      } else {
        Row.padding(0);
        Row.backgroundColor("#00000000");
        Row.borderRadius(0);
      }
      Row.alignItems(VerticalAlign.Center);
      Row.justifyContent(FlexAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const isErr = Boolean(this.__statusIsError.get());
      const thermState = Number(this.__torchThermalState.get() || 0);
      const isHotDanger = (thermState === TORCH_THERM_STATE_CRIT_CLAMP || thermState === TORCH_THERM_STATE_SHUTOFF);
      const isWarmWarn = (thermState === TORCH_THERM_STATE_WARN_DERATE ||
        thermState === TORCH_THERM_STATE_SENSOR_UNAVAILABLE);
      const note = String(this.__statusNote.get() || "");
      const showPill = note.length > 0 && (isErr || isHotDanger || isWarmWarn);
      Text.create(note);
      Text.fontSize(isFloating ? 11.5 : SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight((isErr || isHotDanger || isWarmWarn) ? FontWeight.Medium : 400);
      Text.fontColor(
        showPill
          ? ((isErr || isHotDanger) ? th.torchStatusDangerPillFg : th.torchStatusWarnPillFg)
          : th.textSecondary
      );
      Text.textAlign(TextAlign.Center);
      if (isFloating) {
        Text.maxLines(1);
        Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      } else {
        Text.wordBreak(wordBreakSafe());
      }
    }, Text);
    Text.pop();
    Row.pop();
    Row.pop();
  }

  private renderFloatingPanel(getDark: () => boolean): void {
    const l = QUICK_TILE_COMPACT_LAYOUT;
    /* Strictly transparent root: host SceneBoard SubPageLayout frosted glass shines straight through */
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor("#00000000");
      Column.justifyContent(FlexAlign.Center);
      Column.alignItems(HorizontalAlign.Center);
      Column.onClick(() => {
        this.closePanel();
      });
    }, Column);

    /* Compact centered content without Scroll wrapper, zero X close button, <= 398 vp portrait budget */
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.padding({
        left: l.padHVp,
        right: l.padHVp,
        top: l.padTopVp,
        bottom: l.padBottomVp
      });
      Column.backgroundColor("#00000000");
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    /* Top centered anchor: soft rounded flashlight badge + title + compact subtitle */
    this.renderToggleBadge(getDark, l.badgeSizeVp, l.badgeRadiusVp, 24);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("手电筒");
      Text.width("100%");
      Text.height(l.titleHeightVp);
      Text.margin({ top: l.headerGapVp });
      Text.fontSize(16);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const maxL = clampTorchLevel(this.__torchMaxLevel.get());
      const lvl = clampDisplayLevel(this.__visualLevel.get(), maxL);
      Text.create(buildCompactSubtitle(lvl, maxL));
      Text.width("100%");
      Text.height(l.subtitleHeightVp);
      Text.margin({ top: l.subtitleGapVp });
      Text.fontSize(13);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(lvl > 0 ? th.torchBadgeOnFg : th.textSecondary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();

    /* Liquid light pillar (side-by-side CCT card strictly when dualCctVerified === true) */
    this.observeComponentCreation2(() => {
      Row.create({ space: 12 });
      Row.width(this.__torchDualCctVerified.get() ? "100%" : l.pillarWidthVp);
      Row.height(l.pillarHeightVp);
      Row.margin({ top: l.anchorToPillarGapVp });
      Row.justifyContent(FlexAlign.Center);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.renderLiquidLightPillar(getDark, true);
    if (this.__torchDualCctVerified.get()) {
      this.renderCctCard(getDark, true);
    }
    Row.pop();

    /* Reserved slim status line: empty in idle state, friendly Chinese only on error/thermal warn */
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.margin({ top: l.pillarToStatusGapVp });
    }, Column);
    this.renderStatusLine(getDark, true);
    Column.pop();

    Column.pop();
    Column.pop();
  }

  initialRender(): void {
    const getDark = (): boolean => Boolean(this.__darkMode.get());
    if (this.floatingTileMode) {
      this.renderFloatingPanel(getDark);
      return;
    }

    /* Full-screen adaptive frosted backdrop; tapping blank area closes the panel */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor(th.overlayScrim);
      if (typeof Column.backdropBlur === "function") {
        Column.backdropBlur(36);
      }
      Column.onClick(() => {
        this.closePanel();
      });
    }, Column);

    this.observeComponentCreation2(() => {
      Scroll.create();
      Scroll.width("100%");
      Scroll.layoutWeight(1);
      Scroll.align(Alignment.TopStart);
      Scroll.clip(true);
      Scroll.scrollBar(BarState.Off);
      Scroll.edgeEffect(EdgeEffect.Spring);
    }, Scroll);

    this.observeComponentCreation2(() => {
      Column.create({ space: 20 });
      Column.width("100%");
      Column.constraintSize({ minHeight: "100%" });
      Column.padding({
        left: PAGE_PAD_H + this.__safeLeftVp.get(),
        right: PAGE_PAD_H + this.__safeRightVp.get(),
        top: this.__safeTopVp.get() + 28,
        bottom: this.__safeBottomVp.get() + 32
      });
      Column.justifyContent(FlexAlign.Center);
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    this.renderToggleBadge(getDark, 64, 32, 30);

    this.observeComponentCreation2(() => {
      Column.create({ space: 4 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("手电筒");
      Text.fontSize(20);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const maxL = clampTorchLevel(this.__torchMaxLevel.get());
      const lvl = clampDisplayLevel(this.__visualLevel.get(), maxL);
      Text.create(buildCompactSubtitle(lvl, maxL));
      Text.fontSize(15);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(lvl > 0 ? th.torchBadgeOnFg : th.textSecondary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Column.pop();

    this.renderLiquidLightPillar(getDark, false);

    if (this.__torchDualCctVerified.get()) {
      this.renderCctCard(getDark, false);
    }

    this.renderStatusLine(getDark, false);

    Column.pop();
    Scroll.pop();
    Column.pop();
  }
}

registerNamedRoute((localStorage?: any) => new QuickTile(
  undefined,
  {},
  (localStorage && typeof localStorage === "object") ? localStorage : readSharedHostLocalStorage()
), "", {
  bundleName: "org.paeoniaos.device.services",
  moduleName: "entry",
  pagePath: "pages/QuickTile",
  pageFullPath: "entry/src/main/ets/pages/QuickTile",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
