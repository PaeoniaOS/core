/* SPDX-License-Identifier: Apache-2.0
 * CameraTorchSync.ts - Bidirectional OHOS camera_service torch sync adapter for QuickTile.
 *
 * Bridges QuickTile 256-level dimming with SystemUI Ctrl.FlashlightController via
 * @ohos:multimedia.camera (camera_service -> CameraDaemon -> libdijun_torch_bridge.so):
 *   - Single power owner: CameraDaemon owns SGM37864 power_cnt (0 <-> 1) when synced,
 *     while dijun_ctrl_agent applies 256-level Weber-Fechner gamma & flash_therm protection
 *     under owner=system without touching xrisp_flash_power.
 *   - Bidirectional sync: panel ON/OFF updates Control Center tile & Live Capsule in real time;
 *     Control Center OFF immediately extinguishes LED and clears panel state (zero 18% ghost).
 *   - Graceful offline / headless fallback when @ohos:multimedia.camera or host context is absent.
 */
import camera from "@ohos:multimedia.camera";
import hilog from "@ohos:hilog";
import {
  TORCH_MAX_LEVEL,
  TORCH_THERM_STATE_SHUTOFF,
  clampTorchLevel,
  computeTorchGammaRatio,
  invertTorchGammaRatioToLevel
} from "./TorchMath";

const HILOG_DOMAIN = 0xD148;
const HILOG_TAG = "DeviceServices";

function logCameraSync(level: "warn" | "error", detail: string): void {
  try {
    if (hilog && typeof (hilog as any)[level] === "function") {
      (hilog as any)[level](HILOG_DOMAIN, HILOG_TAG, "CameraTorchSync %{public}s", detail);
    }
  } catch (_eLog) {
  }
}

function formatErrDetail(err: any): string {
  if (err === undefined || err === null) return "unknown_error";
  if (typeof err === "object") {
    const code = ("code" in err) ? String(err.code) : "";
    const msg = ("message" in err && err.message) ? String(err.message) : String(err);
    return code.length > 0 ? ("code=" + code + " " + msg) : msg;
  }
  return String(err);
}

export const TORCH_MODE_OFF = 0;
export const TORCH_MODE_ON = 1;
export const TORCH_MODE_AUTO = 2;

export interface SystemTorchStatus {
  isTorchAvailable: boolean;
  isTorchActive: boolean;
  torchLevel: number;
}

export interface CameraTorchProvider {
  getTorchMode(): number;
  setTorchMode(mode: number): void;
  setTorchModeOnWithLevel?(level: number): void;
  on?(event: string, cb: (err: any, status?: any) => void): void;
  off?(event: string, cb?: (err: any, status?: any) => void): void;
}

export interface SystemTorchOpResult {
  ok: boolean;
  cameraBusy: boolean;
  error: string;
}

type ProviderFactory = (ctx: any) => CameraTorchProvider | undefined;
let testProviderFactory: ProviderFactory | undefined = undefined;

export function setCameraTorchProviderFactoryForTest(factory: ProviderFactory | undefined): void {
  testProviderFactory = factory;
}

export function mapTorchLevelToSystemRatio(level0To255: number): number {
  return computeTorchGammaRatio(level0To255);
}

export interface TorchCctCapability {
  dualCctVerified: boolean;
  ledPolarity: number;
  hwMode: "dual_independent" | "dual_symmetric";
}

export function isOpaqueSystemClickOnLevel(torchLevel: number): boolean {
  return typeof torchLevel === "number" && Number.isFinite(torchLevel) && torchLevel >= 0.999;
}

/* Resolve target 0..255 level for external Control Center OFF->ON transitions.
 * SceneBoard handleOneClick invokes V1_0 SetFlashlight(true) without brightness and
 * camera_service reports placeholder level=1.0; always restore persisted remembered
 * brightness (or safe default 128) instead of spiking to 255 (100%). */
export function resolveExternalTorchTargetLevel(
  torchRatio: number,
  rememberedLevel: number,
  fallbackLevel: number = 128
): number {
  const safeFallback = (typeof fallbackLevel === "number" && Number.isFinite(fallbackLevel) && fallbackLevel > 0)
    ? clampTorchLevel(fallbackLevel)
    : 128;
  const safeRemembered = (typeof rememberedLevel === "number" && Number.isFinite(rememberedLevel) && rememberedLevel > 0)
    ? clampTorchLevel(rememberedLevel)
    : 0;
  if (isOpaqueSystemClickOnLevel(torchRatio)) {
    return safeRemembered > 0 ? safeRemembered : safeFallback;
  }
  return mapSystemRatioToTorchLevel(torchRatio, safeRemembered > 0 ? safeRemembered : safeFallback);
}

export function mapSystemRatioToTorchLevel(ratio: number, fallbackLevel: number = TORCH_MAX_LEVEL): number {
  return invertTorchGammaRatioToLevel(ratio, fallbackLevel);
}

export function isCameraBusyError(err: any): boolean {
  if (!err) return false;
  const code = Number((err && typeof err === "object" && "code" in err) ? err.code : 0);
  if (code === 7400102 || code === 7400201 || code === -16) {
    return true;
  }
  const msg = String((err && typeof err === "object" && err.message) ? err.message : err).toLowerCase();
  return msg.indexOf("busy") >= 0 ||
    msg.indexOf("conflict") >= 0 ||
    msg.indexOf("occupied") >= 0 ||
    msg.indexOf("in use") >= 0 ||
    msg.indexOf("camera_active") >= 0;
}

function normalizeTorchStatusPayload(arg0: any, arg1?: any): SystemTorchStatus | undefined {
  let raw = arg1;
  if (raw === undefined || raw === null) {
    if (arg0 && typeof arg0 === "object" &&
        ("isTorchActive" in arg0 || "isTorchAvailable" in arg0 || "torchLevel" in arg0)) {
      raw = arg0;
    }
  } else if (arg0 && typeof arg0 === "object" && arg0.code && Number(arg0.code) !== 0) {
    return undefined;
  }
  if (!raw || typeof raw !== "object") return undefined;
  const avail = ("isTorchAvailable" in raw) ? Boolean(raw.isTorchAvailable) : true;
  const active = Boolean(raw.isTorchActive);
  const lvl = (typeof raw.torchLevel === "number" && Number.isFinite(raw.torchLevel))
    ? raw.torchLevel
    : (active ? 1.0 : 0.0);
  return {
    isTorchAvailable: avail,
    isTorchActive: active,
    torchLevel: lvl
  };
}

export class CameraTorchSync {
  private mgr: CameraTorchProvider | undefined = undefined;
  private boundCb: ((err: any, status?: any) => void) | undefined = undefined;
  private lastError: string = "";

  constructor(hostContext?: any) {
    this.mgr = this.resolveProvider(hostContext);
  }

  private recordFailure(level: "warn" | "error", msg: string): void {
    this.lastError = msg;
    logCameraSync(level, msg);
  }

  getLastError(): string {
    return this.lastError;
  }

  private resolveProvider(hostContext?: any): CameraTorchProvider | undefined {
    try {
      if (typeof testProviderFactory === "function") {
        const p = testProviderFactory(hostContext);
        if (p && typeof p.getTorchMode === "function" && typeof p.setTorchMode === "function") {
          this.lastError = "";
          return p;
        }
        this.recordFailure("warn", "test_provider_missing_methods");
        return undefined;
      }
    } catch (eTest) {
      this.recordFailure("error", "test_provider_throw:" + formatErrDetail(eTest));
      return undefined;
    }

    if (!camera || typeof (camera as any).getCameraManager !== "function") {
      this.recordFailure("warn", "camera_module_getCameraManager_unavailable");
      return undefined;
    }
    if (hostContext === undefined || hostContext === null) {
      this.recordFailure("warn", "host_context_missing_for_camera_manager");
      return undefined;
    }
    try {
      const m = (camera as any).getCameraManager(hostContext);
      if (m && typeof m.getTorchMode === "function" && typeof m.setTorchMode === "function") {
        this.lastError = "";
        return m as CameraTorchProvider;
      }
      this.recordFailure("error", "getCameraManager_returned_invalid_instance");
    } catch (eCam) {
      this.recordFailure("error", "getCameraManager_failed:" + formatErrDetail(eCam));
    }
    return undefined;
  }

  isAvailable(): boolean {
    return this.mgr !== undefined;
  }

  getTorchMode(): number {
    if (!this.mgr) return -1;
    try {
      const m = Number(this.mgr.getTorchMode());
      if (m === TORCH_MODE_OFF || m === TORCH_MODE_ON || m === TORCH_MODE_AUTO) {
        return m;
      }
      this.recordFailure("warn", "getTorchMode_unexpected_value:" + String(m));
    } catch (e) {
      this.recordFailure("error", "getTorchMode_failed:" + formatErrDetail(e));
    }
    return -1;
  }

  isSystemTorchOn(): boolean {
    return this.getTorchMode() === TORCH_MODE_ON;
  }

  activateSystemTorch(level0To255: number): SystemTorchOpResult {
    if (!this.mgr) {
      this.recordFailure("warn", "activateSystemTorch_camera_manager_unavailable");
      return { ok: false, cameraBusy: false, error: "camera_manager_unavailable" };
    }
    const ratio = mapTorchLevelToSystemRatio(level0To255);
    if (typeof this.mgr.setTorchModeOnWithLevel === "function") {
      try {
        this.mgr.setTorchModeOnWithLevel(ratio);
        this.lastError = "";
        return { ok: true, cameraBusy: false, error: "" };
      } catch (eLevel) {
        /* Fail-Closed: NEVER silently fall back to bare setTorchMode(TORCH_MODE_ON) when
         * setTorchModeOnWithLevel is supported and fails, preventing a 100% blind flash spike. */
        const detail = formatErrDetail(eLevel);
        const busy = isCameraBusyError(eLevel);
        this.recordFailure(busy ? "warn" : "error", "setTorchModeOnWithLevel_failed:" + detail);
        return { ok: false, cameraBusy: busy, error: detail };
      }
    }
    try {
      this.mgr.setTorchMode(TORCH_MODE_ON);
      this.lastError = "";
      return { ok: true, cameraBusy: false, error: "" };
    } catch (eMode) {
      const detail = formatErrDetail(eMode);
      this.recordFailure("error", "setTorchMode_on_failed:" + detail);
      return {
        ok: false,
        cameraBusy: isCameraBusyError(eMode),
        error: detail
      };
    }
  }

  deactivateSystemTorch(): SystemTorchOpResult {
    if (!this.mgr) {
      this.recordFailure("warn", "deactivateSystemTorch_camera_manager_unavailable");
      return { ok: false, cameraBusy: false, error: "camera_manager_unavailable" };
    }
    try {
      this.mgr.setTorchMode(TORCH_MODE_OFF);
      this.lastError = "";
      return { ok: true, cameraBusy: false, error: "" };
    } catch (e) {
      const detail = formatErrDetail(e);
      this.recordFailure("error", "setTorchMode_off_failed:" + detail);
      return {
        ok: false,
        cameraBusy: isCameraBusyError(e),
        error: detail
      };
    }
  }

  subscribeTorchStatus(cb: (st: SystemTorchStatus) => void): boolean {
    if (!this.mgr || typeof this.mgr.on !== "function" || typeof cb !== "function") {
      if (this.mgr && typeof this.mgr.on !== "function") {
        this.recordFailure("warn", "subscribeTorchStatus_on_method_missing");
      }
      return false;
    }
    this.unsubscribe();
    const handler = (arg0: any, arg1?: any): void => {
      const st = normalizeTorchStatusPayload(arg0, arg1);
      if (st) {
        try {
          cb(st);
        } catch (eCb) {
          this.recordFailure("error", "torchStatusChange_callback_failed:" + formatErrDetail(eCb));
        }
      }
    };
    try {
      this.mgr.on("torchStatusChange", handler);
      this.boundCb = handler;
      return true;
    } catch (eSub) {
      this.boundCb = undefined;
      this.recordFailure("error", "subscribeTorchStatus_failed:" + formatErrDetail(eSub));
      return false;
    }
  }

  unsubscribe(): void {
    if (this.mgr && this.boundCb && typeof this.mgr.off === "function") {
      try {
        this.mgr.off("torchStatusChange", this.boundCb);
      } catch (eOff) {
        this.recordFailure("warn", "unsubscribeTorchStatus_failed:" + formatErrDetail(eOff));
      }
    }
    this.boundCb = undefined;
  }
}

export interface TorchShutoffPollSnapshot {
  torchLevel: number;
  torchThermalState: number;
  torchShutoffLatched?: boolean;
  torchFlashThermDeciC?: number;
  torchPowerOwner?: string;
}

export interface BackgroundShutoffNotice {
  flashThermDeciC: number;
}

interface ActiveShutoffWatcher {
  timer: any;
  onUiSynced: ((snap: TorchShutoffPollSnapshot) => void) | undefined;
}

let activeShutoffWatcher: ActiveShutoffWatcher | undefined = undefined;
let pendingBgShutoffNotice: BackgroundShutoffNotice | undefined = undefined;

export function consumePendingBackgroundShutoffNotice(): BackgroundShutoffNotice | undefined {
  const cur = pendingBgShutoffNotice;
  pendingBgShutoffNotice = undefined;
  return cur;
}

export function isSystemTorchShutoffWatchActive(): boolean {
  return activeShutoffWatcher !== undefined;
}

export function detachSystemTorchShutoffUiCallback(): void {
  if (activeShutoffWatcher) {
    activeShutoffWatcher.onUiSynced = undefined;
  }
}

export function stopSystemTorchShutoffWatch(): void {
  if (activeShutoffWatcher) {
    try {
      clearInterval(activeShutoffWatcher.timer);
    } catch (_eClr) {
    }
    activeShutoffWatcher = undefined;
  }
}

/* Active-only lightweight background shutoff reconciler (zero idle polling when OFF):
 * While owner=system torch is lit and QuickTile floating UI may be hidden via hideSubPage,
 * checks local torch_state.conf every intervalMs. If dijun_ctrl_agent executed a >=75C
 * emergency SHUTOFF (cutting LED + xrisp_flash_power=0 + latching shutoff_latched=1),
 * immediately invokes cameraSync.deactivateSystemTorch() so Control Center tile clears
 * within <=2s, reconciles latched state via onClearLatch, and stops itself. */
export function startSystemTorchShutoffWatch(
  sync: CameraTorchSync,
  pollState: () => TorchShutoffPollSnapshot,
  onClearLatch?: () => void,
  onUiSynced?: (snap: TorchShutoffPollSnapshot) => void,
  intervalMs: number = 2000
): boolean {
  stopSystemTorchShutoffWatch();
  if (!sync || !sync.isAvailable() || typeof pollState !== "function") {
    return false;
  }
  const period = (typeof intervalMs === "number" && Number.isFinite(intervalMs) && intervalMs >= 10)
    ? Math.round(intervalMs)
    : 2000;
  const holder: ActiveShutoffWatcher = {
    timer: undefined,
    onUiSynced
  };
  const tick = (): void => {
    let snap: TorchShutoffPollSnapshot;
    try {
      snap = pollState();
    } catch (ePoll) {
      logCameraSync("warn", "shutoff_watch_poll_failed:" + formatErrDetail(ePoll));
      return;
    }
    const isShutoff = (snap.torchThermalState === TORCH_THERM_STATE_SHUTOFF ||
      Boolean(snap.torchShutoffLatched));
    if (isShutoff) {
      const decC = (typeof snap.torchFlashThermDeciC === "number" && Number.isFinite(snap.torchFlashThermDeciC))
        ? Math.round(snap.torchFlashThermDeciC)
        : -9999;
      logCameraSync("warn", "background_thermal_shutoff_detected_syncing_system_off");
      const offRes = sync.deactivateSystemTorch();
      if (!offRes.ok) {
        logCameraSync("error", "background_shutoff_deactivateSystemTorch_failed:" + offRes.error);
      } else if (typeof onClearLatch === "function") {
        try {
          onClearLatch();
        } catch (eClr) {
          logCameraSync("warn", "background_shutoff_clear_latch_failed:" + formatErrDetail(eClr));
        }
      }
      const cb = holder.onUiSynced;
      stopSystemTorchShutoffWatch();
      if (typeof cb === "function") {
        try {
          cb(snap);
        } catch (_eUi) {
        }
      } else {
        pendingBgShutoffNotice = { flashThermDeciC: decC };
      }
      return;
    }
    if (snap.torchLevel <= 0 && snap.torchPowerOwner !== "system") {
      stopSystemTorchShutoffWatch();
    }
  };
  const timer = setInterval(tick, period);
  if (timer && typeof (timer as any).unref === "function") {
    (timer as any).unref();
  }
  holder.timer = timer;
  activeShutoffWatcher = holder;
  return true;
}

interface BackgroundTorchRestoreWatcher {
  sync: CameraTorchSync;
  prevActive: boolean;
  suppressUntilMs: number;
  explicitDrag: boolean;
}

let activeBgRestoreWatcher: BackgroundTorchRestoreWatcher | undefined = undefined;

export function isBackgroundTorchClickRestoreActive(): boolean {
  return activeBgRestoreWatcher !== undefined;
}

export function stopBackgroundTorchClickRestore(): void {
  if (activeBgRestoreWatcher) {
    try {
      activeBgRestoreWatcher.sync.unsubscribe();
    } catch (_eUnsub) {
    }
    activeBgRestoreWatcher = undefined;
  }
}

export function notifyBackgroundTorchPanelState(
  active: boolean,
  suppressMs: number = 0,
  explicitDrag: boolean = false
): void {
  if (!activeBgRestoreWatcher) return;
  activeBgRestoreWatcher.prevActive = Boolean(active);
  activeBgRestoreWatcher.explicitDrag = Boolean(explicitDrag);
  if (suppressMs > 0) {
    activeBgRestoreWatcher.suppressUntilMs = Date.now() + suppressMs;
  }
}

/* Process-scoped zero-polling background listener (pure torchStatusChange callback):
 * Survives QuickTile page close so Control Center single-click OFF -> ON(1.0) immediately
 * dispatches system_restore to dijun_ctrl_agent without busy polling or sysfs I2C retries. */
export function startBackgroundTorchClickRestore(
  sync: CameraTorchSync,
  initialActive: boolean,
  onRestoreClickOn: (torchRatio: number) => void,
  onExternalOff?: (wasActive: boolean) => void
): boolean {
  stopBackgroundTorchClickRestore();
  if (!sync || !sync.isAvailable() || typeof onRestoreClickOn !== "function") {
    return false;
  }
  const holder: BackgroundTorchRestoreWatcher = {
    sync,
    prevActive: Boolean(initialActive),
    suppressUntilMs: 0,
    explicitDrag: false
  };
  sync.subscribeTorchStatus((ev: SystemTorchStatus) => {
    if (!ev || activeBgRestoreWatcher !== holder) return;
    if (!ev.isTorchAvailable) {
      const was = holder.prevActive;
      holder.prevActive = false;
      if (typeof onExternalOff === "function" && was) {
        try { onExternalOff(true); } catch (_eOff) {}
      }
      return;
    }
    const now = Date.now();
    if (!ev.isTorchActive) {
      const was = holder.prevActive;
      holder.prevActive = false;
      if (typeof onExternalOff === "function" && was && now >= holder.suppressUntilMs) {
        try { onExternalOff(true); } catch (_eOff2) {}
      }
      return;
    }
    const wasActive = holder.prevActive;
    holder.prevActive = true;
    if (holder.explicitDrag || now < holder.suppressUntilMs || wasActive) {
      return;
    }
    if (isOpaqueSystemClickOnLevel(ev.torchLevel)) {
      try {
        onRestoreClickOn(ev.torchLevel);
      } catch (eRest) {
        logCameraSync("warn", "bg_click_restore_failed:" + formatErrDetail(eRest));
      }
    }
  });
  activeBgRestoreWatcher = holder;
  return true;
}
