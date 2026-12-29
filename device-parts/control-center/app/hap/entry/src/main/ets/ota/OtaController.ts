/* SPDX-License-Identifier: Apache-2.0
 * OtaController.ts - Full OTA state machine controller unifying online manifest
 * check + resumable download + local .sota inspect + live A/B / Recovery handoff
 * execution + thermal throttling / battery gating + generation-guarded cancel
 * + strict pending_reboot confirmation gate.
 *
 * Guarantees:
 *   - try/catch/finally + monotonic opGen prevents isBusy deadlocks & cancel races.
 *   - refreshStatus() strictly guards against interrupting busy/active tasks.
 *   - Switching packages, editing path/URL, or any inspect failure immediately clears
 *     stale package previews so an old package can never be flashed accidentally.
 *   - Default @ohos:file.picker adapter with graceful fallback and injectable mock.
 *   - cancelUpdate() honors daemon rejection & real snapshot state.
 *   - request_reboot(confirm: true) strictly requires state === "pending_reboot"
 *     AND daemonCanReboot === true.
 */
import filePicker from "@ohos:file.picker";
import type {
  OtaErrorCode,
  OtaFilePickerAdapter,
  OtaMode,
  OtaOnlineManifest,
  OtaPackageInfo,
  OtaState,
  OtaStatusSnapshot,
  OtaVersionTuple
} from "../../types/ota_ipc";
import { OtaBridge } from "./OtaBridge";
import { getOtaError } from "./OtaErrors";
import type { OtaFriendlyError } from "./OtaErrors";
import { OtaOnlineClient } from "./OtaOnlineClient";
import {
  ZERO_VERSION_TUPLE,
  cloneVersionTuple,
  compareVersionTuples,
  compareVersionWithCode,
  formatBytes,
  formatVersionTuple,
  isZeroVersionTuple,
  keyFpEqual,
  validateLocalSotaPath,
  validateVersionTuple
} from "./OtaVersion";

export const CROSS_KEY_HINT_TEXT = "将通过 PaeoniaOS Recovery 2.0 自动重启安全完成全 5 分区切换，用户数据零清空";
export const SAME_KEY_HINT_TEXT = "后台 A/B 无缝热更，无需等待";
export const AUTO_ROLLBACK_HINT_TEXT = "若 3 次启动失败将自动回滚原系统";
export const THERMAL_THROTTLE_HINT_TEXT = "设备温度偏高，已自动降低更新速度以保护电池与主板";
export const DEFAULT_OTA_STAGING_DIR = "/data/ota_package/online";

export class OhosFilePickerAdapter implements OtaFilePickerAdapter {
  async pickLocalSota(_context: any): Promise<{ ok: boolean; path: string; cancelled: boolean }> {
    const fp: any = filePicker;
    if (!fp || typeof fp.DocumentViewPicker !== "function") {
      return { ok: false, path: "", cancelled: false };
    }
    try {
      const picker = new fp.DocumentViewPicker();
      const opts: any = { maxSelectNumber: 1, fileSuffixFilters: [".sota"] };
      const uris: any = await picker.select(opts);
      if (!Array.isArray(uris) || uris.length === 0 || typeof uris[0] !== "string") {
        return { ok: false, path: "", cancelled: true };
      }
      let raw = uris[0].trim();
      if (raw.indexOf("file://") === 0) {
        const afterScheme = raw.slice(7);
        const slashIdx = afterScheme.indexOf("/");
        if (slashIdx >= 0) {
          raw = afterScheme.slice(slashIdx);
        }
      }
      try {
        raw = decodeURIComponent(raw);
      } catch (_eDec) {
      }
      const vp = validateLocalSotaPath(raw);
      if (!vp.ok) {
        return { ok: false, path: "", cancelled: false };
      }
      return { ok: true, path: vp.normalized, cancelled: false };
    } catch (_e) {
      return { ok: false, path: "", cancelled: false };
    }
  }
}

export interface OtaViewModel {
  state: OtaState;
  mode: OtaMode;
  isBusy: boolean;
  progress: number;
  stageLabel: string;
  currentVersion: string;
  currentVersionTuple: OtaVersionTuple;
  currentVersionCode: number;
  currentKeyFp: string;
  activeSlot: string;
  targetSlot: string;
  batteryPct: number;
  tempDeciC: number;
  throttled: boolean;
  bytesWritten: number;
  bytesTotal: number;
  resumedFromBytes: number;
  hasUpdate: boolean;
  onlineManifest: OtaOnlineManifest | null;
  downloadedLocalPath: string;
  inspectedPackage: OtaPackageInfo | null;
  targetVersionDisplay: string;
  packageSizeDisplay: string;
  isCrossKey: boolean;
  planHint: string;
  daemonCanReboot: boolean;
  canStartUpdate: boolean;
  canCancel: boolean;
  canReboot: boolean;
  rebootModalOpen: boolean;
  daemonOnline: boolean;
  error: OtaFriendlyError | null;
  noticeTitle: string;
  noticeMessage: string;
  noticeIsError: boolean;
  opGen: number;
}

export type OtaStateListener = (vm: OtaViewModel) => void;

export interface OtaControllerDeps {
  bridge?: OtaBridge;
  onlineClient?: OtaOnlineClient;
  filePicker?: OtaFilePickerAdapter;
  stagingDir?: string;
}

function createInitialViewModel(): OtaViewModel {
  return {
    state: "idle",
    mode: "none",
    isBusy: false,
    progress: 0,
    stageLabel: "",
    currentVersion: "",
    currentVersionTuple: cloneVersionTuple(ZERO_VERSION_TUPLE),
    currentVersionCode: 0,
    currentKeyFp: "",
    activeSlot: "",
    targetSlot: "",
    batteryPct: -1,
    tempDeciC: 0,
    throttled: false,
    bytesWritten: 0,
    bytesTotal: 0,
    resumedFromBytes: 0,
    hasUpdate: false,
    onlineManifest: null,
    downloadedLocalPath: "",
    inspectedPackage: null,
    targetVersionDisplay: "",
    packageSizeDisplay: "",
    isCrossKey: false,
    planHint: "",
    daemonCanReboot: false,
    canStartUpdate: false,
    canCancel: false,
    canReboot: false,
    rebootModalOpen: false,
    daemonOnline: false,
    error: null,
    noticeTitle: "",
    noticeMessage: "",
    noticeIsError: false,
    opGen: 0
  };
}

function stateLabelFor(state: OtaState, fallback: string): string {
  if (fallback && fallback.length > 0) return fallback;
  switch (state) {
    case "checking": return "正在检查更新";
    case "verifying": return "正在执行数字签名与分块完整性校验";
    case "flashing_small": return "正在后台写入引导分区";
    case "flashing_super": return "正在后台写入系统分区";
    case "staging_recovery": return "正在准备 Recovery 2.0 跨钥切换";
    case "pending_reboot": return "更新已就绪，等待重启切换新系统";
    case "failed": return "更新未能完成";
    case "cancelled": return "已取消更新";
    default: return "";
  }
}

export class OtaController {
  readonly bridge: OtaBridge;
  readonly onlineClient: OtaOnlineClient;
  readonly filePicker: OtaFilePickerAdapter;
  private readonly stagingDir: string;
  private readonly listeners: OtaStateListener[] = [];
  private vm: OtaViewModel = createInitialViewModel();
  private cancelFlag = false;
  private clientPhaseActive = false;

  constructor(deps?: OtaControllerDeps) {
    this.bridge = deps && deps.bridge ? deps.bridge : new OtaBridge();
    this.onlineClient = deps && deps.onlineClient ? deps.onlineClient : new OtaOnlineClient();
    this.filePicker = deps && deps.filePicker ? deps.filePicker : new OhosFilePickerAdapter();
    this.stagingDir = deps && deps.stagingDir ? deps.stagingDir : DEFAULT_OTA_STAGING_DIR;
  }

  getState(): OtaViewModel {
    return this.vm;
  }

  isActiveRunState(state: OtaState): boolean {
    return (
      state === "checking" ||
      state === "verifying" ||
      state === "flashing_small" ||
      state === "flashing_super" ||
      state === "staging_recovery"
    );
  }

  needsBackgroundPolling(): boolean {
    return (
      this.vm.state === "verifying" ||
      this.vm.state === "flashing_small" ||
      this.vm.state === "flashing_super" ||
      this.vm.state === "staging_recovery"
    );
  }

  isActive(): boolean {
    return Boolean(this.vm.isBusy || this.isActiveRunState(this.vm.state));
  }

  subscribe(listener: OtaStateListener): void {
    if (this.listeners.indexOf(listener) < 0) {
      this.listeners.push(listener);
    }
  }

  unsubscribe(listener: OtaStateListener | undefined): void {
    if (!listener) return;
    const idx = this.listeners.indexOf(listener);
    if (idx >= 0) this.listeners.splice(idx, 1);
  }

  private emit(): void {
    const snap = this.vm;
    for (let i = 0; i < this.listeners.length; ++i) {
      try {
        this.listeners[i](snap);
      } catch (_e) {
      }
    }
  }

  private clearBanner(): void {
    this.vm.error = null;
    this.vm.noticeTitle = "";
    this.vm.noticeMessage = "";
    this.vm.noticeIsError = false;
  }

  public clearPackagePreview(clearOnline: boolean = true): void {
    this.vm.inspectedPackage = null;
    this.vm.downloadedLocalPath = "";
    this.vm.targetVersionDisplay = "";
    this.vm.packageSizeDisplay = "";
    this.vm.isCrossKey = false;
    this.vm.planHint = "";
    this.vm.bytesWritten = 0;
    this.vm.bytesTotal = 0;
    this.vm.resumedFromBytes = 0;
    this.vm.progress = 0;
    if (clearOnline) {
      this.vm.hasUpdate = false;
      this.vm.onlineManifest = null;
    }
    if (!this.isActiveRunState(this.vm.state) && this.vm.state !== "pending_reboot") {
      this.vm.mode = "none";
      this.vm.stageLabel = "";
    }
    this.clearBanner();
    this.syncActionFlags();
  }

  public onLocalPathChanged(): void {
    if (this.isActive() || this.vm.state === "pending_reboot") return;
    if (this.vm.inspectedPackage !== null || this.vm.error !== null || this.vm.noticeTitle.length > 0) {
      this.clearPackagePreview(false);
      this.emit();
    }
  }

  public onManifestUrlChanged(): void {
    if (this.isActive() || this.vm.state === "pending_reboot") return;
    if (
      this.vm.onlineManifest !== null ||
      this.vm.inspectedPackage !== null ||
      this.vm.error !== null ||
      this.vm.noticeTitle.length > 0
    ) {
      this.clearPackagePreview(true);
      this.emit();
    }
  }

  private setError(code: OtaErrorCode, keepState?: OtaState): void {
    const err = getOtaError(code);
    this.vm.error = err.code === "none" ? null : err;
    this.vm.noticeTitle = err.title;
    this.vm.noticeMessage = err.message;
    this.vm.noticeIsError = err.code !== "none" && err.code !== "cancelled";
    if (keepState !== undefined) {
      this.vm.state = keepState;
      this.vm.stageLabel = stateLabelFor(keepState, "");
      if (keepState !== "pending_reboot") {
        this.vm.daemonCanReboot = false;
      }
    }
    this.syncActionFlags();
  }

  private setSuccessNotice(title: string, msg: string): void {
    this.vm.error = null;
    this.vm.noticeTitle = title;
    this.vm.noticeMessage = msg;
    this.vm.noticeIsError = false;
  }

  private syncActionFlags(): void {
    const activeRun = this.isActiveRunState(this.vm.state);
    this.vm.canCancel = Boolean(this.vm.isBusy || activeRun);
    this.vm.canReboot = Boolean(this.vm.state === "pending_reboot" && this.vm.daemonCanReboot && !this.vm.isBusy);
    this.vm.canStartUpdate = Boolean(
      this.vm.inspectedPackage !== null &&
      !this.vm.isBusy &&
      !activeRun &&
      this.vm.state !== "pending_reboot"
    );
    if (!this.vm.canReboot && this.vm.rebootModalOpen) {
      this.vm.rebootModalOpen = false;
    }
  }

  private applySnapshot(snap: OtaStatusSnapshot): void {
    this.vm.daemonOnline = true;
    this.vm.state = snap.state;
    this.vm.mode = snap.mode;
    this.vm.progress = snap.progress;
    this.vm.stageLabel = stateLabelFor(snap.state, snap.stage_label);
    this.vm.daemonCanReboot = Boolean(snap.state === "pending_reboot" && snap.can_reboot === true);
    if (snap.current_version.length > 0) this.vm.currentVersion = snap.current_version;
    if (!isZeroVersionTuple(snap.current_version_tuple) && validateVersionTuple(snap.current_version_tuple)) {
      this.vm.currentVersionTuple = cloneVersionTuple(snap.current_version_tuple);
    }
    if (snap.current_version_code > 0) this.vm.currentVersionCode = snap.current_version_code;
    if (snap.current_key_fp.length > 0) this.vm.currentKeyFp = snap.current_key_fp;
    if (snap.active_slot.length > 0) this.vm.activeSlot = snap.active_slot;
    if (snap.target_slot.length > 0) this.vm.targetSlot = snap.target_slot;
    if (snap.battery_pct >= 0) this.vm.batteryPct = snap.battery_pct;
    this.vm.tempDeciC = snap.temp_deci_c;
    this.vm.throttled = snap.throttled;
    if (snap.bytes_total > 0 || snap.bytes_written > 0) {
      this.vm.bytesWritten = snap.bytes_written;
      this.vm.bytesTotal = snap.bytes_total;
    }
    if (snap.is_cross_key) {
      this.vm.isCrossKey = true;
      this.vm.planHint = CROSS_KEY_HINT_TEXT;
    }
    if (snap.state === "failed" && snap.error_code !== "none") {
      this.setError(snap.error_code, "failed");
    } else if (snap.state === "cancelled") {
      this.setError("cancelled", "cancelled");
    } else if (snap.state === "pending_reboot") {
      this.vm.error = null;
      if (this.vm.daemonCanReboot) {
        this.setSuccessNotice("新系统已就绪", "请确认重启以切换新系统。" + AUTO_ROLLBACK_HINT_TEXT + "。");
      } else {
        this.setSuccessNotice("正在完成切换收尾", "后台尚未允许重启，请稍候状态刷新。");
      }
    }
    this.syncActionFlags();
  }

  private applyPackagePreview(pkg: OtaPackageInfo): void {
    const crossKey = Boolean(
      pkg.is_cross_key ||
      pkg.requires_atomic_multi ||
      pkg.mode === "recovery_handoff" ||
      (this.vm.currentKeyFp.length > 0 && pkg.signing_key_fp.length > 0 && !keyFpEqual(this.vm.currentKeyFp, pkg.signing_key_fp))
    );
    this.vm.inspectedPackage = pkg;
    this.vm.targetVersionDisplay = pkg.version.length > 0 ? pkg.version : formatVersionTuple(pkg.version_tuple);
    this.vm.packageSizeDisplay = formatBytes(pkg.package_size_bytes > 0 ? pkg.package_size_bytes : pkg.total_raw_bytes);
    this.vm.isCrossKey = crossKey;
    this.vm.mode = crossKey ? "recovery_handoff" : "live_ab";
    this.vm.planHint = crossKey ? CROSS_KEY_HINT_TEXT : SAME_KEY_HINT_TEXT;
    this.syncActionFlags();
  }

  private checkDowngradeAgainstCurrent(
    targetTuple: OtaVersionTuple,
    targetCode: number,
    minTuple?: OtaVersionTuple,
    minCode?: number
  ): OtaErrorCode {
    if (validateVersionTuple(this.vm.currentVersionTuple) && !isZeroVersionTuple(this.vm.currentVersionTuple)) {
      const cmp = compareVersionWithCode(targetTuple, targetCode, this.vm.currentVersionTuple, this.vm.currentVersionCode);
      if (cmp < 0) return "rollback_blocked";
      if (this.vm.currentVersionCode > 0 && targetCode > 0 && targetCode <= this.vm.currentVersionCode) {
        return "rollback_blocked";
      }
      if (minTuple && !isZeroVersionTuple(minTuple) && compareVersionTuples(this.vm.currentVersionTuple, minTuple) < 0) {
        return "rollback_blocked";
      }
    } else if (this.vm.currentVersionCode > 0 && targetCode > 0 && targetCode <= this.vm.currentVersionCode) {
      return "rollback_blocked";
    }
    if (this.vm.currentVersionCode > 0 && minCode && minCode > 0 && this.vm.currentVersionCode < minCode) {
      return "rollback_blocked";
    }
    return "none";
  }

  async refreshStatus(): Promise<void> {
    /* P0-6: NEVER bump opGen or cancel an in-flight download / inspect / flash / reboot task */
    if (this.vm.isBusy || this.isActiveRunState(this.vm.state)) {
      return;
    }
    const gen = ++this.vm.opGen;
    this.vm.isBusy = true;
    this.syncActionFlags();
    this.emit();
    try {
      const res = await this.bridge.getStatus();
      if (this.vm.opGen !== gen) return;
      if (res.ok && res.data) {
        this.applySnapshot(res.data);
        if (this.vm.noticeIsError && res.data.state !== "failed") {
          this.clearBanner();
        }
      } else {
        this.vm.daemonOnline = res.errorCode !== "daemon_offline";
        this.setError(res.errorCode);
      }
    } catch (_e) {
      if (this.vm.opGen !== gen) return;
      this.vm.daemonOnline = false;
      this.setError("daemon_offline");
    } finally {
      if (this.vm.opGen === gen) {
        this.vm.isBusy = false;
        this.syncActionFlags();
        this.emit();
      }
    }
  }

  async checkOnlineUpdate(manifestUrl: string): Promise<void> {
    if (this.isActive()) return;
    const gen = ++this.vm.opGen;
    this.cancelFlag = false;
    this.clientPhaseActive = true;
    this.clearPackagePreview(true);
    this.vm.isBusy = true;
    this.vm.state = "checking";
    this.vm.stageLabel = "正在检查在线更新清单";
    this.syncActionFlags();
    this.emit();

    try {
      const stRes = await this.bridge.getStatus();
      if (this.vm.opGen !== gen || this.cancelFlag) return;
      if (stRes.ok && stRes.data) {
        this.vm.daemonOnline = true;
        if (stRes.data.current_version.length > 0) this.vm.currentVersion = stRes.data.current_version;
        if (!isZeroVersionTuple(stRes.data.current_version_tuple) && validateVersionTuple(stRes.data.current_version_tuple)) {
          this.vm.currentVersionTuple = cloneVersionTuple(stRes.data.current_version_tuple);
        }
        if (stRes.data.current_version_code > 0) this.vm.currentVersionCode = stRes.data.current_version_code;
        if (stRes.data.current_key_fp.length > 0) this.vm.currentKeyFp = stRes.data.current_key_fp;
        if (stRes.data.active_slot.length > 0) this.vm.activeSlot = stRes.data.active_slot;
        if (stRes.data.battery_pct >= 0) this.vm.batteryPct = stRes.data.battery_pct;
        this.vm.tempDeciC = stRes.data.temp_deci_c;
        this.vm.throttled = stRes.data.throttled;
      } else if (stRes.errorCode === "daemon_offline") {
        this.vm.daemonOnline = false;
      }

      const chk = await this.onlineClient.checkForUpdate(
        manifestUrl,
        this.vm.currentVersionTuple,
        this.vm.currentKeyFp,
        this.vm.currentVersionCode,
        () => this.cancelFlag || this.vm.opGen !== gen
      );
      if (this.vm.opGen !== gen || this.cancelFlag) return;

      if (!chk.ok) {
        this.setError(chk.errorCode, chk.errorCode === "cancelled" ? "cancelled" : "failed");
        return;
      }
      if (!chk.hasUpdate || !chk.manifest) {
        this.vm.state = "idle";
        this.vm.hasUpdate = false;
        this.vm.onlineManifest = chk.manifest || null;
        this.vm.stageLabel = "";
        this.setSuccessNotice("已是最新版本", "当前系统版本无需更新。");
        return;
      }

      const mf = chk.manifest;
      this.vm.state = "idle";
      this.vm.hasUpdate = true;
      this.vm.onlineManifest = mf;
      this.vm.targetVersionDisplay = mf.version;
      this.vm.packageSizeDisplay = formatBytes(mf.package_size_bytes);
      this.vm.isCrossKey = chk.isCrossKey;
      this.vm.mode = chk.isCrossKey ? "recovery_handoff" : "live_ab";
      this.vm.planHint = chk.isCrossKey ? CROSS_KEY_HINT_TEXT : SAME_KEY_HINT_TEXT;
      this.vm.stageLabel = "";
      this.setSuccessNotice("发现新版本", "目标版本 " + mf.version + "（" + formatBytes(mf.package_size_bytes) + "），下载校验后即可安装。");
    } catch (_e) {
      if (this.vm.opGen !== gen) return;
      this.setError("download_failed", "failed");
    } finally {
      if (this.vm.opGen === gen) {
        this.clientPhaseActive = false;
        this.vm.isBusy = false;
        this.syncActionFlags();
        this.emit();
      }
    }
  }

  async downloadAndInspectOnline(): Promise<void> {
    if (this.isActive()) return;
    const mf = this.vm.onlineManifest;
    if (!mf) {
      this.clearPackagePreview(true);
      this.setError("invalid_manifest");
      this.emit();
      return;
    }
    const gen = ++this.vm.opGen;
    this.cancelFlag = false;
    this.clientPhaseActive = true;
    this.vm.inspectedPackage = null;
    this.vm.isBusy = true;
    this.vm.state = "checking";
    this.vm.progress = 0;
    this.vm.stageLabel = "正在连接更新源并准备断点续传";
    this.clearBanner();
    this.syncActionFlags();
    this.emit();

    try {
      const dl = await this.onlineClient.downloadPackage(mf, this.stagingDir, {
        shouldCancel: () => this.cancelFlag || this.vm.opGen !== gen,
        onProgress: (p) => {
          if (this.vm.opGen !== gen || this.cancelFlag) return;
          this.vm.state = p.phase === "verifying" ? "verifying" : "checking";
          this.vm.progress = p.percent;
          this.vm.bytesWritten = p.downloadedBytes;
          this.vm.bytesTotal = p.totalBytes;
          this.vm.resumedFromBytes = p.resumedFromBytes;
          this.vm.stageLabel = p.phase === "verifying"
            ? "正在校验下载包完整性"
            : (p.resumedFromBytes > 0 ? "正在从断点继续下载更新包" : "正在下载更新包");
          this.emit();
        }
      });
      if (this.vm.opGen !== gen || this.cancelFlag) return;
      if (!dl.ok) {
        this.setError(dl.errorCode, dl.errorCode === "cancelled" ? "cancelled" : "failed");
        return;
      }
      this.vm.downloadedLocalPath = dl.localPath;
      this.vm.state = "verifying";
      this.vm.stageLabel = "下载校验通过，正在执行签名预检";
      this.emit();

      const insp = await this.bridge.inspectPackage(dl.localPath);
      if (this.vm.opGen !== gen || this.cancelFlag) return;
      if (insp.snapshot) this.applySnapshot(insp.snapshot);
      if (!insp.ok || !insp.data) {
        this.vm.inspectedPackage = null;
        this.setError(insp.errorCode, "failed");
        return;
      }
      const dgErr = this.checkDowngradeAgainstCurrent(
        insp.data.version_tuple,
        insp.data.version_code,
        insp.data.min_version_tuple,
        insp.data.min_version_code
      );
      if (dgErr !== "none") {
        this.vm.inspectedPackage = null;
        this.setError(dgErr, "failed");
        return;
      }
      this.applyPackagePreview(insp.data);
      this.vm.state = "idle";
      this.vm.progress = 100;
      this.vm.stageLabel = "预检通过，等待开始安装";
      this.setSuccessNotice("安装包预检通过", this.vm.isCrossKey ? CROSS_KEY_HINT_TEXT : SAME_KEY_HINT_TEXT);
    } catch (_e) {
      if (this.vm.opGen !== gen) return;
      this.vm.inspectedPackage = null;
      this.setError("download_failed", "failed");
    } finally {
      if (this.vm.opGen === gen) {
        this.clientPhaseActive = false;
        this.vm.isBusy = false;
        this.syncActionFlags();
        this.emit();
      }
    }
  }

  async pickLocalPackagePath(context: any): Promise<string> {
    if (this.isActive()) return "";
    this.clearPackagePreview(false);
    this.emit();
    try {
      const picked = await this.filePicker.pickLocalSota(context);
      if (picked.cancelled) return "";
      if (!picked.ok || !picked.path) {
        this.setError("invalid_path");
        this.emit();
        return "";
      }
      return picked.path;
    } catch (_e) {
      this.setError("invalid_path");
      this.emit();
      return "";
    }
  }

  async inspectLocalPackage(rawPath: string): Promise<void> {
    if (this.isActive()) return;
    /* P0-5: Always clear stale package preview, hints, and errors BEFORE validating new path */
    this.clearPackagePreview(true);
    const vp = validateLocalSotaPath(rawPath);
    if (!vp.ok) {
      this.setError(vp.reasonKey || "invalid_path", "failed");
      this.emit();
      return;
    }
    const gen = ++this.vm.opGen;
    this.cancelFlag = false;
    this.clientPhaseActive = true;
    this.vm.isBusy = true;
    this.vm.state = "verifying";
    this.vm.progress = 0;
    this.vm.stageLabel = "正在执行本地更新包签名与完整性预检";
    this.syncActionFlags();
    this.emit();

    try {
      const insp = await this.bridge.inspectPackage(vp.normalized);
      if (this.vm.opGen !== gen || this.cancelFlag) return;
      if (insp.snapshot) this.applySnapshot(insp.snapshot);
      if (!insp.ok || !insp.data) {
        this.vm.inspectedPackage = null;
        this.setError(insp.errorCode, "failed");
        return;
      }
      const dgErr = this.checkDowngradeAgainstCurrent(
        insp.data.version_tuple,
        insp.data.version_code,
        insp.data.min_version_tuple,
        insp.data.min_version_code
      );
      if (dgErr !== "none") {
        this.vm.inspectedPackage = null;
        this.setError(dgErr, "failed");
        return;
      }
      this.vm.downloadedLocalPath = vp.normalized;
      this.applyPackagePreview(insp.data);
      this.vm.state = "idle";
      this.vm.progress = 0;
      this.vm.stageLabel = "预检通过，等待开始安装";
      this.setSuccessNotice("本地更新包预检通过", this.vm.isCrossKey ? CROSS_KEY_HINT_TEXT : SAME_KEY_HINT_TEXT);
    } catch (_e) {
      if (this.vm.opGen !== gen) return;
      this.vm.inspectedPackage = null;
      this.setError("io_error", "failed");
    } finally {
      if (this.vm.opGen === gen) {
        this.clientPhaseActive = false;
        this.vm.isBusy = false;
        this.syncActionFlags();
        this.emit();
      }
    }
  }

  async startUpdate(): Promise<void> {
    if (this.isActive()) return;
    const pkg = this.vm.inspectedPackage;
    if (!pkg) {
      this.setError("pkg_not_found");
      this.emit();
      return;
    }
    const gen = ++this.vm.opGen;
    this.cancelFlag = false;
    this.clientPhaseActive = false;
    this.vm.isBusy = true;
    this.clearBanner();
    this.vm.state = "verifying";
    this.vm.progress = 0;
    this.vm.stageLabel = "正在启动系统更新任务";
    this.syncActionFlags();
    this.emit();

    try {
      const res = await this.bridge.startUpdate(pkg.path);
      if (this.vm.opGen !== gen || this.cancelFlag) return;
      if (res.snapshot) {
        this.applySnapshot(res.snapshot);
      }
      if (!res.ok) {
        this.setError(res.errorCode, res.snapshot ? res.snapshot.state : "failed");
        return;
      }
      if (res.data) {
        this.applySnapshot(res.data);
      }
    } catch (_e) {
      if (this.vm.opGen !== gen) return;
      this.setError("io_error", "failed");
    } finally {
      if (this.vm.opGen === gen) {
        this.vm.isBusy = false;
        this.syncActionFlags();
        this.emit();
      }
    }
  }

  async pollStatus(): Promise<void> {
    if (this.vm.isBusy) return;
    const gen = this.vm.opGen;
    try {
      const res = await this.bridge.getStatus();
      if (this.vm.opGen !== gen) return;
      if (res.ok && res.data) {
        this.applySnapshot(res.data);
      } else {
        this.vm.daemonOnline = res.errorCode !== "daemon_offline";
        this.setError(res.errorCode);
      }
      this.emit();
    } catch (_e) {
      if (this.vm.opGen !== gen) return;
      this.vm.daemonOnline = false;
      this.setError("daemon_offline");
      this.emit();
    }
  }

  async cancelUpdate(): Promise<void> {
    const wasClientOnly = this.clientPhaseActive;
    const gen = ++this.vm.opGen;
    this.cancelFlag = true;
    this.clientPhaseActive = false;
    this.vm.rebootModalOpen = false;
    this.vm.isBusy = true;
    this.syncActionFlags();
    this.emit();

    try {
      if (wasClientOnly) {
        this.setError("cancelled", "cancelled");
        return;
      }
      const res = await this.bridge.cancelUpdate();
      if (this.vm.opGen !== gen) return;
      if (res.ok) {
        if (res.snapshot) {
          this.applySnapshot(res.snapshot);
          if (res.snapshot.state === "idle") {
            this.setError("cancelled", "cancelled");
          }
        } else {
          this.setError("cancelled", "cancelled");
        }
      } else {
        /* P1-1: Honor daemon rejection and real state snapshot instead of faking cancelled! */
        if (res.snapshot) {
          this.applySnapshot(res.snapshot);
        }
        this.setError(res.errorCode);
      }
    } catch (_e) {
      if (this.vm.opGen !== gen) return;
      this.setError("daemon_offline");
    } finally {
      if (this.vm.opGen === gen) {
        this.vm.isBusy = false;
        this.syncActionFlags();
        this.emit();
      }
    }
  }

  openRebootConfirm(): boolean {
    if (this.vm.state !== "pending_reboot" || !this.vm.daemonCanReboot || this.vm.isBusy) {
      this.setError("not_ready_for_reboot");
      this.emit();
      return false;
    }
    this.vm.rebootModalOpen = true;
    this.emit();
    return true;
  }

  dismissRebootConfirm(): void {
    this.vm.rebootModalOpen = false;
    this.emit();
  }

  async confirmReboot(): Promise<boolean> {
    if (this.vm.state !== "pending_reboot" || !this.vm.daemonCanReboot || this.vm.isBusy) {
      this.vm.rebootModalOpen = false;
      this.setError("not_ready_for_reboot");
      this.emit();
      return false;
    }
    const gen = ++this.vm.opGen;
    this.vm.rebootModalOpen = false;
    this.vm.isBusy = true;
    this.syncActionFlags();
    this.emit();

    try {
      const res = await this.bridge.requestReboot(true);
      if (this.vm.opGen !== gen) return false;
      if (res.snapshot) {
        this.applySnapshot(res.snapshot);
      }
      if (!res.ok) {
        this.setError(res.errorCode);
        return false;
      }
      this.setSuccessNotice("正在重启切换新系统", AUTO_ROLLBACK_HINT_TEXT + "。");
      return true;
    } catch (_e) {
      if (this.vm.opGen !== gen) return false;
      this.setError("daemon_offline");
      return false;
    } finally {
      if (this.vm.opGen === gen) {
        this.vm.isBusy = false;
        this.syncActionFlags();
        this.emit();
      }
    }
  }
}
