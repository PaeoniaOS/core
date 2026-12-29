/* SPDX-License-Identifier: Apache-2.0 */
import ctrlNative from "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi";
import hilog from "@ohos:hilog";
import hmosFusionManager from "@ohos:hmos_fusion_manager_napi";
import systemParameterEnhance from "@ohos:systemParameterEnhance";
import filePicker from "@ohos:file.picker";

export const ANCO_ENABLE_PARAM_KEY: string = "persist.dijun.anco_native.enable";
export const ANCO_GMS_MODE_PARAM_KEY: string = "persist.dijun.anco_gms_overlay.mode";
export const ANCO_MITEE_PAY_PARAM_KEY: string = "persist.dijun.anco_mitee_pay.enable";
export const ANCO_GMS_STAGE_ROOT: string = "/data/virt_service/anco_overlays";

export const FUSION_PRIVACY_VERSION_KEY: string = "const.app_comp.image.privacy_version";
export const FUSION_PRIVACY_VERSION_FALLBACK: string = "1402";
export const FUSION_PRESET_VERSION_KEY: string = "const.app_comp.image.preset_version";
export const FUSION_PRESET_VERSION_FALLBACK: string = "PHGSI-LGRP1-CHN 104.5.5.130DH(SP2)";
export const FUSION_PRIVACY_ENABLE_KEY: string = "persist.hmos_fusion_mgr.ctl.privacyprotocol.enable";
export const FUSION_PRIVACY_STATUS_KEY: string = "persist.hmos_fusion_mgr.ctl.privacyprotocol.status";
export const FUSION_SUPPORT_HMOS_KEY: string = "persist.hmos_fusion_mgr.ctl.support_hmos";
export const FUSION_RESTART_DEVICE_KEY: string = "hmos_fusion_mgr.ctl.restart_device";
export const FUSION_IMAGE_DAMAGED_KEY: string = "persist.hmos_fusion_mgr.image_damaged";
export const FUSION_CTL_STATE_KEY: string = "hmos_fusion_mgr.ctl.state";
export const FUSION_CTL_PRESTART_KEY: string = "hmos_fusion_mgr.ctl.prestart";
export const ANCO_NATIVE_ACTIVE_KEY: string = "dijun.anco_native.active";
export const ANCO_NATIVE_CACHE_READY_KEY: string = "dijun.anco_native.cache_ready";
export const ANCO_NATIVE_STOP_FAILED_KEY: string = "dijun.anco_native.stop_failed";
export const ANCO_NATIVE_RESTART_PHASE_KEY: string = "dijun.anco_native.restart_phase";
export const RGM_STATE_HMOS_KEY: string = "virt_service.rgm_state.rgm_hmos";

/* Verified against .130 SP10 /system/lib64/module/libhmos_fusion_manager_napi.z.so */
export const FUSION_OS_TYPE_HMOS: number = 0;
export const FUSION_SOURCE_TYPE_DROI: number = 0;
export const FUSION_SOURCE_TYPE_ABOARD: number = 1;
export const FUSION_PROTOCOL_TYPE_PRIVACY: number = 0;
export const FUSION_PRIVACY_OP_AGREE: number = 0;
export const FUSION_CONTAINER_STARTED: number = 0;
export const FUSION_CONTAINER_STOPPED: number = 1;
export const FUSION_STOP_REASON_MANUAL_CLEAN: number = 2;
export const FUSION_DEFAULT_USER_ID: number = 100;
/* P0-02 & b000046 W0 P0-5-RES-1: Known valid ready states returned by getEnvState(HMOS_ENV=0):
 * 1 = ROIDT_ENV_END (prepare completed), 2 = FUSION_ENV_STATE_READY.
 * 0 (ROIDT_ENV_START) and 30 (extracting/rebuilding) are bounded transitional states;
 * <0 or unknown values (e.g. 999) MUST Fail-Closed immediately! */
export const FUSION_ENV_STATE_PREPARE_DONE: number = 1;
export const FUSION_ENV_STATE_READY: number = 2;
export const FUSION_ENV_STATE_EXTRACTING: number = 30;

export function isKnownReadyFusionEnvState(state: number): boolean {
  return state === FUSION_ENV_STATE_PREPARE_DONE || state === FUSION_ENV_STATE_READY;
}

export function isTransitionalFusionEnvState(state: number): boolean {
  return state === 0 || state === FUSION_ENV_STATE_EXTRACTING;
}

/* P1-20: Unified 4095 MiB (4,293,918,720 B) APK boundary & explicit container-stopped error code */
export const ANCO_MAX_APK_BYTES: number = 4293918720;
export const ANCO_ERR_CONTAINER_NOT_RUNNING: number = -19; /* -ENODEV */

export const ANCO_SHARED_DIRS: AnCoSharedDirItem[] = [
  {
    title: "下载互通目录 (推荐放 APK)",
    hostPath: "/storage/Users/currentUser/Download",
    desc: "双向共享至容器下载目录，放于此处的 .apk 可直接点选安装"
  },
  {
    title: "相册与图片互通目录",
    hostPath: "/storage/Users/currentUser/Pictures",
    desc: "鸿蒙与安卓容器方案共享图片保存位置，同步覆盖 DCIM 相机目录"
  },
  {
    title: "文档与资料互通目录",
    hostPath: "/storage/Users/currentUser/Documents",
    desc: "支持在鸿蒙文件管理与容器内应用间直接互访办公文档"
  }
];

export const ANCO_PRIVACY_HONEST_NOTE: string =
  "绿锁隐身仅屏蔽常规解锁检测，不伪造硬件 TEE 证明";

export const ANCO_GMS_HONEST_NOTE: string =
  "按需只读叠加不写脏 anco_hmos 基础分区，关闭态严格零常驻；绝不伪造 Play Integrity STRONG_INTEGRITY / StrongBox 或注入 Keybox，绝不触碰 TEE / DRM / 相机";

export const ANCO_GMS_SIG_CONFLICT_NOTE: string =
  "microG 与 GMS 签名密钥不同：跨挡位切换前请先清理冲突应用与账户授权数据缓存并重启容器，避免签名冲突闪退";

export const ANCO_MITEE_PAY_COMPLIANCE_NOTE: string =
  "仅复用本机正版 MiTEE 硬件（Goodix 指纹 TA 与原厂 Soter/IFAA 通道）及用户自有凭据，绝不伪造 Keybox 或 StrongBox，绝不触碰任何 DRM（Widevine / ClearKey / OEMCrypto / HDCP）；宿主机锁屏与指纹录入享有绝对优先抢占，关闭态严格零常驻";

export type AnCoGmsMode = "off" | "microg" | "gms";

export interface AnCoGmsPkgInfo {
  present: boolean;
  ready: boolean;
  format: string;
  version: string;
  fileCount: number;
  error: string;
}

export interface AnCoGmsOverlayStatus {
  present: boolean;
  mode: AnCoGmsMode;
  s4PayEnabled: boolean;
  combo: string;
  active: boolean;
  format: string;
  activeVersion: string;
  s4Version: string;
  canonicalSlots: number;
  mountCount: number;
  residualMounts: number;
  residualLoops: number;
  residentDaemons: number;
  basePartitionDirty: boolean;
  restartRequired: boolean;
  rollbackClean: boolean;
  hostMountinfoLeaked: boolean;
  hardwareAttestationSpoofed: boolean;
  strongboxSpoofed: boolean;
  keyboxInjected: boolean;
  teeUntouched: boolean;
  drmHdcpUntouched: boolean;
  cameraDaemonUntouched: boolean;
  microgPkg: AnCoGmsPkgInfo;
  gmsPkg: AnCoGmsPkgInfo;
  s4PayPkg: AnCoGmsPkgInfo;
  lastAction: string;
  lastError: string;
}

export interface AnCoSharedDirItem {
  title: string;
  hostPath: string;
  desc: string;
}

export interface AnCoNativeStatus {
  present: boolean;
  ok: boolean;
  action: string;
  err: string;
  runningKnown: boolean;
  running: boolean;
  containerAlive: boolean;
  frozen: boolean;
  bootCompleted: boolean;
  containerId: string;
  containerPid: number;
  instanceGen: number;
  fusionCtlRet: number;
  configCacheSynced: boolean;
  configCacheState: string;
  isuladRunning: boolean;
  s3SyncPrepared: boolean;
  s4MiteeSockReady: boolean;
  ondemandSaQuiescing: boolean;
  containerStatus: string;
  roPartMounted: boolean;
  vendorSpecMounted: boolean;
  binderfsMounted: boolean;
  ledgerMountCount: number;
  freezerKind: string;
  cgroupDir: string;
  thawLeaseActive: boolean;
  thawLeaseRemMs: number;
  brokerRunning: boolean;
  brokersDeclared: number;
  paramPrestart: string;
  paramState: string;
  p06RuntimeDirState: string;
  isulaVarLinkState: string;
  bmsOhCallerListPresent: boolean;
  hmosFusionDroiTongWhitelisted: boolean;
}

export interface AnCoFreezerStatus {
  present: boolean;
  version: string;
  state: string;
  screen: string;
  containerEnabled: boolean;
  foreground: boolean;
  rekernelSingleConsumerRespected: boolean;
  freezerBackend: string;
  frozenConfirmed: boolean;
  procCount: number;
  freezeCount: number;
  thawCount: number;
  freezeRollbackCount: number;
  lastThawLatencyUs: number;
  lastThawUnder5ms: boolean;
  deepSleepBlocked: boolean;
  hostLocksUntouched: boolean;
  activeBlockerCount: number;
  lastReason: string;
  lastError: string;
}

export interface FusionVersionParams {
  privacyVersion: string;
  presetVersion: string;
  privacyFromParam: boolean;
  presetFromParam: boolean;
}

export interface FusionPrivacyRecordPayload {
  protocolVersion: string;
  imageVersion: string;
  protocolType: number;
  operation: number;
  wlanAutoUpdate: number;
}

export interface FusionPrepareOptionPayload {
  envFlags: number;
  netType?: number;
  userId: number;
  privacyProtocol?: string;
  userProtocol?: string;
}

export interface FusionPrepareCallbackPayload {
  notifyFusionEnvStateChange: (state: number) => void;
}

export interface FusionPrivacyVerifyResult {
  ok: boolean;
  code: number;
  protocolVersion: string;
  imageVersion: string;
  persisted: boolean;
  verifiedOperation: number;
  verifiedVersion: string;
  paramEnable: string;
  paramStatus: string;
  via: string;
  message: string;
}

export interface FusionRuntimeState {
  available: boolean;
  runningStatus: number;
  containerStarted: boolean;
  envState: number;
  privacyVersion: string;
  presetVersion: string;
  privacyPersisted: boolean;
  paramEnable: string;
  paramStatus: string;
  probeSkippedIdle?: boolean;
  error: string;
}

export interface FusionRuntimeQueryOptions {
  forceProbe?: boolean;
  enableVal?: string;
  enableParamAvailable?: boolean;
  nativeStatus?: AnCoNativeStatus;
  freezerStatus?: AnCoFreezerStatus;
}

export interface AnCoCombinedStatus {
  ok: boolean;
  source: string;
  enableParamValue: string;
  containerEnabledParam: boolean;
  gmsModeParamValue: AnCoGmsMode;
  miteePayParamValue: "0" | "1";
  miteePayEnabledParam: boolean;
  autoFreeze: boolean;
  nativeStatusState: string;
  freezerStatusState: string;
  gmsOverlayStatusState: string;
  nativeStatus: AnCoNativeStatus;
  freezerStatus: AnCoFreezerStatus;
  gmsOverlayStatus: AnCoGmsOverlayStatus;
  fusionState: FusionRuntimeState;
  error: string;
}

export interface AnCoInstallDetail {
  freezerUnfrozen: boolean;
  freezerLeaseAcquired: boolean;
  containerRunning: boolean;
  pmsInstalled: boolean;
  installedRecordWritten: boolean;
  stagingCleaned: boolean;
  bmsSyncState: string;
  sa66816Synced: boolean;
  hasWarnings: boolean;
  cleanupError: string;
}

export interface AnCoInstallApkOptions {
  requestId?: string;
  allowAutoStart?: boolean; /* Reserved hook for future cold-start install transaction (P1-20) */
}

export interface AnCoTransferApkFileInfo {
  uuid: string;
  fileFd: number;
  cloudProfileFd?: number;
}

export interface AnCoTransferApkProbeResult {
  available: boolean;
  hasTransferApk: boolean;
  hasTransferApkV2: boolean;
  productionDefaultRoute: string;
  note: string;
}

export interface AnCoActionResult {
  ok: boolean;
  code: number;
  action: string;
  via: string;
  message: string;
  requestId?: string;
  errorCode?: string;
  containerNotRunning?: boolean;
  installDetail?: AnCoInstallDetail;
  rollbackAttempted?: boolean;
  rollbackOk?: boolean;
  rollbackCode?: number;
  rollbackError?: string;
  restartSubmitted?: boolean;
  newInstanceConfirmed?: boolean;
  previousContainerId?: string;
  previousPid?: number;
  previousInstanceGen?: number;
}

export interface AnCoPathValidationResult {
  ok: boolean;
  code: number;
  normalizedPath: string;
  error: string;
}

export interface AnCoInstalledApk {
  pkg: string;
  label: string;
  mainActivity: string;
  versionName: string;
  signSha256: string;
  signer: string;
  source: string;
  identityConflict?: boolean;
}

export interface AnCoListApksResult {
  ok: boolean;
  code: number;
  dirAbsent: boolean;
  dirReadError: boolean;
  listComplete: boolean;
  truncated: boolean;
  identityConflict: boolean;
  apps: AnCoInstalledApk[];
  error: string;
}

export function defaultNativeStatus(): AnCoNativeStatus {
  return {
    present: false,
    ok: false,
    action: "",
    err: "",
    runningKnown: false,
    running: false,
    containerAlive: false,
    frozen: false,
    bootCompleted: false,
    containerId: "",
    containerPid: 0,
    instanceGen: 0,
    fusionCtlRet: 0,
    configCacheSynced: false,
    configCacheState: "",
    isuladRunning: false,
    s3SyncPrepared: false,
    s4MiteeSockReady: false,
    ondemandSaQuiescing: false,
    containerStatus: "",
    roPartMounted: false,
    vendorSpecMounted: false,
    binderfsMounted: false,
    ledgerMountCount: 0,
    freezerKind: "none",
    cgroupDir: "",
    thawLeaseActive: false,
    thawLeaseRemMs: 0,
    brokerRunning: false,
    brokersDeclared: 0,
    paramPrestart: "",
    paramState: "",
    p06RuntimeDirState: "",
    isulaVarLinkState: "",
    bmsOhCallerListPresent: false,
    hmosFusionDroiTongWhitelisted: false
  };
}

export function defaultFreezerStatus(): AnCoFreezerStatus {
  return {
    present: false,
    version: "",
    state: "DISABLED",
    screen: "UNKNOWN",
    containerEnabled: false,
    foreground: false,
    rekernelSingleConsumerRespected: true,
    freezerBackend: "none",
    frozenConfirmed: false,
    procCount: 0,
    freezeCount: 0,
    thawCount: 0,
    freezeRollbackCount: 0,
    lastThawLatencyUs: 0,
    lastThawUnder5ms: true,
    deepSleepBlocked: false,
    hostLocksUntouched: true,
    activeBlockerCount: 0,
    lastReason: "",
    lastError: ""
  };
}

export function normalizeGmsMode(raw: string): AnCoGmsMode {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (s === "microg") return "microg";
  if (s === "gms") return "gms";
  return "off";
}

export function normalizeMiteePayParam(raw: string): "0" | "1" {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (s === "1" || s === "true" || s === "on") return "1";
  return "0";
}

export function formatOverlayComboKey(mode: AnCoGmsMode, s4Pay: boolean): string {
  if (mode === "off") return s4Pay ? "off+s4" : "off";
  return s4Pay ? (mode + "+s4") : mode;
}

export function formatOverlayComboSummary(mode: AnCoGmsMode, s4Pay: boolean): string {
  const key = formatOverlayComboKey(mode, s4Pay);
  const pair = "(" + mode + ", " + (s4Pay ? "1" : "0") + ") [" + key + "]";
  if (mode === "off" && !s4Pay) return pair + " 默认零挂载零常驻";
  if (mode === "off" && s4Pay) return pair + " 仅 MiTEE 支付单层只读覆层";
  if (mode === "microg" && !s4Pay) return pair + " 仅 microG 轻量只读覆层";
  if (mode === "microg" && s4Pay) return pair + " 双层只读合成 (S4 置顶 + microG)";
  if (mode === "gms" && !s4Pay) return pair + " 仅 GMS 完整只读覆层";
  return pair + " 双层只读合成 (S4 置顶 + GMS)";
}

export function isCrossGmsSignatureSwitch(prevMode: AnCoGmsMode, nextMode: AnCoGmsMode): boolean {
  return (prevMode === "microg" && nextMode === "gms") || (prevMode === "gms" && nextMode === "microg");
}

export function formatGmsModeLabel(mode: AnCoGmsMode): string {
  if (mode === "microg") return "microG 轻量覆层";
  if (mode === "gms") return "GMS 完整覆层";
  return "关闭 (零常驻)";
}

export function defaultGmsPkgInfo(): AnCoGmsPkgInfo {
  return {
    present: false,
    ready: false,
    format: "none",
    version: "",
    fileCount: 0,
    error: ""
  };
}

export function defaultGmsOverlayStatus(): AnCoGmsOverlayStatus {
  return {
    present: false,
    mode: "off",
    s4PayEnabled: false,
    combo: "off",
    active: false,
    format: "none",
    activeVersion: "",
    s4Version: "",
    canonicalSlots: 12,
    mountCount: 0,
    residualMounts: 0,
    residualLoops: 0,
    residentDaemons: 0,
    basePartitionDirty: false,
    restartRequired: false,
    rollbackClean: true,
    hostMountinfoLeaked: false,
    hardwareAttestationSpoofed: false,
    strongboxSpoofed: false,
    keyboxInjected: false,
    teeUntouched: true,
    drmHdcpUntouched: true,
    cameraDaemonUntouched: true,
    microgPkg: defaultGmsPkgInfo(),
    gmsPkg: defaultGmsPkgInfo(),
    s4PayPkg: defaultGmsPkgInfo(),
    lastAction: "init",
    lastError: ""
  };
}

export function defaultFusionRuntimeState(): FusionRuntimeState {
  return {
    available: false,
    runningStatus: FUSION_CONTAINER_STOPPED,
    containerStarted: false,
    envState: -1,
    privacyVersion: FUSION_PRIVACY_VERSION_FALLBACK,
    presetVersion: FUSION_PRESET_VERSION_FALLBACK,
    privacyPersisted: false,
    paramEnable: "",
    paramStatus: "",
    probeSkippedIdle: false,
    error: ""
  };
}

export function formatFusionRunningStatusLabel(status: number): string {
  if (status === FUSION_CONTAINER_STARTED) return "已启动";
  if (status === FUSION_CONTAINER_STOPPED) return "已停止";
  if (status === 2) return "需重启设备生效";
  if (status === 3) return "镜像更新中";
  if (status === 4) return "正在恢复重置";
  return "状态未明";
}

export function formatFusionErrorDetail(code: number, fallback: string): string {
  if (code === 1003) {
    return "系统服务授权校验未通过，请确认在主用户系统设置权限下运行";
  }
  if (code === 1013) {
    return "需要重启设备完成安卓兼容环境初始化，重启后即可正常开启";
  }
  if (code === 1020) {
    return "请先同意安卓兼容环境隐私协议后再开启";
  }
  if (code === 1027) {
    return "设备可用存储空间不足 500 MB，请清理空间后再试";
  }
  return fallback;
}

export function defaultCombinedStatus(): AnCoCombinedStatus {
  return {
    ok: true,
    source: "none",
    enableParamValue: "0",
    containerEnabledParam: false,
    gmsModeParamValue: "off",
    miteePayParamValue: "0",
    miteePayEnabledParam: false,
    autoFreeze: true,
    nativeStatusState: "absent",
    freezerStatusState: "absent",
    gmsOverlayStatusState: "absent",
    nativeStatus: defaultNativeStatus(),
    freezerStatus: defaultFreezerStatus(),
    gmsOverlayStatus: defaultGmsOverlayStatus(),
    fusionState: defaultFusionRuntimeState(),
    error: ""
  };
}

function safeJsonParse(raw: string): any {
  try {
    if (!raw || typeof raw !== "string") return null;
    return JSON.parse(raw);
  } catch (_e) {
    return null;
  }
}

function safeNum(v: any, fallback: number): number {
  if (typeof v === "number" && !Number.isNaN(v) && Number.isFinite(v)) {
    return v;
  }
  return fallback;
}

function safeStr(v: any, fallback: string): string {
  return typeof v === "string" ? v : fallback;
}

function extractNapiErrorCode(err: any, fallback: number): number {
  if (typeof err === "number" && Number.isFinite(err)) {
    return err | 0;
  }
  if (err && typeof err === "object") {
    if (typeof err.code === "number" && Number.isFinite(err.code)) {
      return err.code | 0;
    }
    if (typeof err.code === "string") {
      const parsed = Number.parseInt(err.code, 10);
      if (!Number.isNaN(parsed)) return parsed;
    }
  }
  return fallback;
}

/* P0-02 Fail-Closed return-code parser: NEVER coerce undefined/null/NaN/non-integer to 0! */
export function parseStrictNapiReturnCode(ret: any): { valid: boolean; code: number } {
  if (typeof ret === "number" && Number.isFinite(ret) && Math.floor(ret) === ret) {
    return { valid: true, code: ret };
  }
  return { valid: false, code: -74 };
}

function isShellMetaCode(cc: number): boolean {
  if (cc < 0x20 || cc === 0x7F) return true;
  const ch = String.fromCharCode(cc);
  return "\\;|&`$<>'\"(){}[]*?!~".indexOf(ch) >= 0;
}

function utf8ByteLength(s: string): number {
  let bytes = 0;
  for (let i = 0; i < s.length; ++i) {
    const cp = s.charCodeAt(i);
    if (cp <= 0x7F) {
      bytes += 1;
    } else if (cp <= 0x7FF) {
      bytes += 2;
    } else if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.length) {
      const lo = s.charCodeAt(i + 1);
      if (lo >= 0xDC00 && lo <= 0xDFFF) {
        bytes += 4;
        i++;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

export function validateApkInputPath(rawInput: string): AnCoPathValidationResult {
  const trimmed = typeof rawInput === "string" ? rawInput.trim() : "";
  if (trimmed.length === 0) {
    return { ok: false, code: -22, normalizedPath: "", error: "请先选择或输入 .apk 安装包路径" };
  }
  if (utf8ByteLength(trimmed) > 1023) {
    return { ok: false, code: -36, normalizedPath: "", error: "APK 路径超过 1023 字节上限" };
  }
  if (trimmed.indexOf("?") >= 0 || trimmed.indexOf("#") >= 0) {
    return { ok: false, code: -22, normalizedPath: "", error: "APK 路径禁止包含查询参数或锚点字符" };
  }

  let candidate = trimmed;
  if (trimmed.indexOf("file://") === 0) {
    const rest = trimmed.substring(7);
    if (rest.indexOf("..") >= 0 || rest.indexOf("\\") >= 0) {
      return { ok: false, code: -13, normalizedPath: "", error: "拒绝包含路径穿越的 file:// URI" };
    }
    const lowerRest = rest.toLowerCase();
    if (lowerRest.indexOf("%2e") >= 0 || lowerRest.indexOf("%2f") >= 0 ||
        lowerRest.indexOf("%5c") >= 0 || lowerRest.indexOf("%00") >= 0 ||
        lowerRest.indexOf("%25") >= 0) {
      return { ok: false, code: -13, normalizedPath: "", error: "拒绝包含编码路径穿越或空字节的 URI" };
    }
    let decoded = "";
    try {
      decoded = decodeURIComponent(rest);
    } catch (_e) {
      return { ok: false, code: -22, normalizedPath: "", error: "URI 百分号编码非法" };
    }
    if (decoded.indexOf("/") === 0) {
      candidate = decoded;
    } else {
      const sl = decoded.indexOf("/");
      if (sl <= 0 || sl + 1 >= decoded.length) {
        return { ok: false, code: -22, normalizedPath: "", error: "file:// URI 缺少有效文件路径" };
      }
      const auth = decoded.substring(0, sl);
      const pathPart = decoded.substring(sl + 1);
      if (auth === "docs") {
        if (pathPart.indexOf("storage/Users/currentUser/") === 0 ||
            pathPart.indexOf("storage/media/100/local/files/") === 0) {
          candidate = "/" + pathPart;
        } else {
          candidate = "/storage/Users/currentUser/" + pathPart;
        }
      } else if (auth === "media") {
        if (pathPart.indexOf("storage/media/100/local/files/") === 0) {
          candidate = "/" + pathPart;
        } else {
          candidate = "/storage/media/100/local/files/" + pathPart;
        }
      } else {
        candidate = "/" + pathPart;
      }
    }
  }

  if (candidate.indexOf("/") !== 0) {
    return { ok: false, code: -13, normalizedPath: "", error: "APK 路径必须为绝对路径或 file:// URI" };
  }
  if (utf8ByteLength(candidate) > 1023) {
    return { ok: false, code: -36, normalizedPath: "", error: "规范化后 APK 路径超过 1023 字节上限" };
  }
  if (candidate.indexOf("..") >= 0 || candidate.indexOf("//") >= 0) {
    return { ok: false, code: -13, normalizedPath: "", error: "拒绝包含路径穿越 (..) 或连续斜杠的路径" };
  }
  for (let i = 0; i < candidate.length; ++i) {
    if (isShellMetaCode(candidate.charCodeAt(i))) {
      return { ok: false, code: -22, normalizedPath: "", error: "APK 路径包含非法控制符或不支持的特殊符号" };
    }
  }
  const segs = candidate.split("/");
  for (let i = 1; i < segs.length; ++i) {
    if (segs[i] === "." || segs[i] === ".." || segs[i].length === 0) {
      return { ok: false, code: -13, normalizedPath: "", error: "拒绝包含空段或相对目录段的路径" };
    }
  }
  const base = segs[segs.length - 1];
  if (utf8ByteLength(base) > 255) {
    return { ok: false, code: -36, normalizedPath: "", error: "APK 文件名超过 255 字节上限" };
  }
  if (base.length <= 4 || base.toLowerCase().substring(base.length - 4) !== ".apk") {
    return { ok: false, code: -22, normalizedPath: "", error: "仅允许有效的 .apk 后缀安装包" };
  }
  return { ok: true, code: 0, normalizedPath: candidate, error: "" };
}

export function validateAndroidPkgName(rawPkg: string): AnCoPathValidationResult {
  const pkg = typeof rawPkg === "string" ? rawPkg.trim() : "";
  if (pkg.length < 3 || pkg.length > 180) {
    return { ok: false, code: -22, normalizedPath: "", error: "Android 包名长度需在 3..180 字节内" };
  }
  if (pkg.indexOf("..") >= 0) {
    return { ok: false, code: -22, normalizedPath: "", error: "Android 包名禁止包含连续点号" };
  }
  const segs = pkg.split(".");
  if (segs.length < 2) {
    return { ok: false, code: -22, normalizedPath: "", error: "Android 包名至少包含两段 (如 com.example.app)" };
  }
  for (let i = 0; i < segs.length; ++i) {
    const s = segs[i];
    if (s.length === 0) {
      return { ok: false, code: -22, normalizedPath: "", error: "Android 包名分段不能为空" };
    }
    const c0 = s.charCodeAt(0);
    const firstAlpha = (c0 >= 65 && c0 <= 90) || (c0 >= 97 && c0 <= 122);
    if (!firstAlpha) {
      return { ok: false, code: -22, normalizedPath: "", error: "Android 包名每段必须以字母开头" };
    }
    for (let j = 1; j < s.length; ++j) {
      const c = s.charCodeAt(j);
      const okChar = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
        (c >= 48 && c <= 57) || c === 95;
      if (!okChar) {
        return { ok: false, code: -22, normalizedPath: "", error: "Android 包名仅允许字母、数字、下划线与点号" };
      }
    }
  }
  const protectedPkgs: string[] = [
    "android",
    "com.android.systemui",
    "com.android.shell",
    "com.android.settings",
    "com.android.providers.settings",
    "com.android.providers.media",
    "com.huawei.hmos.settings",
    "org.paeoniaos.device.services"
  ];
  for (let i = 0; i < protectedPkgs.length; ++i) {
    if (pkg === protectedPkgs[i]) {
      return { ok: false, code: -1, normalizedPath: "", error: "禁止卸载容器或系统核心受保护包" };
    }
  }
  return { ok: true, code: 0, normalizedPath: pkg, error: "" };
}

export function parseAnCoCombinedStatusJson(
  raw: string,
  enableParamVal: string,
  gmsModeParamVal: string = "off",
  miteePayParamVal: string = "0"
): AnCoCombinedStatus {
  const out = defaultCombinedStatus();
  out.enableParamValue = enableParamVal === "1" ? "1" : "0";
  out.containerEnabledParam = out.enableParamValue === "1";
  out.gmsModeParamValue = normalizeGmsMode(gmsModeParamVal);
  out.miteePayParamValue = normalizeMiteePayParam(miteePayParamVal);
  out.miteePayEnabledParam = out.miteePayParamValue === "1";

  const p = safeJsonParse(raw);
  if (!p || typeof p !== "object") {
    hilog.warn(0xD100, "AnCoBridge", "parseAnCoCombinedStatusJson failed");
    out.ok = false;
    out.error = "未能读取容器状态，请稍后重试";
    return out;
  }

  out.ok = p.ok === true;
  out.source = safeStr(p.source, "direct");
  out.autoFreeze = p.autoFreeze === undefined ? true : Boolean(p.autoFreeze);
  out.nativeStatusState = safeStr(p.nativeStatusState, "absent");
  out.freezerStatusState = safeStr(p.freezerStatusState, "absent");
  out.gmsOverlayStatusState = safeStr(p.gmsOverlayStatusState, "absent");
  out.error = safeStr(p.error, "");

  if (p.nativeStatus && typeof p.nativeStatus === "object") {
    const n = p.nativeStatus;
    out.nativeStatus = {
      present: true,
      ok: Boolean(n.ok === true),
      action: safeStr(n.action, ""),
      err: typeof n.err === "string" ? n.err : "invalid_err",
      runningKnown: typeof n.running === "boolean" &&
        !(n.running === false && (n.container_alive === true || n.boot_completed === true ||
          [n.state, n.param_state, n.lifecycle_state].some(v => typeof v === "string" && /^running$/i.test(v)))),
      running: n.running === true,
      containerAlive: Boolean(n.container_alive === true),
      frozen: Boolean(n.frozen === true),
      bootCompleted: Boolean(n.boot_completed === true),
      containerId: validContainerId(n.container_id) ? n.container_id : "",
      containerPid: validAnchor(n.container_pid) ? n.container_pid : 0,
      instanceGen: validAnchor(n.instance_gen) ? n.instance_gen : 0,
      fusionCtlRet: Number.isSafeInteger(n.fusion_ctl_ret) ? n.fusion_ctl_ret : -74,
      configCacheSynced: Boolean(n.config_cache_synced === true),
      configCacheState: safeStr(n.config_cache_state, ""),
      isuladRunning: Boolean(n.isulad_running === true),
      s3SyncPrepared: Boolean(n.s3_sync_prepared === true),
      s4MiteeSockReady: Boolean(n.s4_mitee_sock_ready === true),
      ondemandSaQuiescing: transitionUnsafe(n),
      containerStatus: safeStr(n.container_status, ""),
      roPartMounted: Boolean(n.ro_part_mounted),
      vendorSpecMounted: Boolean(n.vendor_spec_mounted),
      binderfsMounted: Boolean(n.binderfs_mounted),
      ledgerMountCount: safeNum(n.ledger_mount_count, 0),
      freezerKind: safeStr(n.freezer_kind, "none"),
      cgroupDir: safeStr(n.cgroup_dir, ""),
      thawLeaseActive: Boolean(n.thaw_lease_active),
      thawLeaseRemMs: safeNum(n.thaw_lease_rem_ms, 0),
      brokerRunning: Boolean(n.broker_running),
      brokersDeclared: safeNum(n.brokers_declared, 0),
      paramPrestart: safeStr(n.param_prestart, ""),
      paramState: safeStr(n.param_state, ""),
      p06RuntimeDirState: safeStr(n.p06_runtime_dir_state, ""),
      isulaVarLinkState: safeStr(n.isula_var_link_state, ""),
      bmsOhCallerListPresent: Boolean(n.bms_oh_caller_list_present === true),
      hmosFusionDroiTongWhitelisted: Boolean(n.hmos_fusion_droi_tong_whitelisted === true)
    };
  }

  if (p.freezerStatus && typeof p.freezerStatus === "object") {
    const f = p.freezerStatus;
    const wl = (f.wakelock_audit && typeof f.wakelock_audit === "object") ? f.wakelock_audit : null;
    out.freezerStatus = {
      present: true,
      version: safeStr(f.version, ""),
      state: safeStr(f.state, "DISABLED"),
      screen: safeStr(f.screen, "UNKNOWN"),
      containerEnabled: Boolean(f.container_enabled),
      foreground: Boolean(f.foreground),
      rekernelSingleConsumerRespected: f.rekernel_single_consumer_respected === undefined
        ? true
        : Boolean(f.rekernel_single_consumer_respected),
      freezerBackend: safeStr(f.freezer_backend, "none"),
      frozenConfirmed: Boolean(f.frozen_confirmed),
      procCount: safeNum(f.proc_count, 0),
      freezeCount: safeNum(f.freeze_count, 0),
      thawCount: safeNum(f.thaw_count, 0),
      freezeRollbackCount: safeNum(f.freeze_rollback_count, 0),
      lastThawLatencyUs: safeNum(f.last_thaw_latency_us, 0),
      lastThawUnder5ms: f.last_thaw_under_5ms === undefined ? true : Boolean(f.last_thaw_under_5ms),
      deepSleepBlocked: wl ? Boolean(wl.deep_sleep_blocked) : false,
      hostLocksUntouched: wl && wl.host_locks_untouched !== undefined ? Boolean(wl.host_locks_untouched) : true,
      activeBlockerCount: wl ? safeNum(wl.active_blocker_count, 0) : 0,
      lastReason: safeStr(f.last_reason, ""),
      lastError: safeStr(f.last_error, "")
    };
  }

  if (p.gmsOverlayStatus && typeof p.gmsOverlayStatus === "object") {
    const g = p.gmsOverlayStatus;
    const fc = (g.fail_closed && typeof g.fail_closed === "object") ? g.fail_closed : null;
    const pkgs = (g.packages && typeof g.packages === "object") ? g.packages : null;
    const parsePkg = (rawPkg: any): AnCoGmsPkgInfo => {
      if (!rawPkg || typeof rawPkg !== "object") return defaultGmsPkgInfo();
      return {
        present: Boolean(rawPkg.present),
        ready: Boolean(rawPkg.ready),
        format: safeStr(rawPkg.format, "none"),
        version: safeStr(rawPkg.version, ""),
        fileCount: safeNum(rawPkg.file_count, 0),
        error: safeStr(rawPkg.error, "")
      };
    };
    const parsedMode: AnCoGmsMode = normalizeGmsMode(safeStr(g.mode, "off"));
    const parsedS4Pay: boolean = g.s4_pay_enabled !== undefined
      ? Boolean(g.s4_pay_enabled)
      : out.miteePayEnabledParam;
    const derivedCombo = formatOverlayComboKey(parsedMode, parsedS4Pay);
    out.gmsOverlayStatus = {
      present: true,
      mode: parsedMode,
      s4PayEnabled: parsedS4Pay,
      combo: safeStr(g.combo, derivedCombo) || derivedCombo,
      active: Boolean(g.active),
      format: safeStr(g.format, "none"),
      activeVersion: safeStr(g.active_version, ""),
      s4Version: safeStr(g.s4_version, ""),
      canonicalSlots: safeNum(g.canonical_slots, 12),
      mountCount: safeNum(g.mount_count, 0),
      residualMounts: safeNum(g.residual_mounts, 0),
      residualLoops: safeNum(g.residual_loops, 0),
      residentDaemons: safeNum(g.resident_daemons, 0),
      basePartitionDirty: Boolean(g.base_partition_dirty),
      restartRequired: Boolean(g.restart_required),
      rollbackClean: g.rollback_clean === undefined ? true : Boolean(g.rollback_clean),
      hostMountinfoLeaked: Boolean(g.host_mountinfo_leaked),
      hardwareAttestationSpoofed: fc ? Boolean(fc.hardware_attestation_spoofed) : false,
      strongboxSpoofed: fc ? Boolean(fc.strongbox_spoofed) : false,
      keyboxInjected: fc ? Boolean(fc.keybox_injected) : false,
      teeUntouched: fc && fc.tee_untouched !== undefined ? Boolean(fc.tee_untouched) : true,
      drmHdcpUntouched: fc && fc.drm_hdcp_untouched !== undefined ? Boolean(fc.drm_hdcp_untouched) : true,
      cameraDaemonUntouched: fc && fc.camera_daemon_untouched !== undefined ? Boolean(fc.camera_daemon_untouched) : true,
      microgPkg: parsePkg(pkgs ? pkgs.microg : null),
      gmsPkg: parsePkg(pkgs ? pkgs.gms : null),
      s4PayPkg: parsePkg(pkgs ? pkgs.s4_pay : null),
      lastAction: safeStr(g.last_action, "status"),
      lastError: safeStr(g.last_error, "")
    };
  }
  return out;
}

export function formatFreezerStateLabel(state: string): string {
  if (state === "FROZEN") return "已冻结省电";
  if (state === "FOREGROUND") return "前台运行中";
  if (state === "BACKGROUND_GRACE") return "后台宽限倒计时";
  if (state === "THAWING") return "瞬时解冻中";
  if (state === "ROLLBACK_COOLDOWN") return "阻塞回退冷却";
  return "未激活 (零常驻)";
}

/* P0-02: Process-wide module-level shared lifecycle lock & transaction epoch!
 * Eliminates cross-instance races between ControlBridge and AnCoPlanBPage (each creating
 * its own AnCoBridge instance). */
function validAnchor(value: any): boolean {
  return Number.isSafeInteger(value) && value > 0;
}

function validContainerId(value: any): boolean {
  return typeof value === "string" && /^[A-Za-z0-9_.-]{1,95}$/.test(value);
}

function transitionUnsafe(n: any): boolean {
  return [n.stopping, n.quiescing, n.ondemand_sa_quiescing, n.stop_failed, n.dry_run]
    .some(v => v !== undefined && v !== false) || (n.last_stop_rc !== undefined && n.last_stop_rc !== 0) ||
    [n.action, n.param_state, n.state, n.lifecycle_state, n.container_status].some(v =>
      v !== undefined && (typeof v !== "string" || /^(stopping|quiescing|failed|stop_failed|error)$/i.test(v)));
}

export function classifyGmsCertificate(pkg: string, digest: string): string {
  if (typeof digest !== "string" || !/^([a-f0-9]{64}|([a-f0-9]{2}:){31}[a-f0-9]{2})$/i.test(digest)) return "unknown";
  const d = digest.replace(/:/g, "").toLowerCase();
  const core = pkg === "com.google.android.gms";
  const store = pkg === "com.android.vending";
  if ((core || store) && d === "9bd06727e62796c0130eb6dab39b73157451582cbd138e86c468acc395d14165") return "microg";
  if ((core && d === "5f2391277b1dbd489000467e4c2fa6af802430080457dce2f618992e9dfb5402") ||
      (store && d === "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83") ||
      (pkg === "com.google.android.gsf" && d === "7ce83c1b71f3d572fed04c8d40c5cb10ff75e6d87d9df6fbd53f0468c2905053")) return "gms";
  return "unknown";
}

const PREPARE_TIMEOUT_MS = 30000;
let cancelPreparation: (() => void) | undefined;
let sharedLifecycleSeq: number = 0;
let sharedLifecycleEpoch: number = 0;
let sharedActiveLifecycleReqId: string = "";
let sharedActiveLifecycleOp: string = "";
let sharedDeferredLockReqId: string = "";
let sharedEnableTxEpoch: number = 0;
let latestEnableRollbackEpoch: number = 0;
let inFlightEnablePromise: Promise<any> | null = null;
let inFlightEnableEpoch: number = 0;
let enableControlQueue: Promise<void> = Promise.resolve();

function nextEnableTxEpoch(): number {
  const nowBase = Math.max(1, Math.floor(Date.now())) * 1000;
  sharedEnableTxEpoch = Math.max(sharedEnableTxEpoch + 1, nowBase);
  return sharedEnableTxEpoch;
}

export function getActiveLifecycleLockInfo(): {
  active: boolean;
  reqId: string;
  op: string;
  epoch: number;
} {
  const hasLock = sharedActiveLifecycleReqId.length > 0;
  const hasInFlightEnable = inFlightEnablePromise !== null;
  return {
    active: hasLock || hasInFlightEnable,
    reqId: sharedActiveLifecycleReqId,
    op: hasLock ? sharedActiveLifecycleOp : (hasInFlightEnable ? "in_flight_enable_pending" : ""),
    epoch: sharedLifecycleEpoch
  };
}

export function resetSharedLifecycleLockForTest(): void {
  sharedActiveLifecycleReqId = "";
  sharedActiveLifecycleOp = "";
  sharedDeferredLockReqId = "";
  inFlightEnablePromise = null;
  inFlightEnableEpoch = 0;
  latestEnableRollbackEpoch = 0;
  enableControlQueue = Promise.resolve();
  sharedLifecycleEpoch += 1;
}

export class AnCoBridge {
  private nextLifecycleReqId(op: string): string {
    sharedLifecycleSeq += 1;
    return "anco-" + op + "-" + String(sharedLifecycleSeq);
  }

  private tryAcquireLifecycleLock(op: string): { ok: boolean; reqId: string; epoch: number; busyWith: string } {
    if (sharedActiveLifecycleReqId.length > 0 || inFlightEnablePromise !== null) {
      return {
        ok: false,
        reqId: "",
        epoch: sharedLifecycleEpoch,
        busyWith: sharedActiveLifecycleReqId.length > 0
          ? (sharedActiveLifecycleReqId + " (" + sharedActiveLifecycleOp + ")")
          : "in_flight_enable_pending"
      };
    }
    const reqId = this.nextLifecycleReqId(op);
    sharedLifecycleEpoch += 1;
    sharedActiveLifecycleReqId = reqId;
    sharedActiveLifecycleOp = op;
    return { ok: true, reqId, epoch: sharedLifecycleEpoch, busyWith: "" };
  }

  private releaseLifecycleLock(reqId: string, forceDeferred: boolean = false): void {
    if (!forceDeferred && sharedDeferredLockReqId === reqId) {
      return;
    }
    if (sharedDeferredLockReqId === reqId) {
      sharedDeferredLockReqId = "";
    }
    if (sharedActiveLifecycleReqId === reqId) {
      sharedActiveLifecycleReqId = "";
      sharedActiveLifecycleOp = "";
    }
  }

  private isLifecycleReqActive(reqId: string, epoch: number): boolean {
    return reqId.length > 0 && sharedActiveLifecycleReqId === reqId && sharedLifecycleEpoch === epoch;
  }

  cancelPendingPreparation(): void {
    if (cancelPreparation) cancelPreparation();
  }

  private async boundedTimeout<T>(work: Promise<T>, timeoutMs: number): Promise<T> {
    let timer: any;
    try {
      return await Promise.race([work, new Promise<T>((_resolve, reject) => {
        timer = setTimeout(() => reject({ code: -110 }), Math.max(0, timeoutMs));
      })]);
    } finally {
      clearTimeout(timer);
    }
  }

  private async boundedPreparation<T>(work: Promise<T>, timeoutMs: number): Promise<T> {
    let timer: any;
    try {
      return await Promise.race([work, new Promise<T>((_resolve, reject) => {
        cancelPreparation = () => reject({ code: -125 });
        timer = setTimeout(() => reject({ code: -110 }), Math.max(0, timeoutMs));
      })]);
    } finally {
      clearTimeout(timer);
      cancelPreparation = undefined;
    }
  }

  private async syncEnableParamStrictAsync(
    enable: boolean,
    reqId: string,
    txEpoch?: number
  ): Promise<{ ok: boolean; code: number; via: string; message: string }> {
    const targetVal = enable ? "1" : "0";
    const action = enable ? "enable" : "disable";
    if (enable && typeof txEpoch === "number" && txEpoch > 0 && txEpoch <= latestEnableRollbackEpoch) {
      hilog.warn(0xD100, "AnCoBridge", "syncEnableParamStrictAsync stale_enable_epoch=%{public}d", txEpoch);
      return {
        ok: false,
        code: -125,
        via: "lifecycle_guard",
        message: "本次开启请求已取消，请重新操作"
      };
    }
    try {
      const sp: any = systemParameterEnhance;
      if (sp && typeof sp.setSync === "function") {
        sp.setSync(ANCO_ENABLE_PARAM_KEY, targetVal);
        if (!enable) {
          const chk = this.readEnableParamDetailed();
          if (chk.available && chk.value !== "0") {
            throw new Error("disable_verify_mismatch");
          }
        }
        return { ok: true, code: 0, via: "systemParameterEnhance", message: "参数屏障同步成功" };
      }
    } catch (_e) {
      /* On .130 DAC (root:shell:0664), fall back to privileged dijun_ctrl_agent IPC and check its rc! */
    }
    const ctlRes = await this.dispatchControlAsync(action, reqId, txEpoch);
    if (ctlRes.ok && ctlRes.code === 0) {
      if (!enable) {
        const chk = this.readEnableParamDetailed();
        if (chk.available && chk.value !== "0") {
          hilog.warn(0xD100, "AnCoBridge", "disable verify mismatch after agent call");
          return {
            ok: false,
            code: -5,
            via: ctlRes.via || "ctrl_agent",
            message: "关闭操作未完全生效，请稍后重试"
          };
        }
      }
      return { ok: true, code: 0, via: ctlRes.via || "ctrl_agent", message: ctlRes.message };
    }
    hilog.warn(0xD100, "AnCoBridge", "syncEnableParamStrictAsync failed key=%{public}s val=%{public}s msg=%{public}s",
      ANCO_ENABLE_PARAM_KEY, targetVal, ctlRes.message);
    return {
      ok: false,
      code: ctlRes.code !== 0 ? ctlRes.code : -5,
      via: ctlRes.via || "ctrl_agent",
      message: "更新安卓环境开关失败，请稍后重试"
    };
  }

  private async rollbackEnableAsync(
    previous: string,
    reqId: string,
    txEpoch?: number
  ): Promise<{ ok: boolean; code: number; message: string }> {
    if (previous === "1") return { ok: true, code: 0, message: "" };
    const ep = (typeof txEpoch === "number" && txEpoch > 0) ? txEpoch : nextEnableTxEpoch();
    latestEnableRollbackEpoch = Math.max(latestEnableRollbackEpoch, ep);
    try {
      return await this.boundedTimeout(this.syncEnableParamStrictAsync(false, reqId, ep), PREPARE_TIMEOUT_MS);
    } catch (err) {
      return { ok: false, code: extractNapiErrorCode(err, -110), message: "无法确认启动参数已回滚" };
    }
  }

  private isPrepareTransitionActive(): boolean {
    const nativeActive = this.readSysParamRaw(ANCO_NATIVE_ACTIVE_KEY);
    const ctlPrestart = this.readSysParamRaw(FUSION_CTL_PRESTART_KEY);
    const rgmState = this.readSysParamRaw(RGM_STATE_HMOS_KEY);
    return (
      this.isActiveStatusParam(nativeActive.value) ||
      this.isActiveStatusParam(ctlPrestart.value) ||
      /^(starting|creating|preparing)$/i.test((rgmState.value || "").trim())
    );
  }

  private async sleepInterruptibleMs(ms: number, reqId: string, epoch: number): Promise<boolean> {
    if (ms <= 0) return this.isLifecycleReqActive(reqId, epoch);
    await new Promise<void>((resolve) => {
      setTimeout(() => resolve(), ms);
    });
    return this.isLifecycleReqActive(reqId, epoch);
  }

  private async verifyPrepareBarrierReadyAsync(
    before: number,
    started: number,
    reqId: string,
    epoch: number,
    deadlineMs?: number
  ): Promise<{ ok: boolean; code: number; message: string }> {
    const fm = this.getFusionNapiModule();
    if (!fm || typeof fm.getEnvState !== "function") {
      hilog.warn(0xD100, "AnCoBridge", "verifyPrepareBarrierReadyAsync missing getEnvState");
      return {
        ok: false,
        code: -38,
        message: "系统融合服务未就绪，请稍后重试"
      };
    }
    if (!ctrlNative || typeof ctrlNative.ancoGetStatusAsync !== "function") {
      hilog.warn(0xD100, "AnCoBridge", "verifyPrepareBarrierReadyAsync missing ancoGetStatusAsync");
      return {
        ok: false,
        code: -38,
        message: "容器状态查询服务暂不可用，请稍后重试"
      };
    }

    const effectiveDeadline = (typeof deadlineMs === "number" && deadlineMs > 0)
      ? Math.min(deadlineMs, Date.now() + 25000)
      : (Date.now() + 25000);
    const basePollStepMs = 150;
    const maxPolls = 80;

    for (let attempt = 0; attempt < maxPolls; ++attempt) {
      if (!this.isLifecycleReqActive(reqId, epoch)) {
        return { ok: false, code: -125, message: "准备事务已失效" };
      }

      const pollStepMs = Math.min(500, basePollStepMs + Math.min(attempt, 7) * 50);
      const remainingMs = effectiveDeadline - Date.now();
      const hasRetryBudget = (attempt + 1 < maxPolls) && (remainingMs > 10);
      const sleepMs = Math.max(10, Math.min(pollStepMs, remainingMs));
      const transitionActive = this.isPrepareTransitionActive();
      const canRetry = transitionActive && hasRetryBudget;

      /* 1. Verify official fusion environment state:
       *    allow bounded backoff retry for 0 (while transitionActive) and 30 (extracting/rebuilding
       *    aligned with dijun-anco-opt1-ctl.sh env_state=30); succeed ONLY on ready state 1 or 2! */
      try {
        const envRaw: any = await fm.getEnvState(FUSION_OS_TYPE_HMOS);
        const parsedEnv = parseStrictNapiReturnCode(envRaw);
        if (!parsedEnv.valid || !isKnownReadyFusionEnvState(parsedEnv.code)) {
          const isExtracting = parsedEnv.valid && parsedEnv.code === FUSION_ENV_STATE_EXTRACTING;
          const isZeroTransitional = parsedEnv.valid && parsedEnv.code === 0 && transitionActive;
          if ((isZeroTransitional || isExtracting) && hasRetryBudget) {
            const alive = await this.sleepInterruptibleMs(sleepMs, reqId, epoch);
            if (!alive) return { ok: false, code: -125, message: "准备事务已失效" };
            continue;
          }
          if (isExtracting) {
            hilog.warn(0xD100, "AnCoBridge", "getEnvState extracting_timeout=%{public}s", String(envRaw));
            return {
              ok: false,
              code: -110,
              message: "安卓运行环境解压或重建超时，已中止启动，请稍后重试"
            };
          }
          const failCode = !parsedEnv.valid ? -74 : (parsedEnv.code < 0 ? parsedEnv.code : -11);
          hilog.warn(0xD100, "AnCoBridge", "getEnvState non-ready=%{public}s", String(envRaw));
          return {
            ok: false,
            code: failCode,
            message: "安卓运行环境尚未准备就绪，请稍后重试"
          };
        }
      } catch (err) {
        const code = extractNapiErrorCode(err, -1);
        return {
          ok: false,
          code,
          message: formatFusionErrorDetail(code, "安卓运行环境核验异常，请稍后重试")
        };
      }

      if (!this.isLifecycleReqActive(reqId, epoch)) {
        return { ok: false, code: -125, message: "准备事务已失效" };
      }

      /* 2. Strict Fail-Closed native status & prepare-barrier verification with bounded prestart/isulad convergence.
       * Deterministic errors fail immediately; only live init prestart/ctl_start convergence polls within deadline. */
      let raw = "";
      try {
        raw = String(await ctrlNative.ancoGetStatusAsync() || "");
      } catch (err) {
        const code = extractNapiErrorCode(err, -1);
        hilog.warn(0xD100, "AnCoBridge", "ancoGetStatusAsync threw code=%{public}d", code);
        return {
          ok: false,
          code,
          message: "读取容器运行状态失败，请稍后重试"
        };
      }
      const p = safeJsonParse(raw);
      if (!p || typeof p !== "object" || p.ok !== true) {
        hilog.warn(0xD100, "AnCoBridge", "ancoGetStatusAsync invalid payload");
        return {
          ok: false,
          code: -74,
          message: "容器状态返回异常，请稍后重试"
        };
      }
      const ns = safeStr(p.nativeStatusState, "absent");
      if (ns === "absent" && canRetry) {
        const alive = await this.sleepInterruptibleMs(sleepMs, reqId, epoch);
        if (!alive) return { ok: false, code: -125, message: "准备事务已失效" };
        continue;
      }
      if (ns !== "ok") {
        const nsCode = ns === "absent" ? -2 : (ns === "denied" ? -13 : -74);
        hilog.warn(0xD100, "AnCoBridge", "anco_native_status state=%{public}s", ns);
        return {
          ok: false,
          code: nsCode,
          message: "安卓运行环境仍在准备中，请稍后再试"
        };
      }
      const gs = safeStr(p.gmsOverlayStatusState, "absent");
      if (gs === "invalid" || gs === "symlink" || gs === "oversized" || gs === "denied") {
        hilog.warn(0xD100, "AnCoBridge", "gmsOverlayStatusState=%{public}s", gs);
        return {
          ok: false,
          code: gs === "denied" ? -13 : -74,
          message: "扩展服务配置状态异常，已中止启动"
        };
      }
      const n = (p.nativeStatus && typeof p.nativeStatus === "object") ? p.nativeStatus : null;
      if (!n) {
        hilog.warn(0xD100, "AnCoBridge", "nativeStatus missing in status payload");
        return {
          ok: false,
          code: -2,
          message: "暂未获取到容器启动回执，请稍后重试"
        };
      }

      /* b000029 T5 P1-4: Check staleReceipt BEFORE checking n.ok/n.err/transitionUnsafe so a
       * leftover failed receipt from a previous stop/error does not trigger premature snapback
       * while init prestart / ctl_start is actively overwriting anco_native_status.json. */
      const stamp = p.nativeStatusMtimeMs;
      const staleReceipt = !validAnchor(stamp) || stamp <= before || stamp < started;
      if (staleReceipt && canRetry && p.source !== "direct_denied") {
        const alive = await this.sleepInterruptibleMs(sleepMs, reqId, epoch);
        if (!alive) return { ok: false, code: -125, message: "准备事务已失效" };
        continue;
      }

      if (n.ok !== true) {
        const errDetail = safeStr(n.err, "status_ok_false");
        hilog.warn(0xD100, "AnCoBridge", "nativeStatus ok=false err=%{public}s", errDetail);
        return {
          ok: false,
          code: -5,
          message: "安卓运行环境准备未完成，请稍后重试"
        };
      }
      const nativeErr = safeStr(n.err, "");
      if (nativeErr.length > 0) {
        hilog.warn(0xD100, "AnCoBridge", "nativeStatus err=%{public}s", nativeErr);
        return {
          ok: false,
          code: -5,
          message: "安卓运行环境准备受阻，请稍后重试"
        };
      }
      if (transitionUnsafe(n)) {
        return {
          ok: false,
          code: -16,
          message: "正在处理上一次操作，请稍候重试"
        };
      }

      const isPrepAction = (
        n.action === "sync_config_cache" ||
        n.action === "prepareEnv" ||
        n.action === "prepare_env" ||
        n.action === "start"
      );
      const preStartLiveViolation = (
        n.action !== "start" &&
        (n.running !== false || n.container_alive === true ||
         n.boot_completed === true || /^running$/i.test(n.container_status))
      );
      if (staleReceipt || stamp > Date.now() ||
          (n.timestamp_ms !== undefined && (!validAnchor(n.timestamp_ms) || n.timestamp_ms < started || n.timestamp_ms > Date.now())) ||
          (n.request_id !== undefined && n.request_id !== reqId) || p.source === "direct_denied" ||
          !isPrepAction ||
          n.err !== "" || n.fusion_ctl_ret !== 0 || preStartLiveViolation) {
        return { ok: false, code: -11, message: "缺少本次准备成功的新回执，已中止启动" };
      }

      if (n.config_cache_synced !== true) {
        if (canRetry) {
          const alive = await this.sleepInterruptibleMs(sleepMs, reqId, epoch);
          if (!alive) return { ok: false, code: -125, message: "准备事务已失效" };
          continue;
        }
        hilog.warn(0xD100, "AnCoBridge", "config_cache_synced not ready");
        return {
          ok: false,
          code: -11,
          message: "安卓运行环境仍在准备中，请稍后再试"
        };
      }
      if (n.isulad_running !== true) {
        if (canRetry) {
          const alive = await this.sleepInterruptibleMs(sleepMs, reqId, epoch);
          if (!alive) return { ok: false, code: -125, message: "准备事务已失效" };
          continue;
        }
        hilog.warn(0xD100, "AnCoBridge", "isulad_running not ready");
        return {
          ok: false,
          code: -11,
          message: "安卓运行环境仍在准备中，请稍后再试"
        };
      }
      const gmsMode = this.readGmsModeParam();
      if (n.s3_sync_prepared === false || (gmsMode !== "off" && n.s3_sync_prepared !== true)) {
        hilog.warn(0xD100, "AnCoBridge", "s3_sync_prepared not ready");
        return {
          ok: false,
          code: -11,
          message: "安卓运行环境仍在准备中，请稍后再试"
        };
      }
      const miteePayOn = this.readMiteePayParam() === "1";
      if (miteePayOn && n.s4_mitee_sock_ready !== true) {
        hilog.warn(0xD100, "AnCoBridge", "s4_mitee_sock_ready not ready");
        return {
          ok: false,
          code: -11,
          message: "安卓运行环境仍在准备中，请稍后再试"
        };
      }
      return { ok: true, code: 0, message: "统一准备屏障与配置缓存已核验就绪" };
    }
    return {
      ok: false,
      code: -110,
      message: "准备屏障等待超时，容器底座尚未就绪"
    };
  }

  private readSysParamRaw(key: string): { available: boolean; value: string } {
    try {
      const sp: any = systemParameterEnhance;
      if (sp && typeof sp.getSync === "function") {
        const raw = sp.getSync(key, "");
        const trimmed = typeof raw === "string" ? raw.trim() : "";
        return { available: true, value: trimmed };
      }
    } catch (_e) {
    }
    return { available: false, value: "" };
  }

  private getFusionNapiModule(): any {
    const fm: any = hmosFusionManager;
    if (fm && typeof fm === "object") {
      return fm;
    }
    return null;
  }

  isOfficialFusionNapiAvailable(): boolean {
    const fm = this.getFusionNapiModule();
    return Boolean(
      fm &&
      typeof fm.setPrivacyStatusV2 === "function" &&
      typeof fm.prepareEnvAsync === "function" &&
      typeof fm.startContainer === "function" &&
      typeof fm.stopContainer === "function" &&
      typeof fm.getRunningStatus === "function" &&
      typeof fm.getEnvState === "function"
    );
  }

  readFusionVersionParams(): FusionVersionParams {
    const priv = this.readSysParamRaw(FUSION_PRIVACY_VERSION_KEY);
    const preset = this.readSysParamRaw(FUSION_PRESET_VERSION_KEY);
    const hasPriv = priv.available && priv.value.length > 0;
    const hasPreset = preset.available && preset.value.length > 0;
    return {
      privacyVersion: hasPriv ? priv.value : FUSION_PRIVACY_VERSION_FALLBACK,
      presetVersion: hasPreset ? preset.value : FUSION_PRESET_VERSION_FALLBACK,
      privacyFromParam: hasPriv,
      presetFromParam: hasPreset
    };
  }

  async verifyFusionPrivacyPersistedAsync(
    expectedVersion: string,
    sourceType: number = FUSION_SOURCE_TYPE_DROI
  ): Promise<{
    persisted: boolean;
    verifiedOperation: number;
    verifiedVersion: string;
    paramEnable: string;
    paramStatus: string;
  }> {
    const fm = this.getFusionNapiModule();
    const src = (sourceType === FUSION_SOURCE_TYPE_ABOARD)
      ? FUSION_SOURCE_TYPE_ABOARD
      : FUSION_SOURCE_TYPE_DROI;
    const pEnable = this.readSysParamRaw(FUSION_PRIVACY_ENABLE_KEY).value;
    const pStatus = this.readSysParamRaw(FUSION_PRIVACY_STATUS_KEY).value;
    let verifiedOp = -1;
    let verifiedVer = "";
    let queriedApi = false;

    if (fm && typeof fm.getPrivacyStatusV2 === "function") {
      queriedApi = true;
      try {
        const res: any = await fm.getPrivacyStatusV2(FUSION_PROTOCOL_TYPE_PRIVACY, src);
        if (res && typeof res === "object") {
          verifiedVer = safeStr(res.protocolVersion, "");
          verifiedOp = safeNum(res.operation, -1);
        }
      } catch (_e) {
      }
    }
    if (verifiedOp !== FUSION_PRIVACY_OP_AGREE && fm && typeof fm.getLastValidPrivacyStatus === "function") {
      queriedApi = true;
      try {
        const resLast: any = await fm.getLastValidPrivacyStatus(FUSION_PROTOCOL_TYPE_PRIVACY, src);
        if (resLast && typeof resLast === "object") {
          verifiedVer = safeStr(resLast.protocolVersion, verifiedVer);
          verifiedOp = safeNum(resLast.operation, verifiedOp);
        }
      } catch (_e) {
      }
    }

    const apiConfirmed =
      verifiedOp === FUSION_PRIVACY_OP_AGREE &&
      verifiedVer.length > 0 &&
      verifiedVer === expectedVersion;
    const paramConfirmed = this.isPrivacyParamConfirmed(pEnable, pStatus);

    const persisted = queriedApi ? apiConfirmed : paramConfirmed;
    return {
      persisted,
      verifiedOperation: verifiedOp,
      verifiedVersion: verifiedVer,
      paramEnable: pEnable,
      paramStatus: pStatus
    };
  }

  async acceptFusionPrivacyV2Async(
    sourceType: number = FUSION_SOURCE_TYPE_DROI
  ): Promise<FusionPrivacyVerifyResult> {
    const vers = this.readFusionVersionParams();
    const fm = this.getFusionNapiModule();
    if (!fm || typeof fm.setPrivacyStatusV2 !== "function") {
      return {
        ok: false,
        code: -38,
        protocolVersion: vers.privacyVersion,
        imageVersion: vers.presetVersion,
        persisted: false,
        verifiedOperation: -1,
        verifiedVersion: "",
        paramEnable: "",
        paramStatus: "",
        via: "hmos_fusion_manager_napi",
        message: "系统融合服务暂不可用，请稍后重试"
      };
    }

    const src = (sourceType === FUSION_SOURCE_TYPE_ABOARD)
      ? FUSION_SOURCE_TYPE_ABOARD
      : FUSION_SOURCE_TYPE_DROI;
    const rec: FusionPrivacyRecordPayload = {
      protocolVersion: vers.privacyVersion,
      imageVersion: vers.presetVersion,
      protocolType: FUSION_PROTOCOL_TYPE_PRIVACY,
      operation: FUSION_PRIVACY_OP_AGREE,
      wlanAutoUpdate: 0
    };

    try {
      const ret: any = await fm.setPrivacyStatusV2(rec, src);
      const parsed = parseStrictNapiReturnCode(ret);
      if (!parsed.valid) {
        return {
          ok: false,
          code: parsed.code,
          protocolVersion: vers.privacyVersion,
          imageVersion: vers.presetVersion,
          persisted: false,
          verifiedOperation: -1,
          verifiedVersion: "",
          paramEnable: this.readSysParamRaw(FUSION_PRIVACY_ENABLE_KEY).value,
          paramStatus: this.readSysParamRaw(FUSION_PRIVACY_STATUS_KEY).value,
          via: "hmos_fusion_manager_napi",
          message: "隐私协议服务返回异常，请稍后重试"
        };
      }
      const code = parsed.code;
      if (code !== 0) {
        return {
          ok: false,
          code,
          protocolVersion: vers.privacyVersion,
          imageVersion: vers.presetVersion,
          persisted: false,
          verifiedOperation: -1,
          verifiedVersion: "",
          paramEnable: this.readSysParamRaw(FUSION_PRIVACY_ENABLE_KEY).value,
          paramStatus: this.readSysParamRaw(FUSION_PRIVACY_STATUS_KEY).value,
          via: "hmos_fusion_manager_napi",
          message: formatFusionErrorDetail(code, "设置隐私协议失败")
        };
      }
    } catch (err) {
      const code = extractNapiErrorCode(err, -1);
      return {
        ok: false,
        code,
        protocolVersion: vers.privacyVersion,
        imageVersion: vers.presetVersion,
        persisted: false,
        verifiedOperation: -1,
        verifiedVersion: "",
        paramEnable: this.readSysParamRaw(FUSION_PRIVACY_ENABLE_KEY).value,
        paramStatus: this.readSysParamRaw(FUSION_PRIVACY_STATUS_KEY).value,
        via: "hmos_fusion_manager_napi",
        message: formatFusionErrorDetail(code, "同步隐私协议时发生异常")
      };
    }

    const chk = await this.verifyFusionPrivacyPersistedAsync(vers.privacyVersion, src);
    if (!chk.persisted) {
      return {
        ok: false,
        code: -5,
        protocolVersion: vers.privacyVersion,
        imageVersion: vers.presetVersion,
        persisted: false,
        verifiedOperation: chk.verifiedOperation,
        verifiedVersion: chk.verifiedVersion,
        paramEnable: chk.paramEnable,
        paramStatus: chk.paramStatus,
        via: "hmos_fusion_manager_napi",
        message: "隐私协议未能成功保存，请稍后重试"
      };
    }
    return {
      ok: true,
      code: 0,
      protocolVersion: vers.privacyVersion,
      imageVersion: vers.presetVersion,
      persisted: true,
      verifiedOperation: chk.verifiedOperation,
      verifiedVersion: chk.verifiedVersion,
      paramEnable: chk.paramEnable,
      paramStatus: chk.paramStatus,
      via: "hmos_fusion_manager_napi",
      message: "隐私协议 " + vers.privacyVersion + " 已写入并完成落盘核验"
    };
  }

  async prepareFusionEnvAsync(onEnvState?: (state: number) => void,
                              userId: number = FUSION_DEFAULT_USER_ID): Promise<AnCoActionResult> {
    const lock = this.tryAcquireLifecycleLock("prepare");
    const failure = { ok: false, code: -16, via: "lifecycle_guard", action: "prepare_env", message: "已有事务正在执行" };
    if (!lock.ok) return failure;
    try {
      return await this.boundedPreparation(this.prepareLockedAsync(state => {
        if (this.isLifecycleReqActive(lock.reqId, lock.epoch) && onEnvState) onEnvState(state);
      }, userId), PREPARE_TIMEOUT_MS);
    } catch (err) {
      failure.code = extractNapiErrorCode(err, -5);
      failure.message = "准备超时或已取消";
      return failure;
    } finally {
      this.releaseLifecycleLock(lock.reqId);
    }
  }

  private async prepareLockedAsync(
    onEnvState?: (state: number) => void,
    userId: number = FUSION_DEFAULT_USER_ID
  ): Promise<AnCoActionResult> {
    const fm = this.getFusionNapiModule();
    if (!fm || typeof fm.prepareEnvAsync !== "function") {
      return {
        ok: false,
        code: -38,
        action: "prepare_env",
        via: "hmos_fusion_manager_napi",
        message: "系统融合服务暂不可用，请稍后重试"
      };
    }
    const uid = (typeof userId === "number" && Number.isFinite(userId) && userId >= 0)
      ? (userId | 0)
      : FUSION_DEFAULT_USER_ID;
    const cb: FusionPrepareCallbackPayload = {
      notifyFusionEnvStateChange: (state: number): void => {
        if (typeof onEnvState === "function") {
          try {
            onEnvState(state);
          } catch (_e) {
          }
        }
      }
    };
    const vers = this.readFusionVersionParams();
    const protoVer = (vers.privacyVersion || FUSION_PRIVACY_VERSION_FALLBACK).trim() || FUSION_PRIVACY_VERSION_FALLBACK;
    /* Verified against .130 SP10 libhmos_fusion_manager_napi.z.so ParsePrepareOption (0x1f274..0x1f5a0):
     * when privacyProtocol is present, userProtocol MUST also be a non-empty napi_string,
     * feeding SavaPrivacyData:1757 (privacy_others.json) without touching privacy_v2.json. */
    const opt: FusionPrepareOptionPayload = {
      envFlags: 0,
      userId: uid,
      privacyProtocol: protoVer,
      userProtocol: protoVer
    };
    try {
      const ret: any = await fm.prepareEnvAsync(FUSION_OS_TYPE_HMOS, cb, opt);
      const parsed = parseStrictNapiReturnCode(ret);
      if (!parsed.valid) {
        hilog.warn(0xD100, "AnCoBridge", "prepareEnvAsync invalid return");
        return {
          ok: false,
          code: parsed.code,
          action: "prepare_env",
          via: "hmos_fusion_manager_napi",
          message: "安卓运行环境准备返回异常，请稍后重试"
        };
      }
      const code = parsed.code;
      if (code === 0) {
        return {
          ok: true,
          code: 0,
          action: "prepare_env",
          via: "hmos_fusion_manager_napi",
          message: "融合环境准备请求已受理"
        };
      }
      return {
        ok: false,
        code,
        action: "prepare_env",
        via: "hmos_fusion_manager_napi",
        message: formatFusionErrorDetail(code, "准备融合环境失败")
      };
    } catch (err) {
      const code = extractNapiErrorCode(err, -1);
      return {
        ok: false,
        code,
        action: "prepare_env",
        via: "hmos_fusion_manager_napi",
        message: formatFusionErrorDetail(code, "准备安卓兼容环境时发生异常")
      };
    }
  }

  private async evaluateStaleRestartRecoveryAsync(): Promise<{
    allowRecovery: boolean;
    reason: string;
  }> {
    /* b000045-r2 P1-1: Strictly require image_damaged latch + idle state + no isulad.
     * Genuine restart_device=true without image_damaged (even on Gate E cold boot where
     * isulad_running=false) MUST stay Fail-Closed 1013 without writing enable=1 or support_hmos. */
    const imgDamaged = this.readSysParamRaw(FUSION_IMAGE_DAMAGED_KEY).value;
    const hasDamagedLatch = imgDamaged === "true" || imgDamaged === "1";
    if (!hasDamagedLatch) {
      return { allowRecovery: false, reason: "no_damaged_latch" };
    }
    const ctlState = this.readSysParamRaw(FUSION_CTL_STATE_KEY).value;
    const ctlPrestart = this.readSysParamRaw(FUSION_CTL_PRESTART_KEY).value;
    const nativeActive = this.readSysParamRaw(ANCO_NATIVE_ACTIVE_KEY).value;
    const stopFailed = this.readSysParamRaw(ANCO_NATIVE_STOP_FAILED_KEY).value;
    const rgmState = this.readSysParamRaw(RGM_STATE_HMOS_KEY).value;
    const restartPhase = this.readSysParamRaw(ANCO_NATIVE_RESTART_PHASE_KEY).value;
    if (this.isActiveStatusParam(ctlState) ||
        this.isActiveStatusParam(ctlPrestart) ||
        this.isActiveStatusParam(nativeActive) ||
        this.isActiveStatusParam(stopFailed) ||
        this.isRgmStateActiveOrTransitional(rgmState) ||
        this.isRestartPhaseNonIdle(restartPhase)) {
      return { allowRecovery: false, reason: "active_state" };
    }
    let nativePresent = false;
    let nativeRunning = false;
    let nativeAlive = false;
    let nativeIsuladRunning = false;
    let nativeQuiescing = false;
    try {
      if (ctrlNative && typeof ctrlNative.ancoGetStatusAsync === "function") {
        const raw = String(await this.boundedPreparation(ctrlNative.ancoGetStatusAsync(), 2500) || "");
        const parsed = parseAnCoCombinedStatusJson(
          raw,
          this.readEnableParam(),
          this.readGmsModeParam(),
          this.readMiteePayParam()
        );
        if (parsed.ok && parsed.source !== "direct_denied" &&
            parsed.nativeStatusState === "ok" && parsed.nativeStatus.present) {
          nativePresent = true;
          nativeRunning = parsed.nativeStatus.running;
          nativeAlive = parsed.nativeStatus.containerAlive;
          nativeIsuladRunning = parsed.nativeStatus.isuladRunning;
          nativeQuiescing = parsed.nativeStatus.ondemandSaQuiescing;
        }
      }
    } catch (_e) {
    }
    if (!nativePresent) {
      return { allowRecovery: false, reason: "status_unavailable" };
    }
    if (nativeRunning || nativeAlive || nativeIsuladRunning || nativeQuiescing) {
      return { allowRecovery: false, reason: "runtime_active" };
    }
    return { allowRecovery: true, reason: "stale_damaged_idle" };
  }

  private async waitForOpt1StartReadyAsync(
    before: number,
    started: number,
    reqId: string,
    epoch: number,
    deadlineMs: number,
    enteredViaStaleRestartRecovery: boolean = false
  ): Promise<{ ok: boolean; code: number; message: string }> {
    /* b000046 Wave-0 P0-5-RES-1: Whenever switching from OFF -> ON (prevEnableVal !== "1"),
     * UNCONDITIONALLY wait until dijun-anco-opt1-ctl.sh start completes p06 dir/symlink heal,
     * config cache sync (cache_ready=1, no rp=6 quiesce), and isulad socket startup
     * (fresh ok=true receipt with config_cache_synced=true and isulad_running=true)
     * BEFORE invoking prepareEnvAsync/getEnvState, eliminating the 15ms snapback race. */
    const effectiveDeadline = Math.min(deadlineMs, Date.now() + 15000);
    const basePollStepMs = 150;
    const maxPolls = 80;
    for (let attempt = 0; attempt < maxPolls; ++attempt) {
      if (!this.isLifecycleReqActive(reqId, epoch)) {
        return { ok: false, code: -125, message: "启动事务已取消" };
      }
      const rdNow = this.readSysParamRaw(FUSION_RESTART_DEVICE_KEY).value;
      const imgDmgNow = this.readSysParamRaw(FUSION_IMAGE_DAMAGED_KEY).value;
      const cacheReadyNow = this.readSysParamRaw(ANCO_NATIVE_CACHE_READY_KEY).value;
      const rpNow = this.readSysParamRaw(ANCO_NATIVE_RESTART_PHASE_KEY).value;
      const flagsReady = (
        rdNow !== "true" &&
        imgDmgNow !== "true" &&
        imgDmgNow !== "1" &&
        cacheReadyNow === "1" &&
        rpNow !== "6"
      );

      if (ctrlNative && typeof ctrlNative.ancoGetStatusAsync === "function") {
        try {
          const raw = String(await ctrlNative.ancoGetStatusAsync() || "");
          const p = safeJsonParse(raw);
          if (p && typeof p === "object" && p.ok === true && p.source !== "direct_denied" &&
              p.nativeStatusState === "ok" && p.nativeStatus && typeof p.nativeStatus === "object") {
            const stamp = p.nativeStatusMtimeMs;
            const fresh = validAnchor(stamp) && stamp > before && stamp >= started;
            if (fresh) {
              const n = p.nativeStatus;
              const errStr = safeStr(n.err, "");
              if (n.ok === false || errStr.length > 0) {
                if (errStr.indexOf("precondition_restart_") === 0) {
                  return {
                    ok: false,
                    code: 1013,
                    message: formatFusionErrorDetail(1013, "需要重启设备完成安卓兼容环境初始化")
                  };
                }
                return {
                  ok: false,
                  code: -5,
                  message: enteredViaStaleRestartRecovery
                    ? "安卓运行环境初始化自愈未完成，请稍后重试"
                    : "安卓运行环境准备未完成，请稍后重试"
                };
              }
              const p06Dir = safeStr(n.p06_runtime_dir_state, "");
              const linkSt = safeStr(n.isula_var_link_state, "");
              const p06Ready = (
                (p06Dir === "ok" || p06Dir === "healed") &&
                (linkSt === "ok_symlink" || linkSt === "relinked" || linkSt === "ok_real_dir")
              );
              const stageActionOk = (
                n.action === "prepare_env" ||
                n.action === "sync_config_cache" ||
                n.action === "start"
              );
              if (flagsReady &&
                  n.ok === true &&
                  p06Ready &&
                  stageActionOk &&
                  n.config_cache_synced === true &&
                  n.isulad_running === true &&
                  !transitionUnsafe(n)) {
                return { ok: true, code: 0, message: "" };
              }
            }
          }
        } catch (_e) {
        }
      }
      const remainingMs = effectiveDeadline - Date.now();
      if (attempt + 1 >= maxPolls || remainingMs <= 10) {
        break;
      }
      const stepMs = Math.max(10, Math.min(Math.min(250, basePollStepMs + Math.min(attempt, 2) * 50), remainingMs));
      const alive = await this.sleepInterruptibleMs(stepMs, reqId, epoch);
      if (!alive) {
        return { ok: false, code: -125, message: "启动事务已取消" };
      }
    }
    if (this.readSysParamRaw(FUSION_RESTART_DEVICE_KEY).value === "true") {
      return {
        ok: false,
        code: 1013,
        message: formatFusionErrorDetail(1013, "需要重启设备完成安卓兼容环境初始化")
      };
    }
    return {
      ok: false,
      code: -110,
      message: enteredViaStaleRestartRecovery
        ? "安卓运行环境初始化自愈等待超时，请稍后重试"
        : "安卓运行环境底座启动等待超时，请稍后重试"
    };
  }

  private async executeUnifiedStartLockedAsync(
    reqId: string,
    epoch: number,
    onEnvState?: (state: number) => void
  ): Promise<AnCoActionResult> {
    const fm = this.getFusionNapiModule();
    if (!this.isOfficialFusionNapiAvailable() || !ctrlNative || typeof ctrlNative.ancoGetStatusAsync !== "function") {
      return {
        ok: false,
        code: -38,
        action: "start_container",
        via: "hmos_fusion_manager_napi",
        requestId: reqId,
        message: "安卓运行服务暂不可用，请稍后重试"
      };
    }

    let enteredViaStaleRestartRecovery = false;
    const restartFlag = this.readSysParamRaw(FUSION_RESTART_DEVICE_KEY).value;
    if (restartFlag === "true") {
      const rec = await this.evaluateStaleRestartRecoveryAsync();
      if (!this.isLifecycleReqActive(reqId, epoch)) {
        return { ok: false, code: -125, action: "start_container", via: "lifecycle_guard", requestId: reqId, message: "启动事务已取消" };
      }
      if (!rec.allowRecovery) {
        return {
          ok: false,
          code: 1013,
          action: "start_container",
          via: "hmos_fusion_manager_napi",
          requestId: reqId,
          message: formatFusionErrorDetail(1013, "需要重启设备完成安卓兼容环境初始化")
        };
      }
      enteredViaStaleRestartRecovery = true;
      hilog.info(0xD100, "AnCoBridge", "allowing stale restart_device pass-through into opt1 ctl start reason=%{public}s", rec.reason);
    }

    /* Step 1 (P0-02): Verify privacy consent & version BEFORE touching enable param or container. */
    const vers = this.readFusionVersionParams();
    const privChk = await this.verifyFusionPrivacyPersistedAsync(vers.privacyVersion);
    if (!this.isLifecycleReqActive(reqId, epoch)) {
      return { ok: false, code: -125, action: "start_container", via: "lifecycle_guard", requestId: reqId, message: "启动事务已取消" };
    }
    if (!privChk.persisted) {
      const privRes = await this.acceptFusionPrivacyV2Async();
      if (!privRes.ok) {
        return {
          ok: false,
          code: privRes.code,
          action: "start_container",
          via: "hmos_fusion_manager_napi",
          requestId: reqId,
          message: privRes.message
        };
      }
    }

    /* Step 2 (P0-02): Trigger unified init prepare barrier (persist.dijun.anco_native.enable=1)
     * BEFORE startContainer(), strictly checking fallback return codes & propagating rollback errors. */
    const deadline = Date.now() + PREPARE_TIMEOUT_MS;
    let before = 0;
    try {
      const previous = safeJsonParse(String(await this.boundedPreparation(ctrlNative.ancoGetStatusAsync(), PREPARE_TIMEOUT_MS)));
      if (!previous || previous.ok !== true || previous.source === "direct_denied" ||
          (previous.nativeStatusState !== "absent" && (previous.nativeStatusState !== "ok" ||
           !validAnchor(previous.nativeStatusMtimeMs)))) {
        return { ok: false, code: previous && previous.nativeStatusState === "denied" ? -13 : -74,
          via: "prepare_barrier", action: "start_container", requestId: reqId, message: "无法建立原生状态基线" };
      }
      before = previous.nativeStatusMtimeMs || 0;
    } catch (err) {
      return { ok: false, code: extractNapiErrorCode(err, -13), via: "prepare_barrier",
        action: "start_container", requestId: reqId, message: "准备前读取状态失败或已取消" };
    }
    const prevEnableVal = this.readEnableParam();
    const failWithRollbackAsync = async (
      code: number,
      via: string,
      baseMsg: string
    ): Promise<AnCoActionResult> => {
      if (prevEnableVal === "1") {
        return {
          ok: false,
          code,
          action: "start_container",
          via,
          requestId: reqId,
          rollbackAttempted: false,
          rollbackOk: true,
          rollbackCode: 0,
          rollbackError: "",
          message: baseMsg
        };
      }
      const rb = await this.rollbackEnableAsync(prevEnableVal, reqId, nextEnableTxEpoch());
      if (!rb.ok) {
        hilog.warn(0xD100, "AnCoBridge", "rollbackEnableAsync failed code=%{public}d msg=%{public}s", rb.code, rb.message);
      }
      const rbSuffix = rb.ok
        ? ""
        : "；未能自动恢复关闭状态，请稍后重试";
      return {
        ok: false,
        code,
        action: "start_container",
        via,
        requestId: reqId,
        rollbackAttempted: true,
        rollbackOk: rb.ok,
        rollbackCode: rb.code,
        rollbackError: rb.ok ? "" : rb.message,
        message: baseMsg + rbSuffix
      };
    };

    const started = Date.now();
    const enableTxEpoch = nextEnableTxEpoch();
    let enableSettled = false;
    const trackedEnable = this.syncEnableParamStrictAsync(true, reqId, enableTxEpoch).then(
      (res) => { enableSettled = true; return res; },
      (err) => { enableSettled = true; throw err; }
    );
    const clearTrackedEnable = (): void => {
      if (inFlightEnablePromise === trackedEnable && inFlightEnableEpoch === enableTxEpoch) {
        inFlightEnablePromise = null;
        inFlightEnableEpoch = 0;
      }
    };
    inFlightEnablePromise = trackedEnable;
    inFlightEnableEpoch = enableTxEpoch;

    let barrierSync: { ok: boolean; code: number; via: string; message: string };
    try {
      barrierSync = await this.boundedPreparation(trackedEnable, deadline - Date.now());
    } catch (err) {
      sharedLifecycleEpoch++;
      latestEnableRollbackEpoch = Math.max(latestEnableRollbackEpoch, enableTxEpoch);
      const code = extractNapiErrorCode(err, -110);
      if (prevEnableVal === "1") {
        if (enableSettled) {
          clearTrackedEnable();
        } else {
          /* P0-02: Preserve initial enable=1 semantics while holding the deferred lock until
           * trackedEnable settles, then unconditionally clear inFlightEnablePromise by epoch. */
          sharedDeferredLockReqId = reqId;
          if (sharedActiveLifecycleReqId === reqId) {
            sharedActiveLifecycleOp = "in_flight_enable_pending";
          }
          const clearOnSettle = (): void => {
            clearTrackedEnable();
            this.releaseLifecycleLock(reqId, true);
          };
          trackedEnable.then(clearOnSettle, clearOnSettle);
        }
        return {
          ok: false, code, via: "prepare_barrier", action: "start_container", requestId: reqId,
          rollbackAttempted: false, rollbackOk: true, rollbackCode: 0, rollbackError: "",
          message: "启动参数同步超时或已取消"
        };
      }
      const wasSettledBeforeFirstRollback = enableSettled;
      let rb = await this.rollbackEnableAsync(prevEnableVal, reqId, nextEnableTxEpoch());
      if (!enableSettled) {
        /* P0-02: In-flight enable write has NOT settled yet.
         * Never claim rollbackOk=true prematurely; hold lifecycle lock in compensating state
         * and unconditionally attach late-settle compensator to force disable + verify param="0". */
        sharedDeferredLockReqId = reqId;
        if (sharedActiveLifecycleReqId === reqId) {
          sharedActiveLifecycleOp = "enable_late_rollback";
        }
        const runLateCompensation = (): void => {
          enableControlQueue = enableControlQueue.then(async () => {
            try {
              const compRb = await this.rollbackEnableAsync(prevEnableVal, reqId, nextEnableTxEpoch());
              const postChk = this.readEnableParamDetailed();
              if (!compRb.ok || (postChk.available && postChk.value !== "0")) {
                await this.rollbackEnableAsync(prevEnableVal, reqId, nextEnableTxEpoch());
              }
            } catch (_compErr) {
            } finally {
              clearTrackedEnable();
              this.releaseLifecycleLock(reqId, true);
            }
          });
        };
        trackedEnable.then(runLateCompensation, runLateCompensation);
        return {
          ok: false,
          code,
          via: "prepare_barrier",
          action: "start_container",
          requestId: reqId,
          rollbackAttempted: true,
          rollbackOk: false,
          rollbackCode: rb.ok ? -115 : rb.code,
          rollbackError: "in_flight_enable_unsettled",
          message: "启动参数同步超时或已取消，原写入仍在途尚未落定，已挂载迟到回滚补偿"
        };
      }
      if (!wasSettledBeforeFirstRollback) {
        /* P0-02: In-flight enable settled before the first disable receipt returned.
         * Issue a strictly happens-after compensating disable and verify param stays "0". */
        const postRb = await this.rollbackEnableAsync(prevEnableVal, reqId, nextEnableTxEpoch());
        const postChk = this.readEnableParamDetailed();
        if (!postRb.ok || (postChk.available && postChk.value !== "0")) {
          rb = await this.rollbackEnableAsync(prevEnableVal, reqId, nextEnableTxEpoch());
        } else {
          rb = postRb;
        }
      }
      clearTrackedEnable();
      return {
        ok: false,
        code,
        via: "prepare_barrier",
        action: "start_container",
        requestId: reqId,
        rollbackAttempted: true,
        rollbackOk: rb.ok,
        rollbackCode: rb.code,
        rollbackError: rb.ok ? "" : rb.message,
        message: "启动参数同步超时或已取消"
      };
    }
    clearTrackedEnable();
    if (!barrierSync.ok) {
      /* P0-02: Receipt loss / error after potential param write MUST unconditionally roll back! */
      latestEnableRollbackEpoch = Math.max(latestEnableRollbackEpoch, enableTxEpoch);
      return await failWithRollbackAsync(barrierSync.code, barrierSync.via, barrierSync.message);
    }

    if (!this.isLifecycleReqActive(reqId, epoch)) {
      return await failWithRollbackAsync(-125, "lifecycle_guard", "启动事务在准备阶段已取消");
    }

    try {
      if (prevEnableVal !== "1" || enteredViaStaleRestartRecovery) {
        const ctlWait = await this.boundedPreparation(
          this.waitForOpt1StartReadyAsync(before, started, reqId, epoch, deadline, enteredViaStaleRestartRecovery),
          deadline - Date.now()
        );
        if (!ctlWait.ok) {
          return await failWithRollbackAsync(ctlWait.code, "prepare_barrier", ctlWait.message);
        }
        if (!this.isLifecycleReqActive(reqId, epoch)) {
          return await failWithRollbackAsync(
            -125,
            "lifecycle_guard",
            enteredViaStaleRestartRecovery ? "启动事务在初始化自愈阶段已取消" : "启动事务在底座准备阶段已取消"
          );
        }
      }
      const prep = await this.boundedPreparation(this.prepareLockedAsync(state => {
        if (this.isLifecycleReqActive(reqId, epoch) && onEnvState) onEnvState(state);
      }, FUSION_DEFAULT_USER_ID), deadline - Date.now());
      if (!prep.ok) return await failWithRollbackAsync(prep.code, prep.via, prep.message);
      if (!this.isLifecycleReqActive(reqId, epoch)) return await failWithRollbackAsync(-125, "lifecycle_guard", "准备已取消");
      const ready = await this.boundedPreparation(
        this.verifyPrepareBarrierReadyAsync(before, started, reqId, epoch, deadline), deadline - Date.now());
      if (!ready.ok) return await failWithRollbackAsync(ready.code, "prepare_barrier", ready.message);
    } catch (err) {
      sharedLifecycleEpoch++;
      return await failWithRollbackAsync(extractNapiErrorCode(err, -5), "prepare_barrier", "准备超时或已取消");
    }
    if (!this.isLifecycleReqActive(reqId, epoch) || Date.now() >= deadline) {
      return await failWithRollbackAsync(-110, "lifecycle_guard", "启动事务已过期");
    }

    /* Step 3 (P0-02): Enter startContainer() ONLY after privacy + strict prepare barrier succeeded. */
    try {
      const ret: any = await fm.startContainer(FUSION_OS_TYPE_HMOS);
      const parsed = parseStrictNapiReturnCode(ret);
      if (!parsed.valid) {
        return await failWithRollbackAsync(
          parsed.code,
          "hmos_fusion_manager_napi",
          "启动安卓容器返回异常，请稍后重试"
        );
      }
      const code = parsed.code;
      if (code === 0) {
        return {
          ok: true,
          code: 0,
          action: "start_container",
          via: "hmos_fusion_manager_napi",
          requestId: reqId,
          message: "已完成隐私核验、统一准备屏障并启动原生安卓方案"
        };
      }
      return await failWithRollbackAsync(
        code,
        "hmos_fusion_manager_napi",
        formatFusionErrorDetail(code, "启动安卓容器方案失败")
      );
    } catch (err) {
      const code = extractNapiErrorCode(err, -1);
      return await failWithRollbackAsync(
        code,
        "hmos_fusion_manager_napi",
        formatFusionErrorDetail(code, "启动安卓兼容环境时发生异常")
      );
    }
  }

  async startFusionContainerAsync(
    onEnvState?: (state: number) => void
  ): Promise<AnCoActionResult> {
    const lock = this.tryAcquireLifecycleLock("start");
    if (!lock.ok) {
      hilog.warn(0xD100, "AnCoBridge", "startFusionContainerAsync busy=%{public}s", lock.busyWith);
      return {
        ok: false,
        code: -16,
        action: "start_container",
        via: "lifecycle_guard",
        message: "正在处理上一次操作，请稍候重试"
      };
    }
    try {
      return await this.executeUnifiedStartLockedAsync(lock.reqId, lock.epoch, onEnvState);
    } finally {
      this.releaseLifecycleLock(lock.reqId);
    }
  }

  private async executeUnifiedStopLockedAsync(
    reqId: string,
    reason: number,
    isForce: boolean
  ): Promise<AnCoActionResult> {
    const fm = this.getFusionNapiModule();
    if (!fm || typeof fm.stopContainer !== "function") {
      return {
        ok: false,
        code: -38,
        action: "stop_container",
        via: "hmos_fusion_manager_napi",
        requestId: reqId,
        message: "系统融合服务暂不可用，请稍后重试"
      };
    }
    const r = (typeof reason === "number" && Number.isFinite(reason) && reason > 0)
      ? (reason | 0)
      : FUSION_STOP_REASON_MANUAL_CLEAN;
    try {
      const ret: any = await fm.stopContainer(FUSION_OS_TYPE_HMOS, r, Boolean(isForce));
      const parsed = parseStrictNapiReturnCode(ret);
      if (!parsed.valid) {
        return {
          ok: false,
          code: parsed.code,
          action: "stop_container",
          via: "hmos_fusion_manager_napi",
          requestId: reqId,
          message: "停止安卓容器返回异常，请稍后重试"
        };
      }
      const code = parsed.code;
      if (code === 0) {
        return {
          ok: true,
          code: 0,
          action: "stop_container",
          via: "hmos_fusion_manager_napi",
          requestId: reqId,
          message: "已停止安卓容器方案并恢复零常驻"
        };
      }
      return {
        ok: false,
        code,
        action: "stop_container",
        via: "hmos_fusion_manager_napi",
        requestId: reqId,
        message: formatFusionErrorDetail(code, "停止安卓容器方案失败")
      };
    } catch (err) {
      const code = extractNapiErrorCode(err, -1);
      return {
        ok: false,
        code,
        action: "stop_container",
        via: "hmos_fusion_manager_napi",
        requestId: reqId,
        message: formatFusionErrorDetail(code, "停止安卓兼容环境时发生异常")
      };
    }
  }

  async stopFusionContainerAsync(
    reason: number = FUSION_STOP_REASON_MANUAL_CLEAN,
    isForce: boolean = false
  ): Promise<AnCoActionResult> {
    const lock = this.tryAcquireLifecycleLock("stop");
    if (!lock.ok) {
      hilog.warn(0xD100, "AnCoBridge", "stopFusionContainerAsync busy=%{public}s", lock.busyWith);
      return {
        ok: false,
        code: -16,
        action: "stop_container",
        via: "lifecycle_guard",
        message: "正在处理上一次操作，请稍候重试"
      };
    }
    try {
      return await this.executeUnifiedStopLockedAsync(lock.reqId, reason, isForce);
    } finally {
      this.releaseLifecycleLock(lock.reqId);
    }
  }

  private isPrivacyParamConfirmed(paramEnable: string, paramStatus: string): boolean {
    const en = (paramEnable || "").trim().toLowerCase();
    const st = (paramStatus || "").trim();
    return en === "true" && st.length > 0 && st !== "0";
  }

  private isActiveStatusParam(raw: string): boolean {
    const v = (raw || "").trim().toLowerCase();
    return v === "1" || v === "true" || v === "running";
  }

  private isRgmStateActiveOrTransitional(raw: string): boolean {
    const v = (raw || "").trim().toLowerCase();
    return v === "1" || v === "true" || v === "running" || v === "starting" ||
      v === "stopping" || v === "paused" || v === "frozen" || v === "created" ||
      v === "orphan_running";
  }

  private isRestartPhaseNonIdle(raw: string): boolean {
    const v = (raw || "").trim();
    return v.length > 0 && v !== "0";
  }

  private shouldProbeFusionSaForStatus(opts?: FusionRuntimeQueryOptions): boolean {
    if (opts && opts.forceProbe === true) {
      return true;
    }
    let enableAvailable: boolean = true;
    let enableVal: string = "";
    if (opts && typeof opts.enableVal === "string") {
      enableVal = opts.enableVal;
      if (typeof opts.enableParamAvailable === "boolean") {
        enableAvailable = opts.enableParamAvailable;
      }
    } else {
      const enInfo = this.readEnableParamDetailed();
      enableAvailable = enInfo.available;
      enableVal = enInfo.value;
    }
    if (this.isActiveStatusParam(enableVal)) {
      return true;
    }
    const ctlState = this.readSysParamRaw(FUSION_CTL_STATE_KEY);
    const ctlPrestart = this.readSysParamRaw(FUSION_CTL_PRESTART_KEY);
    const nativeActive = this.readSysParamRaw(ANCO_NATIVE_ACTIVE_KEY);
    const stopFailed = this.readSysParamRaw(ANCO_NATIVE_STOP_FAILED_KEY);
    const rgmState = this.readSysParamRaw(RGM_STATE_HMOS_KEY);
    const restartPhase = this.readSysParamRaw(ANCO_NATIVE_RESTART_PHASE_KEY);
    if (
      this.isActiveStatusParam(ctlState.value) ||
      this.isActiveStatusParam(ctlPrestart.value) ||
      this.isActiveStatusParam(nativeActive.value) ||
      this.isActiveStatusParam(stopFailed.value) ||
      this.isRgmStateActiveOrTransitional(rgmState.value) ||
      this.isRestartPhaseNonIdle(restartPhase.value)
    ) {
      return true;
    }
    const ns = opts ? opts.nativeStatus : undefined;
    if (ns && (
      ns.running ||
      ns.isuladRunning ||
      ns.brokerRunning ||
      ns.ondemandSaQuiescing ||
      /^(running|starting|stopping|orphan_running|paused|frozen)$/i.test((ns.containerStatus || "").trim()) ||
      this.isActiveStatusParam(ns.paramPrestart) ||
      this.isActiveStatusParam(ns.paramState) ||
      (ns.present && (
        !ns.runningKnown ||
        !ns.ok ||
        (ns.err || "").trim().length > 0 ||
        ns.fusionCtlRet !== 0 ||
        ns.bootCompleted ||
        ns.frozen ||
        ns.containerPid > 0
      ))
    )) {
      return true;
    }
    const fs = opts ? opts.freezerStatus : undefined;
    if (fs && fs.present && fs.containerEnabled) {
      return true;
    }
    const allParamsUnavailable =
      !enableAvailable &&
      !ctlState.available &&
      !ctlPrestart.available &&
      !nativeActive.available &&
      !stopFailed.available &&
      !rgmState.available &&
      !restartPhase.available;
    if (allParamsUnavailable && (!ns || !ns.present)) {
      return true;
    }
    return false;
  }

  private buildIdleFusionRuntimeState(): FusionRuntimeState {
    const vers = this.readFusionVersionParams();
    const out: FusionRuntimeState = defaultFusionRuntimeState();
    out.privacyVersion = vers.privacyVersion;
    out.presetVersion = vers.presetVersion;
    out.paramEnable = this.readSysParamRaw(FUSION_PRIVACY_ENABLE_KEY).value;
    out.paramStatus = this.readSysParamRaw(FUSION_PRIVACY_STATUS_KEY).value;
    out.privacyPersisted = this.isPrivacyParamConfirmed(out.paramEnable, out.paramStatus);
    out.probeSkippedIdle = true;
    return out;
  }

  async getFusionRuntimeStateAsync(opts?: FusionRuntimeQueryOptions): Promise<FusionRuntimeState> {
    if (!this.shouldProbeFusionSaForStatus(opts)) {
      return this.buildIdleFusionRuntimeState();
    }
    const vers = this.readFusionVersionParams();
    const out: FusionRuntimeState = defaultFusionRuntimeState();
    out.privacyVersion = vers.privacyVersion;
    out.presetVersion = vers.presetVersion;
    out.paramEnable = this.readSysParamRaw(FUSION_PRIVACY_ENABLE_KEY).value;
    out.paramStatus = this.readSysParamRaw(FUSION_PRIVACY_STATUS_KEY).value;
    out.probeSkippedIdle = false;

    const fm = this.getFusionNapiModule();
    if (!fm || typeof fm.getRunningStatus !== "function") {
      if (fm && (typeof fm.getEnvState === "function" || typeof fm.startContainer === "function")) {
        out.error = "融合模块缺少运行态查询接口";
      }
      return out;
    }

    out.available = true;
    try {
      const runRaw: any = await fm.getRunningStatus(FUSION_OS_TYPE_HMOS);
      const parsedRun = parseStrictNapiReturnCode(runRaw);
      if (parsedRun.valid) {
        out.runningStatus = parsedRun.code;
        out.containerStarted = out.runningStatus === FUSION_CONTAINER_STARTED;
      } else {
        out.runningStatus = FUSION_CONTAINER_STOPPED;
        out.containerStarted = false;
        hilog.warn(0xD100, "AnCoBridge", "getRunningStatus invalid return");
        out.error = "读取容器运行状态异常，请稍后重试";
      }
    } catch (err) {
      out.error = formatFusionErrorDetail(extractNapiErrorCode(err, -1), "读取运行状态失败");
    }

    if (typeof fm.getEnvState === "function") try {
      const envRaw: any = await fm.getEnvState(FUSION_OS_TYPE_HMOS);
      const parsedEnv = parseStrictNapiReturnCode(envRaw);
      if (parsedEnv.valid) {
        out.envState = parsedEnv.code;
      } else {
        out.envState = -1;
        hilog.warn(0xD100, "AnCoBridge", "getEnvState invalid return");
        const envErr = "读取运行环境状态异常，请稍后重试";
        out.error = out.error.length > 0 ? (out.error + "; " + envErr) : envErr;
      }
    } catch (err) {
      const envErr = formatFusionErrorDetail(extractNapiErrorCode(err, -1), "读取环境状态失败");
      out.error = out.error.length > 0 ? (out.error + "; " + envErr) : envErr;
    }

    const privChk = await this.verifyFusionPrivacyPersistedAsync(vers.privacyVersion);
    out.privacyPersisted = privChk.persisted;
    out.paramEnable = privChk.paramEnable;
    out.paramStatus = privChk.paramStatus;
    return out;
  }

  readEnableParamDetailed(): { available: boolean; value: string } {
    try {
      const sp: any = systemParameterEnhance;
      if (sp && typeof sp.getSync === "function") {
        const v = String(sp.getSync(ANCO_ENABLE_PARAM_KEY, "0") || "0").trim();
        return { available: true, value: v === "1" ? "1" : "0" };
      }
    } catch (_e) {
    }
    return { available: false, value: "0" };
  }

  readEnableParam(): string {
    return this.readEnableParamDetailed().value;
  }

  readGmsModeParamDetailed(): { available: boolean; value: AnCoGmsMode } {
    try {
      const sp: any = systemParameterEnhance;
      if (sp && typeof sp.getSync === "function") {
        const v = String(sp.getSync(ANCO_GMS_MODE_PARAM_KEY, "off") || "off").trim();
        return { available: true, value: normalizeGmsMode(v) };
      }
    } catch (_e) {
    }
    return { available: false, value: "off" };
  }

  readGmsModeParam(): AnCoGmsMode {
    return this.readGmsModeParamDetailed().value;
  }

  readMiteePayParamDetailed(): { available: boolean; value: "0" | "1" } {
    try {
      const sp: any = systemParameterEnhance;
      if (sp && typeof sp.getSync === "function") {
        const v = String(sp.getSync(ANCO_MITEE_PAY_PARAM_KEY, "0") || "0").trim();
        return { available: true, value: normalizeMiteePayParam(v) };
      }
    } catch (_e) {
    }
    return { available: false, value: "0" };
  }

  readMiteePayParam(): "0" | "1" {
    return this.readMiteePayParamDetailed().value;
  }

  async setMiteePayEnableAsync(enable: boolean): Promise<AnCoActionResult> {
    const targetVal: "0" | "1" = enable ? "1" : "0";
    const action = enable ? "mitee_pay_enable" : "mitee_pay_disable";
    const okMsg = enable
      ? "指纹支付设置已更新，重启安卓环境后生效"
      : "已关闭指纹支付，重启安卓环境后停用";
    try {
      const sp: any = systemParameterEnhance;
      if (sp && typeof sp.setSync === "function") {
        sp.setSync(ANCO_MITEE_PAY_PARAM_KEY, targetVal);
        return {
          ok: true,
          code: 0,
          action,
          via: "systemParameterEnhance",
          message: okMsg
        };
      }
    } catch (_e) {
      /* On .130 DAC (root:shell:0664), fall back to privileged dijun_ctrl_agent IPC */
    }
    const ctlRes = await this.runControlActionAsync(action);
    if (ctlRes.ok) {
      return {
        ok: true,
        code: 0,
        action,
        via: ctlRes.via,
        message: okMsg
      };
    }
    hilog.warn(0xD100, "AnCoBridge", "setMiteePayEnableAsync failed key=%{public}s msg=%{public}s",
      ANCO_MITEE_PAY_PARAM_KEY, ctlRes.message);
    return {
      ok: false,
      code: ctlRes.code,
      action,
      via: ctlRes.via,
      message: "更新指纹支付设置失败，请稍后重试"
    };
  }

  async setContainerEnableAsync(enable: boolean): Promise<AnCoActionResult> {
    const action = enable ? "enable" : "disable";
    const lock = this.tryAcquireLifecycleLock(action);
    if (!lock.ok) {
      hilog.warn(0xD100, "AnCoBridge", "setContainerEnableAsync busy=%{public}s", lock.busyWith);
      return {
        ok: false,
        code: -16,
        action,
        via: "lifecycle_guard",
        message: "正在处理上一次操作，请稍候重试"
      };
    }

    try {
      if (this.isOfficialFusionNapiAvailable()) {
        if (enable) {
          /* Unified start transaction: privacy -> prepare barrier (enable=1 + prepareEnv + ready check) -> startContainer */
          const startRes = await this.executeUnifiedStartLockedAsync(lock.reqId, lock.epoch);
          return {
            ok: startRes.ok,
            code: startRes.code,
            action,
            via: startRes.via,
            requestId: lock.reqId,
            rollbackAttempted: startRes.rollbackAttempted,
            rollbackOk: startRes.rollbackOk,
            rollbackCode: startRes.rollbackCode,
            rollbackError: startRes.rollbackError,
            message: startRes.ok
              ? "已完成隐私核验、准备屏障并启动原生安卓方案"
              : startRes.message
          };
        }

        const stopRes = await this.executeUnifiedStopLockedAsync(lock.reqId, FUSION_STOP_REASON_MANUAL_CLEAN, false);
        if (!stopRes.ok) {
          return {
            ok: false,
            code: stopRes.code,
            action,
            via: stopRes.via,
            requestId: lock.reqId,
            message: stopRes.message
          };
        }
        /* Strictly verify disable parameter / fallback control return code (P0-02: never ignore failure!) */
        const disableEpoch = nextEnableTxEpoch();
        latestEnableRollbackEpoch = Math.max(latestEnableRollbackEpoch, disableEpoch);
        const syncRes = await this.syncEnableParamStrictAsync(false, lock.reqId, disableEpoch);
        if (!syncRes.ok) {
          hilog.warn(0xD100, "AnCoBridge", "disable param sync failed msg=%{public}s", syncRes.message);
          return {
            ok: false,
            code: syncRes.code,
            action,
            via: syncRes.via,
            requestId: lock.reqId,
            message: "容器已请求停止，但关闭状态尚未同步完成，请稍后重试"
          };
        }
        return {
          ok: true,
          code: 0,
          action,
          via: "hmos_fusion_manager_napi",
          requestId: lock.reqId,
          message: "已停止安卓容器方案并保持零常驻"
        };
      }

      if (enable) return { ok: false, code: -38, action, via: "lifecycle_guard", requestId: lock.reqId,
        message: "系统融合服务未就绪，暂不可开启安卓容器" };
      const disableEpoch = nextEnableTxEpoch();
      latestEnableRollbackEpoch = Math.max(latestEnableRollbackEpoch, disableEpoch);
      const fallbackSync = await this.syncEnableParamStrictAsync(false, lock.reqId, disableEpoch);
      if (!fallbackSync.ok) {
        return {
          ok: false,
          code: fallbackSync.code,
          action,
          via: fallbackSync.via,
          requestId: lock.reqId,
          message: fallbackSync.message
        };
      }
      return {
        ok: true,
        code: 0,
        action,
        via: fallbackSync.via,
        requestId: lock.reqId,
        message: "已提交停止请求，等待状态核验"
      };
    } finally {
      this.releaseLifecycleLock(lock.reqId);
    }
  }

  async setGmsOverlayModeAsync(rawMode: string): Promise<AnCoActionResult> {
    if (rawMode !== "off" && rawMode !== "microg" && rawMode !== "gms") {
      return { ok: false, code: -22, action: "gms_invalid", via: "client_guard", message: "非法的覆层模式 (仅允许 off / microg / gms)" };
    }
    const mode: AnCoGmsMode = rawMode;
    const action = "gms_" + mode;
    const ctlRes = await this.runControlActionAsync(action);
    if (ctlRes.ok) {
      return {
        ok: true,
        code: 0,
        action,
        via: ctlRes.via,
        message: mode === "off"
          ? "已切回关闭态并清理覆层缓存 (严格零常驻、基础分区零改动)"
          : "已就绪只读覆层 [" + formatGmsModeLabel(mode) + "]，容器运行中请重启容器，关闭态请启动容器使配置生效"
      };
    }
    /* Strict Fail-Closed: only safe off-rollback may fall back to parameter trigger when NAPI is absent (-38).
     * Enabling microg/gms without validated controller is strictly rejected to prevent param/state split. */
    if (ctlRes.code === -38 && mode === "off") {
      try {
        const sp: any = systemParameterEnhance;
        if (sp && typeof sp.setSync === "function") {
          sp.setSync(ANCO_GMS_MODE_PARAM_KEY, "off");
          return {
            ok: true,
            code: 0,
            action,
            via: "systemParameterEnhance",
            message: "已请求关闭扩展服务并触发清理"
          };
        }
      } catch (_e) {
      }
    }
    return ctlRes;
  }

  async probeGmsOverlayAsync(): Promise<AnCoActionResult> {
    return this.runControlActionAsync("gms_probe");
  }

  async rollbackGmsOverlayAsync(): Promise<AnCoActionResult> {
    const ctlRes = await this.runControlActionAsync("gms_rollback");
    if (ctlRes.ok) {
      return {
        ok: true,
        code: 0,
        action: "gms_rollback",
        via: ctlRes.via,
        message: "已一键回滚至关闭态：覆层已卸除、隔离缓存已清空、基础分区零改动"
      };
    }
    if (ctlRes.code === -38) {
      try {
        const sp: any = systemParameterEnhance;
        if (sp && typeof sp.setSync === "function") {
          sp.setSync(ANCO_GMS_MODE_PARAM_KEY, "off");
          return {
            ok: true,
            code: 0,
            action: "gms_rollback",
            via: "systemParameterEnhance",
            message: "已写入关闭参数触发按需覆层回滚与缓存清理"
          };
        }
      } catch (_e) {
      }
    }
    return ctlRes;
  }

  async loadCombinedStatusAsync(opts?: { forceProbeFusionSa?: boolean }): Promise<AnCoCombinedStatus> {
    const paramInfo = this.readEnableParamDetailed();
    const enableVal = paramInfo.value;
    const gmsParamInfo = this.readGmsModeParamDetailed();
    const gmsVal = gmsParamInfo.value;
    const miteePayParamInfo = this.readMiteePayParamDetailed();
    const miteePayVal = miteePayParamInfo.value;
    const forceProbe = Boolean(opts && opts.forceProbeFusionSa === true);
    try {
      if (ctrlNative && typeof ctrlNative.ancoGetStatusAsync === "function") {
        const raw = String(await ctrlNative.ancoGetStatusAsync() || "");
        const parsed = parseAnCoCombinedStatusJson(raw, enableVal, gmsVal, miteePayVal);
        const fusionState = await this.getFusionRuntimeStateAsync({
          forceProbe,
          enableVal,
          enableParamAvailable: paramInfo.available,
          nativeStatus: parsed.nativeStatus,
          freezerStatus: parsed.freezerStatus
        });
        parsed.fusionState = fusionState;
        if (!paramInfo.available && parsed.freezerStatus.present && parsed.freezerStatus.containerEnabled) {
          parsed.containerEnabledParam = true;
          parsed.enableParamValue = "1";
        } else if (!paramInfo.available && fusionState.available && fusionState.containerStarted) {
          parsed.containerEnabledParam = true;
          parsed.enableParamValue = "1";
        }
        if (!gmsParamInfo.available && parsed.gmsOverlayStatus.present) {
          parsed.gmsModeParamValue = parsed.gmsOverlayStatus.mode;
        }
        if (!miteePayParamInfo.available && parsed.gmsOverlayStatus.present) {
          parsed.miteePayEnabledParam = parsed.gmsOverlayStatus.s4PayEnabled;
          parsed.miteePayParamValue = parsed.miteePayEnabledParam ? "1" : "0";
        }
        return parsed;
      }
      const fusionState = await this.getFusionRuntimeStateAsync({
        forceProbe,
        enableVal,
        enableParamAvailable: paramInfo.available
      });
      const d = defaultCombinedStatus();
      d.enableParamValue = enableVal;
      d.containerEnabledParam = enableVal === "1" || (fusionState.available && fusionState.containerStarted);
      d.gmsModeParamValue = gmsVal;
      d.miteePayParamValue = miteePayVal;
      d.miteePayEnabledParam = miteePayVal === "1";
      d.fusionState = fusionState;
      d.error = fusionState.available ? "" : "原生状态接口暂不可用";
      return d;
    } catch (_e) {
      const fusionState = await this.getFusionRuntimeStateAsync({
        forceProbe,
        enableVal,
        enableParamAvailable: paramInfo.available
      });
      const d = defaultCombinedStatus();
      d.ok = false;
      d.enableParamValue = enableVal;
      d.containerEnabledParam = enableVal === "1";
      d.gmsModeParamValue = gmsVal;
      d.miteePayParamValue = miteePayVal;
      d.miteePayEnabledParam = miteePayVal === "1";
      d.fusionState = fusionState;
      d.error = "读取容器状态异常，请稍后重试";
      return d;
    }
  }

  /* b000045-r2 P0-3: Single unified idle-standby gate enforcing all 6 init/lifecycle param guards
   * (ctlState, ctlPrestart, nativeActive, stopFailed, rgmState, restartPhase) AND f.containerStarted. */
  private isTrustedIdleStandbyCore(
    st: AnCoCombinedStatus,
    opts?: { allowEnableOne?: boolean; allowRestartProbeError?: boolean }
  ): boolean {
    if (!st.ok || st.source === "direct_denied" || st.nativeStatusState !== "ok") {
      return false;
    }
    const n = st.nativeStatus;
    if (!n.present || !n.runningKnown || n.running !== false ||
        n.containerAlive || n.bootCompleted || n.ondemandSaQuiescing ||
        /^running$/i.test(n.containerStatus) || !n.ok || n.fusionCtlRet !== 0 || n.err !== "") {
      return false;
    }
    if (n.isuladRunning || n.brokerRunning || n.containerPid > 0) {
      return false;
    }
    if (!(opts && opts.allowEnableOne === true) && st.enableParamValue === "1") {
      return false;
    }
    const ctlState = this.readSysParamRaw(FUSION_CTL_STATE_KEY).value;
    const ctlPrestart = this.readSysParamRaw(FUSION_CTL_PRESTART_KEY).value;
    const nativeActive = this.readSysParamRaw(ANCO_NATIVE_ACTIVE_KEY).value;
    const stopFailed = this.readSysParamRaw(ANCO_NATIVE_STOP_FAILED_KEY).value;
    const rgmState = this.readSysParamRaw(RGM_STATE_HMOS_KEY).value;
    const restartPhase = this.readSysParamRaw(ANCO_NATIVE_RESTART_PHASE_KEY).value;
    if (this.isActiveStatusParam(ctlState) ||
        this.isActiveStatusParam(ctlPrestart) ||
        this.isActiveStatusParam(nativeActive) ||
        this.isActiveStatusParam(stopFailed) ||
        this.isRgmStateActiveOrTransitional(rgmState) ||
        this.isRestartPhaseNonIdle(restartPhase)) {
      return false;
    }
    const f = st.fusionState;
    if (f && f.available && f.containerStarted) {
      return false;
    }
    if (f && f.error && !(opts && opts.allowRestartProbeError === true)) {
      return false;
    }
    return true;
  }

  /* P1-12: Poll combined status to confirm container has actually converged to running=false */
  async confirmContainerStoppedAsync(
    maxPolls: number = 6,
    pollIntervalMs: number = 150
  ): Promise<{ stopped: boolean; code: number; message: string }> {
    const tries = Math.max(1, Math.min(20, Math.floor(maxPolls)));
    const delayMs = Math.max(0, Math.min(2000, Math.floor(pollIntervalMs)));
    let sawRestartStandby = false;
    for (let i = 0; i < tries; ++i) {
      if (i > 0 && delayMs > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
      }
      /* b000045-r2 P0-5b/P0-3: When restart_device=true is already latched, check passive status first
       * through unified isTrustedIdleStandbyCore so true 0-instance idle standby never wakes SA 66854
       * or falsely reports -16, while ANY active/transitional/stop_failed/restart_phase blocks bypass. */
      const rdBefore = this.readSysParamRaw(FUSION_RESTART_DEVICE_KEY).value;
      if (rdBefore === "true") {
        const stPassive = await this.loadCombinedStatusAsync({ forceProbeFusionSa: false });
        if (this.isTrustedIdleStandbyCore(stPassive)) {
          return { stopped: true, code: 0, message: "容器已停止" };
        }
      }

      const st = await this.loadCombinedStatusAsync({ forceProbeFusionSa: true });
      if (!st.ok) {
        hilog.warn(0xD100, "AnCoBridge", "confirmContainerStoppedAsync status failed err=%{public}s", st.error || "status_error");
        return {
          stopped: false,
          code: -5,
          message: "无法确认容器是否已停止，请稍后重试"
        };
      }
      const n = st.nativeStatus;
      const f = st.fusionState;
      const rdNow = this.readSysParamRaw(FUSION_RESTART_DEVICE_KEY).value;
      const isIdleStandbyRestart = (
        (rdBefore === "true" || rdNow === "true") &&
        this.isTrustedIdleStandbyCore(st, { allowEnableOne: true, allowRestartProbeError: true })
      );
      if (isIdleStandbyRestart) {
        if (st.enableParamValue !== "1") {
          return { stopped: true, code: 0, message: "容器已停止" };
        }
        sawRestartStandby = true;
      }
      if (st.source === "direct_denied" || st.nativeStatusState !== "ok" || !n.present ||
          !n.runningKnown || !n.ok || n.fusionCtlRet !== 0 || n.err !== "" || !f || f.error ||
          (f.available && f.runningStatus !== FUSION_CONTAINER_STOPPED && f.runningStatus !== FUSION_CONTAINER_STARTED)) {
        return { stopped: false, code: -5, message: "缺少可信的停服回执，禁止切换" };
      }
      if (n.running === false && !n.ondemandSaQuiescing && !/^running$/i.test(n.containerStatus) &&
          (!f.available || (f.runningStatus === FUSION_CONTAINER_STOPPED && f.containerStarted === false))) {
        return { stopped: true, code: 0, message: "容器已停止" };
      }
    }
    if (sawRestartStandby) {
      return {
        stopped: false,
        code: 1013,
        message: formatFusionErrorDetail(1013, "安卓兼容环境待初始化，请先关闭运行开关后再切换")
      };
    }
    return {
      stopped: false,
      code: -16,
      message: "容器仍在运行中，请稍后重试"
    };
  }

  /* P0-03: Poll native status after restart_req=1 to verify new container instance identity */
  async confirmRestartNewInstanceAsync(
    prevContainerId: string,
    prevPid: number,
    prevInstanceGen: number = 0,
    maxPolls: number = 8,
    pollIntervalMs: number = 250
  ): Promise<{
    confirmed: boolean;
    aborted: boolean;
    code: number;
    containerId: string;
    containerPid: number;
    instanceGen: number;
    message: string;
  }> {
    const tries = Math.max(1, Math.min(30, Math.floor(maxPolls)));
    const delayMs = Math.max(0, Math.min(2000, Math.floor(pollIntervalMs)));
    if (!validContainerId(prevContainerId) && !validAnchor(prevPid) && !validAnchor(prevInstanceGen)) {
      return { confirmed: false, aborted: true, code: -74, containerId: "", containerPid: 0,
        instanceGen: 0, message: "重启回执缺少旧实例身份" };
    }
    let lastCid = "";
    let lastPid = 0;
    let lastGen = 0;
    for (let i = 0; i < tries; ++i) {
      if (i > 0 && delayMs > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
      }
      const st = await this.loadCombinedStatusAsync();
      if (!st.ok || st.nativeStatusState !== "ok" || st.source === "direct_denied" || !st.nativeStatus.present) {
        continue;
      }
      const n = st.nativeStatus;
      lastCid = n.containerId;
      lastPid = n.containerPid;
      lastGen = n.instanceGen;
      if (!n.ok || n.err.length > 0 || n.fusionCtlRet !== 0) {
        hilog.warn(0xD100, "AnCoBridge", "restart error err=%{public}s ret=%{public}d", n.err, n.fusionCtlRet);
        return {
          confirmed: false,
          aborted: true,
          code: -5,
          containerId: lastCid,
          containerPid: lastPid,
          instanceGen: lastGen,
          message: "重启过程中出现异常，未能启动新的安卓环境"
        };
      }
      if (n.runningKnown && n.running && !n.ondemandSaQuiescing &&
          (n.action === "start" || n.action === "status") && !/^(stopped|exited)$/i.test(n.containerStatus)) {
        const genChanged = validAnchor(prevInstanceGen) && n.instanceGen > prevInstanceGen;
        const cidChanged = validContainerId(prevContainerId) && validContainerId(n.containerId) && n.containerId !== prevContainerId;
        const pidChanged = validAnchor(prevPid) && validAnchor(n.containerPid) && n.containerPid !== prevPid;
        if (validAnchor(prevInstanceGen) ? genChanged : cidChanged || pidChanged) {
          return {
            confirmed: true,
            aborted: false,
            code: 0,
            containerId: n.containerId,
            containerPid: n.containerPid,
            instanceGen: n.instanceGen,
            message: "安卓环境已重启就绪"
          };
        }
      }
    }
    return {
      confirmed: false,
      aborted: false,
      code: -110,
      containerId: lastCid,
      containerPid: lastPid,
      instanceGen: lastGen,
      message: "已提交重启请求，正在等待环境恢复"
    };
  }

  async runControlActionAsync(action: string, requestId?: string): Promise<AnCoActionResult> {
    if (action === "enable" || action === "disable") return this.setContainerEnableAsync(action === "enable");
    const switchMode = action === "gms_gms" || action === "gms_microg" || action === "gms_off" ||
      action === "gms_rollback" || action === "gms_probe";
    if (action !== "restart" && !switchMode) {
      return this.dispatchControlAsync(action, requestId || this.nextLifecycleReqId(action || "ctl"));
    }
    const lock = this.tryAcquireLifecycleLock(action);
    if (!lock.ok) return { ok: false, code: -16, action, via: "lifecycle_guard", message: "正在处理上一次操作，请稍候重试" };
    try {
      if (switchMode) {
        const evidence = await this.confirmContainerStoppedAsync(1, 0);
        if (!evidence.stopped || this.readEnableParam() === "1") {
          return { ok: false, code: evidence.stopped ? -16 : evidence.code, action, via: "lifecycle_guard",
            message: evidence.stopped ? "启动参数仍开启，已中止切换" : evidence.message };
        }
      }
      return await this.dispatchControlAsync(action, lock.reqId);
    } finally {
      this.releaseLifecycleLock(lock.reqId);
    }
  }

  private async dispatchControlAsync(action: string, reqId: string, txEpoch?: number): Promise<AnCoActionResult> {
    if (action !== "enable" && action !== "disable" &&
        action !== "mitee_pay_enable" && action !== "mitee_pay_disable" &&
        action !== "freeze" && action !== "thaw" && action !== "restart" &&
        action !== "gms_off" && action !== "gms_microg" && action !== "gms_gms" &&
        action !== "gms_rollback" && action !== "gms_probe") {
      return { ok: false, code: -13, action, via: "client_guard", requestId: reqId, message: "未授权的安卓方案控制操作" };
    }
    try {
      if (ctrlNative && typeof ctrlNative.ancoControlAsync === "function") {
        const useEpochArg = (action === "enable" || action === "disable") &&
          typeof txEpoch === "number" && Number.isSafeInteger(txEpoch) && txEpoch > 0;
        const raw = String(
          (useEpochArg
            ? await ctrlNative.ancoControlAsync(action, "epoch=" + String(txEpoch))
            : await ctrlNative.ancoControlAsync(action)) || ""
        );
        const p = safeJsonParse(raw);
        if (p && typeof p === "object" && p.ok === true) {
          /* P0-02: Strict Fail-Closed IPC return code consistency.
           * NEVER rewrite {ok:true, code:-13} or missing/non-integer code into code:0! */
          const parsedCode = parseStrictNapiReturnCode(p.code);
          if (!parsedCode.valid || parsedCode.code !== 0) {
            const badCode = parsedCode.valid ? parsedCode.code : -74;
            hilog.warn(0xD100, "AnCoBridge", "dispatchControlAsync contradictory ok=true code=%{public}d", badCode);
            return {
              ok: false,
              code: badCode,
              action,
              via: safeStr(p.via, "ctrl_agent"),
              requestId: safeStr(p.requestId, reqId),
              message: "控制服务返回异常状态，请稍后重试"
            };
          }
          const res: AnCoActionResult = {
            ok: true,
            code: 0,
            action,
            via: safeStr(p.via, "ctrl_agent"),
            requestId: safeStr(p.requestId, reqId),
            message: safeStr(p.detail, "") || safeStr(p.message, "容器指令执行完成")
          };
          if (action === "restart") {
            if (p.restartSubmitted !== true) return { ok: false, code: -74, action, via: res.via, message: "未确认重启请求提交" };
            res.restartSubmitted = true;
            res.newInstanceConfirmed = false;
            res.previousContainerId = validContainerId(p.previousContainerId) ? p.previousContainerId : "";
            res.previousPid = validAnchor(p.previousPid) ? p.previousPid : 0;
            res.previousInstanceGen = validAnchor(p.previousInstanceGen) ? p.previousInstanceGen : 0;
          }
          return res;
        }
        const errParsed = p && typeof p === "object" ? parseStrictNapiReturnCode(p.code) : { valid: false, code: -1 };
        const failCode = (errParsed.valid && errParsed.code !== 0) ? errParsed.code : -1;
        return {
          ok: false,
          code: failCode,
          action,
          via: p && typeof p === "object" ? safeStr(p.via, "ctrl_agent") : "ctrl_agent",
          requestId: reqId,
          message: p && typeof p === "object"
            ? (safeStr(p.error, "") || safeStr(p.message, "容器控制请求被拒绝"))
            : "容器代理返回无效响应"
        };
      }
      return { ok: false, code: -38, action, via: "none", requestId: reqId, message: "容器控制服务暂不可用，请稍后重试" };
    } catch (_e) {
      hilog.error(0xD100, "AnCoBridge", "dispatchControlAsync threw action=%{public}s", action);
      return { ok: false, code: -1, action, via: "none", requestId: reqId, message: "容器控制调用异常，请稍后重试" };
    }
  }

  validateApkPath(rawInput: string): AnCoPathValidationResult {
    const localChk = validateApkInputPath(rawInput);
    if (!localChk.ok) return localChk;
    try {
      if (ctrlNative && typeof ctrlNative.ancoValidateApkPath === "function") {
        const raw = String(ctrlNative.ancoValidateApkPath(rawInput) || "");
        const p = safeJsonParse(raw);
        if (p && typeof p === "object") {
          return {
            ok: Boolean(p.ok === true),
            code: safeNum(p.code, p.ok ? 0 : -22),
            normalizedPath: safeStr(p.normalizedPath, localChk.normalizedPath),
            error: safeStr(p.error, "")
          };
        }
      }
    } catch (_e) {
    }
    return localChk;
  }

  async pickLocalApkUriAsync(): Promise<AnCoPathValidationResult> {
    try {
      const fp: any = filePicker;
      if (fp && typeof fp.DocumentViewPicker === "function") {
        const picker = new fp.DocumentViewPicker();
        const opts: any = { maxSelectNumber: 1, fileSuffixFilters: [".apk"] };
        const uris: any = await picker.select(opts);
        if (Array.isArray(uris) && uris.length > 0 && typeof uris[0] === "string") {
          return this.validateApkPath(uris[0]);
        }
        return { ok: false, code: -125, normalizedPath: "", error: "已取消选择 .apk 文件" };
      }
      return {
        ok: false,
        code: -38,
        normalizedPath: "",
        error: "当前环境未提供系统文件选择器，请在下方输入框填写 /storage/Users/currentUser/Download/...apk"
      };
    } catch (_e) {
      return {
        ok: false,
        code: -1,
        normalizedPath: "",
        error: "拉起系统文件选择器失败，可改为手动输入 Download 目录下的 .apk 路径"
      };
    }
  }

  /* Isolated probe for .130 official Fusion transferApk / transferApkV2 (11.4).
   * Production default install route remains the verified streaming opt1 controller. */
  probeNativeTransferApkCapability(): AnCoTransferApkProbeResult {
    const fm = this.getFusionNapiModule();
    const hasV1 = Boolean(fm && typeof fm.transferApk === "function");
    const hasV2 = Boolean(fm && typeof fm.transferApkV2 === "function");
    return {
      available: hasV1 || hasV2,
      hasTransferApk: hasV1,
      hasTransferApkV2: hasV2,
      productionDefaultRoute: "opt1_streaming_pkg_ctl",
      note: (hasV1 || hasV2)
        ? "检测到原生安装传输支持（当前默认走流式安装通道）"
        : "当前环境未开启原生安装传输，保持默认流式安装通道"
    };
  }

  async invokeNativeTransferApkProbeAsync(
    fileInfo: AnCoTransferApkFileInfo,
    extra?: string,
    timeoutMs: number = 15000
  ): Promise<AnCoActionResult> {
    const reqId = this.nextLifecycleReqId("transfer_apk_probe");
    if (!fileInfo || typeof fileInfo.uuid !== "string" || fileInfo.uuid.trim().length === 0 ||
        fileInfo.uuid.length > 128) {
      hilog.warn(0xD100, "AnCoBridge", "transferApk probe invalid uuid");
      return { ok: false, code: -22, action: "transfer_apk_probe", via: "client_guard", requestId: reqId, message: "安装包传输参数无效，请重试" };
    }
    if (typeof fileInfo.fileFd !== "number" || !Number.isFinite(fileInfo.fileFd) ||
        Math.floor(fileInfo.fileFd) !== fileInfo.fileFd || fileInfo.fileFd < 0) {
      hilog.warn(0xD100, "AnCoBridge", "transferApk probe invalid fileFd");
      return { ok: false, code: -9, action: "transfer_apk_probe", via: "client_guard", requestId: reqId, message: "安装包读取句柄无效，请重试" };
    }
    if (fileInfo.cloudProfileFd !== undefined &&
        (typeof fileInfo.cloudProfileFd !== "number" || !Number.isFinite(fileInfo.cloudProfileFd) ||
         Math.floor(fileInfo.cloudProfileFd) !== fileInfo.cloudProfileFd || fileInfo.cloudProfileFd < 0)) {
      hilog.warn(0xD100, "AnCoBridge", "transferApk probe invalid cloudProfileFd");
      return { ok: false, code: -9, action: "transfer_apk_probe", via: "client_guard", requestId: reqId, message: "安装包配置句柄无效，请重试" };
    }

    const fm = this.getFusionNapiModule();
    const useV2 = typeof extra === "string" && extra.length > 0 && Boolean(fm && typeof fm.transferApkV2 === "function");
    const useV1 = !useV2 && Boolean(fm && typeof fm.transferApk === "function");
    if (!useV2 && !useV1) {
      hilog.warn(0xD100, "AnCoBridge", "transferApk/transferApkV2 unavailable");
      return {
        ok: false,
        code: -38,
        action: "transfer_apk_probe",
        via: "hmos_fusion_manager_napi",
        requestId: reqId,
        message: "安装包传输服务暂不可用，请重试"
      };
    }

    const payload: AnCoTransferApkFileInfo = {
      uuid: fileInfo.uuid.trim(),
      fileFd: fileInfo.fileFd
    };
    if (fileInfo.cloudProfileFd !== undefined) {
      payload.cloudProfileFd = fileInfo.cloudProfileFd;
    }

    const boundTimeout = (typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs >= 50)
      ? Math.min(60000, Math.floor(timeoutMs))
      : 15000;

    return await new Promise<AnCoActionResult>((resolve) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          resolve({
            ok: false,
            code: -110,
            action: "transfer_apk_probe",
            via: useV2 ? "hmos_fusion_transferApkV2" : "hmos_fusion_transferApk",
            requestId: reqId,
            message: "安装包传输超时，请重试"
          });
        }
      }, boundTimeout);

      const finish = (res: AnCoActionResult): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(res);
      };

      const cb = (errCode: any): void => {
        const parsedCb = parseStrictNapiReturnCode(errCode);
        if (!parsedCb.valid) {
          hilog.warn(0xD100, "AnCoBridge", "transferApk callback invalid code");
          finish({
            ok: false,
            code: parsedCb.code,
            action: "transfer_apk_probe",
            via: useV2 ? "hmos_fusion_transferApkV2" : "hmos_fusion_transferApk",
            requestId: reqId,
            message: "安装包传输返回异常，请重试"
          });
          return;
        }
        if (parsedCb.code === 0) {
          finish({
            ok: true,
            code: 0,
            action: "transfer_apk_probe",
            via: useV2 ? "hmos_fusion_transferApkV2" : "hmos_fusion_transferApk",
            requestId: reqId,
            message: "安装包传输探测已就绪"
          });
          return;
        }
        finish({
          ok: false,
          code: parsedCb.code,
          action: "transfer_apk_probe",
          via: useV2 ? "hmos_fusion_transferApkV2" : "hmos_fusion_transferApk",
          requestId: reqId,
          message: formatFusionErrorDetail(parsedCb.code, "安装包传输未通过校验，请重试")
        });
      };

      try {
        const syncRet: any = useV2
          ? fm.transferApkV2(payload, extra as string, cb)
          : fm.transferApk(payload, cb);
        if (syncRet !== undefined) {
          const parsedSync = parseStrictNapiReturnCode(syncRet);
          if (!parsedSync.valid || parsedSync.code !== 0) {
            hilog.warn(0xD100, "AnCoBridge", "transferApk sync ret invalid=%{public}s", String(syncRet));
            finish({
              ok: false,
              code: parsedSync.valid ? parsedSync.code : -74,
              action: "transfer_apk_probe",
              via: useV2 ? "hmos_fusion_transferApkV2" : "hmos_fusion_transferApk",
              requestId: reqId,
              message: parsedSync.valid
                ? formatFusionErrorDetail(parsedSync.code, "安装包传输失败，请重试")
                : "安装包传输服务暂不可用，请重试"
            });
          }
        }
      } catch (err) {
        const code = extractNapiErrorCode(err, -1);
        hilog.error(0xD100, "AnCoBridge", "transferApk threw code=%{public}d", code);
        finish({
          ok: false,
          code,
          action: "transfer_apk_probe",
          via: useV2 ? "hmos_fusion_transferApkV2" : "hmos_fusion_transferApk",
          requestId: reqId,
          message: formatFusionErrorDetail(code, "安装包传输服务异常，请重试")
        });
      }
    });
  }

  async installApkAsync(rawInput: string, opts?: AnCoInstallApkOptions): Promise<AnCoActionResult> {
    const reqId = (opts && typeof opts.requestId === "string" && opts.requestId.length > 0)
      ? opts.requestId
      : this.nextLifecycleReqId("install_apk");
    const chk = this.validateApkPath(rawInput);
    if (!chk.ok) {
      return { ok: false, code: chk.code, action: "install_apk", via: "client_guard", requestId: reqId, message: chk.error };
    }
    try {
      if (ctrlNative && typeof ctrlNative.ancoInstallApkAsync === "function") {
        const raw = String(await ctrlNative.ancoInstallApkAsync(chk.normalizedPath) || "");
        const p = safeJsonParse(raw);
        if (p && typeof p === "object" && p.ok === true) {
          if (p.code !== undefined) {
            const codeChk = parseStrictNapiReturnCode(p.code);
            if (!codeChk.valid || codeChk.code !== 0) {
              return {
                ok: false,
                code: codeChk.valid ? codeChk.code : -74,
                action: "install_apk",
                via: safeStr(p.via, "dijun_anco_opt1_pkg_ctl"),
                requestId: reqId,
                errorCode: "CONTRADICTORY_INSTALL_CODE",
                message: "安装服务返回异常状态，请稍后重试"
              };
            }
          }
          const dRaw = (p.installDetail && typeof p.installDetail === "object") ? p.installDetail : null;
          /* P1-22: Strict Fail-Closed when structured installDetail is absent or pmsInstalled !== true!
           * NEVER default pmsInstalled to true or infer lease acquisition from thaw! */
          if (!dRaw) {
            hilog.warn(0xD100, "AnCoBridge", "installApkAsync missing installDetail");
            return {
              ok: false,
              code: -74,
              action: "install_apk",
              via: safeStr(p.via, "dijun_anco_opt1_pkg_ctl"),
              requestId: reqId,
              errorCode: "MISSING_INSTALL_DETAIL",
              message: "未能确认应用安装完成，请稍后重试"
            };
          }
          const bmsState = safeStr(dRaw.bmsSyncState, "pending_bms_sync");
          const cleanupErr = safeStr(dRaw.cleanupError, "");
          const detail: AnCoInstallDetail = {
            freezerUnfrozen: Boolean(dRaw.freezerUnfrozen === true),
            freezerLeaseAcquired: Boolean(dRaw.freezerLeaseAcquired === true),
            containerRunning: Boolean(dRaw.containerRunning === true),
            pmsInstalled: Boolean(dRaw.pmsInstalled === true),
            installedRecordWritten: Boolean(dRaw.installedRecordWritten === true),
            stagingCleaned: Boolean(dRaw.stagingCleaned === true),
            bmsSyncState: bmsState,
            sa66816Synced: Boolean(dRaw.sa66816Synced === true && bmsState === "verified_synced"),
            hasWarnings: Boolean(dRaw.hasWarnings === true || cleanupErr.length > 0),
            cleanupError: cleanupErr
          };
          if (!detail.pmsInstalled) {
            if (cleanupErr.length > 0) {
              hilog.warn(0xD100, "AnCoBridge", "installApkAsync pmsInstalled=false cleanupErr=%{public}s", cleanupErr);
            }
            const cleanSuffix = (!detail.stagingCleaned || cleanupErr.length > 0)
              ? "（临时文件尚未完全清理）"
              : "";
            return {
              ok: false,
              code: -5,
              action: "install_apk",
              via: safeStr(p.via, "dijun_anco_opt1_pkg_ctl"),
              requestId: reqId,
              errorCode: "PMS_INSTALL_UNCONFIRMED",
              installDetail: detail,
              message: "未能确认应用安装完成，请稍后重试" + cleanSuffix
            };
          }

          /* P1-22: Compose strictly honest user-facing status without fabricating BMS icon sync. */
          const warnParts: string[] = [];
          if (!detail.installedRecordWritten) warnParts.push("本地安装记录未落盘");
          if (!detail.stagingCleaned) {
            if (cleanupErr.length > 0) {
              hilog.warn(0xD100, "AnCoBridge", "installApkAsync cleanupErr=%{public}s", cleanupErr);
            }
            warnParts.push(cleanupErr.length > 0 ? "暂存文件清理未完成，可稍后重试" : "暂存文件未完全清理");
          }
          if (detail.hasWarnings && warnParts.length === 0) {
            if (cleanupErr.length > 0) {
              hilog.warn(0xD100, "AnCoBridge", "installApkAsync warning cleanupErr=%{public}s", cleanupErr);
            }
            warnParts.push(cleanupErr.length > 0 ? "清理临时文件时出现异常" : "存在非致命告警");
          }

          let honestMsg = detail.sa66816Synced
            ? "应用已安装完成，桌面图标已同步"
            : "应用已安装，桌面图标正在同步";
          if (warnParts.length > 0) {
            honestMsg += " [告警: " + warnParts.join("、") + "]";
          }
          const rawMsg = safeStr(p.message, "");
          if (rawMsg.length > 0 && rawMsg.indexOf("已同步 SA 66816") < 0 && rawMsg.indexOf("INSTALL_OK ") !== 0) {
            honestMsg = rawMsg + (warnParts.length > 0 ? (" [告警: " + warnParts.join("、") + "]") : "");
          }

          return {
            ok: true,
            code: 0,
            action: "install_apk",
            via: safeStr(p.via, "dijun_anco_opt1_pkg_ctl"),
            requestId: reqId,
            installDetail: detail,
            message: honestMsg
          };
        }
        const errCodeVal = p && typeof p === "object" ? safeNum(p.code, -1) : -1;
        const rawErrMsg = p && typeof p === "object" ? (safeStr(p.message, "") || safeStr(p.error, "")) : "";
        const failDetailRaw = (p && typeof p === "object" && p.installDetail && typeof p.installDetail === "object")
          ? p.installDetail
          : null;
        let failDetail: AnCoInstallDetail | undefined = undefined;
        let failCleanupSuffix = "";
        if (failDetailRaw) {
          const fCleanErr = safeStr(failDetailRaw.cleanupError, "");
          failDetail = {
            freezerUnfrozen: Boolean(failDetailRaw.freezerUnfrozen === true),
            freezerLeaseAcquired: Boolean(failDetailRaw.freezerLeaseAcquired === true),
            containerRunning: Boolean(failDetailRaw.containerRunning === true),
            pmsInstalled: Boolean(failDetailRaw.pmsInstalled === true),
            installedRecordWritten: Boolean(failDetailRaw.installedRecordWritten === true),
            stagingCleaned: Boolean(failDetailRaw.stagingCleaned === true),
            bmsSyncState: safeStr(failDetailRaw.bmsSyncState, "not_synced"),
            sa66816Synced: false,
            hasWarnings: Boolean(failDetailRaw.hasWarnings === true || fCleanErr.length > 0 || failDetailRaw.stagingCleaned === false),
            cleanupError: fCleanErr
          };
          if (fCleanErr.length > 0) {
            hilog.warn(0xD100, "AnCoBridge", "installApkAsync fail cleanupErr=%{public}s", fCleanErr);
            failCleanupSuffix = "（临时文件尚未完全清理）";
          } else if (failDetailRaw.stagingCleaned === false) {
            failCleanupSuffix = "（临时文件尚未完全清理）";
          }
        }
        const notRunning = Boolean(
          errCodeVal === ANCO_ERR_CONTAINER_NOT_RUNNING ||
          (p && p.containerNotRunning === true) ||
          (p && p.errorCode === "CONTAINER_NOT_RUNNING") ||
          rawErrMsg.indexOf("CONTAINER_NOT_RUNNING") >= 0
        );
        const baseErrMsg = notRunning
          ? "安卓方案容器未启动，请先开启容器后再安装 APK"
          : (rawErrMsg.length > 0 ? rawErrMsg : "APK 侧载校验或安装被拒绝");
        return {
          ok: false,
          code: notRunning ? ANCO_ERR_CONTAINER_NOT_RUNNING : errCodeVal,
          action: "install_apk",
          via: p && typeof p === "object" ? safeStr(p.via, "dijun_anco_opt1_pkg_ctl") : "dijun_anco_opt1_pkg_ctl",
          requestId: reqId,
          errorCode: notRunning ? "CONTAINER_NOT_RUNNING" : safeStr(p && typeof p === "object" ? p.errorCode : "", "INSTALL_FAILED"),
          containerNotRunning: notRunning,
          installDetail: failDetail,
          message: baseErrMsg + failCleanupSuffix
        };
      }
      return { ok: false, code: -38, action: "install_apk", via: "none", requestId: reqId, message: "应用安装服务暂不可用，请稍后重试" };
    } catch (_e) {
      hilog.error(0xD100, "AnCoBridge", "installApkAsync threw");
      return { ok: false, code: -1, action: "install_apk", via: "none", requestId: reqId, message: "应用安装调用异常，请稍后重试" };
    }
  }

  async listInstalledApksAsync(): Promise<AnCoListApksResult> {
    try {
      if (ctrlNative && typeof ctrlNative.ancoListApksAsync === "function") {
        const raw = String(await ctrlNative.ancoListApksAsync() || "");
        const p = safeJsonParse(raw);
        const dirReadError = Boolean(p && p.dirReadError === true);
        const truncated = Boolean(p && p.truncated === true);
        let identityConflict = Boolean(p && p.identityConflict === true);
        const listComplete = Boolean(p && p.ok === true && !dirReadError && p.listComplete !== false && !truncated && !identityConflict);
        if (p && p.ok === true && !dirReadError && Array.isArray(p.apps)) {
          const apps: AnCoInstalledApk[] = [];
          for (let i = 0; i < p.apps.length && i < 64; ++i) {
            const it = p.apps[i];
            if (it && typeof it === "object" && typeof it.package === "string" && it.package.length > 0) {
              const itemConflict = Boolean(it.identityConflict === true);
              if (itemConflict) identityConflict = true;
              apps.push({
                pkg: it.package,
                label: safeStr(it.label, it.package),
                mainActivity: safeStr(it.mainActivity, safeStr(it.main_activity, "")),
                versionName: safeStr(it.versionName, safeStr(it.version_name, "")),
                signSha256: safeStr(it.signSha256, safeStr(it.sign_sha256, "")),
                signer: safeStr(it.signer, ""),
                source: safeStr(it.source, ""),
                identityConflict: itemConflict
              });
            }
          }
          const finalComplete = listComplete && !identityConflict;
          return {
            ok: true,
            code: 0,
            dirAbsent: Boolean(p.dirAbsent) && !dirReadError,
            dirReadError: false,
            listComplete: finalComplete,
            truncated,
            identityConflict,
            apps,
            error: ""
          };
        }
        return {
          ok: false,
          code: p ? safeNum(p.code, dirReadError ? -13 : -1) : -1,
          dirAbsent: false,
          dirReadError,
          listComplete: false,
          truncated,
          identityConflict,
          apps: [],
          error: p
            ? safeStr(p.error, safeStr(p.err, "读取已安装应用列表失败"))
            : "未能读取应用列表，请稍后重试"
        };
      }
      return {
        ok: false,
        code: -38,
        dirAbsent: false,
        dirReadError: false,
        listComplete: false,
        truncated: false,
        identityConflict: false,
        apps: [],
        error: "应用列表接口不可用"
      };
    } catch (_e) {
      return {
        ok: false,
        code: -1,
        dirAbsent: false,
        dirReadError: true,
        listComplete: false,
        truncated: false,
        identityConflict: false,
        apps: [],
        error: "读取已安装应用列表异常"
      };
    }
  }

  async uninstallApkAsync(rawPkg: string): Promise<AnCoActionResult> {
    const chk = validateAndroidPkgName(rawPkg);
    if (!chk.ok) {
      return { ok: false, code: chk.code, action: "uninstall", via: "client_guard", message: chk.error };
    }
    try {
      if (ctrlNative && typeof ctrlNative.ancoUninstallApkAsync === "function") {
        const raw = String(await ctrlNative.ancoUninstallApkAsync(chk.normalizedPath) || "");
        const p = safeJsonParse(raw);
        if (p && p.ok === true) {
          return {
            ok: true,
            code: 0,
            action: "uninstall",
            via: safeStr(p.via, "dijun_anco_opt1_pkg_ctl"),
            message: safeStr(p.message, "已卸载 " + chk.normalizedPath + " 并清理桌面快捷方式")
          };
        }
        return {
          ok: false,
          code: p ? safeNum(p.code, -1) : -1,
          action: "uninstall",
          via: p ? safeStr(p.via, "dijun_anco_opt1_pkg_ctl") : "dijun_anco_opt1_pkg_ctl",
          message: p ? (safeStr(p.error, "") || safeStr(p.message, "卸载 Android 应用被拒绝")) : "卸载代理返回无效响应"
        };
      }
      return { ok: false, code: -38, action: "uninstall", via: "none", message: "应用卸载服务暂不可用，请稍后重试" };
    } catch (_e) {
      hilog.error(0xD100, "AnCoBridge", "uninstallApkAsync threw");
      return { ok: false, code: -1, action: "uninstall", via: "none", message: "应用卸载调用异常，请稍后重试" };
    }
  }
}
