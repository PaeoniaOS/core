/* SPDX-License-Identifier: Apache-2.0
 * ControlBridge.ts - Slimmed & upgraded N-API bridge for Device Services (org.paeoniaos.device.services).
 * Zero 0-consumer shell toggles; safe default offlineNlp=false; dual-stack privacy apply;
 * 256-level torch + conditional dual-CCT; advanced reboot contract; game bridge sync.
 */
import ctrlNative from "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi";
import hilog from "@ohos:hilog";
import {
  TORCH_MAX_LEVEL,
  TORCH_MAX_TOTAL_MA,
  TORCH_THERM_STATE_CRIT_CLAMP,
  TORCH_THERM_STATE_SENSOR_UNAVAILABLE,
  TORCH_THERM_STATE_SHUTOFF,
  clampTorchLevel,
  clampTorchCct,
  computeMaxTorchLevelForCapMa
} from "./TorchMath";
import { validatePowerActionContract } from "./PowerProxyRouter";
import type { PowerMenuAction } from "./PowerProxyRouter";
import {
  AnCoBridge,
  FUSION_STOP_REASON_MANUAL_CLEAN,
  FUSION_DEFAULT_USER_ID
} from "./AnCoBridge";
import type {
  AnCoActionResult,
  FusionPrivacyVerifyResult,
  FusionRuntimeQueryOptions,
  FusionRuntimeState
} from "./AnCoBridge";

export type LogTier = "minimal" | "record" | "full";
export type LogCategory =
  | "general"
  | "camera"
  | "display"
  | "audio"
  | "gnss"
  | "network"
  | "battery"
  | "crash"
  | "anco";
export type FeedbackTemplateMode = "minimal" | "detailed";
export type ReproFrequency = "必现" | "偶现";

export interface LogCategoryOption {
  id: LogCategory;
  label: string;
  recommendedTier: LogTier;
  hint: string;
}

export const LOG_CATEGORY_OPTIONS: LogCategoryOption[] = [
  { id: "general", label: "常规与卡顿", recommendedTier: "minimal", hint: "日常卡顿、界面响应与通用系统状态" },
  { id: "camera",  label: "相机与人脸", recommendedTier: "minimal", hint: "拍照录像、人脸解锁与影像运行状态" },
  { id: "display", label: "屏幕与亮度", recommendedTier: "minimal", hint: "屏幕色彩、多屏同色、调光与亮度状态" },
  { id: "audio",   label: "声音与蓝牙", recommendedTier: "minimal", hint: "扬声器、耳机、蓝牙音效与马达振感" },
  { id: "gnss",    label: "定位与信号", recommendedTier: "minimal", hint: "卫星定位、传感器与网络通信状态" },
  { id: "battery", label: "发热与充电", recommendedTier: "record",  hint: "快充策略、旁路供电、发热与待机功耗" },
  { id: "crash",   label: "死机与重启", recommendedTier: "full",    hint: "异常重启、黑屏卡死与应用服务崩溃" },
  { id: "anco",    label: "安卓与应用", recommendedTier: "minimal", hint: "安卓应用兼容环境、安装与图形显示" }
];

export function getLogCategoryLabel(cat: string): string {
  for (let i = 0; i < LOG_CATEGORY_OPTIONS.length; ++i) {
    if (LOG_CATEGORY_OPTIONS[i].id === cat) return LOG_CATEGORY_OPTIONS[i].label;
  }
  if (cat === "network") return "网络与通信";
  return "常规与卡顿";
}

export function getRecommendedTierForCategory(cat: LogCategory): LogTier {
  for (let i = 0; i < LOG_CATEGORY_OPTIONS.length; ++i) {
    if (LOG_CATEGORY_OPTIONS[i].id === cat) return LOG_CATEGORY_OPTIONS[i].recommendedTier;
  }
  return "minimal";
}

export const AH_FIELD_HAPTICS = 1 << 0;
export const AH_FIELD_AUDIO = 1 << 1;
export const AH_FIELD_ALL = 0x03;

export const PRIV_FIELD_PURITY = 1 << 0;
export const PRIV_FIELD_NLP = 1 << 1;
export const PRIV_FIELD_ALL = 0x03;

export interface NlpPrivacyParseResult {
  found: boolean;
  offlinePrivacyMode: boolean;
}

export interface ControlCenterState {
  /* Section 1: battery (normal daily bypass strictly decoupled from game bypass) */
  chargeLimit: number;
  bypass80: boolean;
  normalBypassEnable: boolean;
  gameBypassEnable: boolean;
  gameBypassSocMin: number; /* [20, 95], default 80 */
  ppsUnlock: boolean;
  powerCapW: number;
  nightGuard: boolean;
  reverse10w: boolean;
  battPct: number;
  battTempDeciC: number;
  battHealthPct: number;
  guardOnline: boolean;
  bypassArmedLive: boolean;
  bypassActiveLive: boolean;
  chargeEnableLive: boolean;
  smartChgHex: string;

  /* Section 2: audio_haptics (Contract B SSOT + backend readback) */
  hapPreset: number;
  tapPct: number;
  kbdPct: number;
  ringPct: number;
  clabDms: number;
  f0TrimHz: number;
  usbDacBp: boolean;
  spatial_dapDax3Profile: number; /* 0=off, 1=dynamic, 2=movie, 3=music, 4=voice */
  spatial_dapDax3DspProfile: number; /* -1=off, 0..3 DSP profile */
  a2hSync: boolean;
  btSpatialAudioEnable: boolean;
  btHeadTrackerEnable: boolean;
  btHeadTrackerRecenterSeq: number;
  audioBackendConfirmed: boolean;
  audioBackendSpatialDapDax3Profile: number;
  audioBackendBtSpatialEnable: boolean;
  audioBackendBtHeadTrackerEnable: boolean;
  audioBackendBtRecenterSeq: number;

  /* Section 3: touch_assist */
  edgeLevel: number; /* 0..3 */
  wetTouch: boolean;
  gloveFilm: boolean;

  /* Section 4: privacy_purify */
  purityMask: number; /* 6-bit mask */
  offlineNlp: boolean; /* Safe default false (0) */
  legacyGnssNlpOrphan: boolean;

  /* Section 6: system_tools + torch + game_bridge */
  physicalPowerKeyStock: boolean;
  torchLevel: number;
  torchCct: number;
  torchMa: number;
  torchDualCctVerified: boolean;
  torchThermalState: number;
  torchThermalSensorOk: boolean;
  torchThermalCapMa: number;
  torchMaxLevel: number;
  torchFlashThermDeciC: number;
  torchShutoffLatched: boolean;
  torchRememberedLevel: number; /* persisted 1..255 across OFF, 0 if unset */
  torchRememberedCct: number; /* persisted 0..100 across OFF, default 50 */
  torchPowerOwner: string;
  gameBridgeActive: boolean;
  gameBridgeBundle: string;
  gameBridgeRateHz: number;
  rebootTarget: number;

  /* Section 7: display_color (Track-3 mi_disp_policy.conf + Wave H2 CIE 2015 multi-panel color) */
  dispMultiScreenSameColor: boolean; /* multi_screen_same_color / cie2015_enable (default true) */
  dispColorModePreset: number; /* 0=pro/CIE2015, 1=vivid, 2=bright, 3=sRGB (default 0) */
  dispDcEnable: boolean;
  dispDcBacklight: number;
  dispGirPolicy: number; /* 0=OFF, 1=ON, 2=AUTO_BL */
  dispDbiEnable: boolean;
  dispDbiRaw: number;
  dispCie2015D75: boolean; /* false=D65 standard multi-panel, true=D75 cool crisp */
  dispNonblankBlFloorHw: number; /* 0=auto, 15..411 ultra-dark floor */
  dispTruetoneEnable: boolean;
  dispPaperMatteEbook: boolean;
  dispPolicySynced: boolean;
  /* Read-only runtime telemetry from /data/vendor/display/display_color_runtime.state */
  dispRuntimeStatePresent: boolean;
  dispCie2015Active: boolean;
  dispCie2015Source: "persist" | "vendor_o2s" | "fallback_none";
  dispCie2015LutFile: string;
  dispDcHwSupported: boolean;
  dispFlatmodeHwSupported: boolean;
  dispDbiHwVal: number;
  dispAmbientCctK: number;
  dispRuntimePolicySynced: boolean;
}

export interface DisplayColorActionResult {
  ok: boolean;
  code: number;
  error: string;
  configSaved: boolean;
  displayPrimaryWritten: boolean;
  hotNotifySent?: boolean;
}

export interface PrivacyApplyResult {
  ok: boolean;
  configSaved: boolean;
  privacyApplied: boolean;
  privacyDegraded: boolean;
  privacyCode: number;
  privacyMessage: string;
}

export function dax3UiToDsp(uiProfile: number): number {
  const lut = [-1, 0, 1, 2, 3];
  const idx = uiProfile | 0;
  return (idx >= 0 && idx < lut.length) ? lut[idx] : -1;
}

export type TorchSyncMode = "agent" | "system" | "system_restore" | "sync_off" | "probe" | "force_off";

export interface TorchActionResult {
  ok: boolean;
  code: number;
  error: string;
  level: number;
  cct: number;
  effMa: number;
  led1Ma: number;
  led2Ma: number;
  dualCctVerified: boolean;
  thermalState: number;
  thermalSensorOk: boolean;
  thermalCapMa: number;
  maxLevel: number;
  flashThermDeciC: number;
  shutoffLatched: boolean;
  powerOwner: string;
  syncOff: boolean;
  probeOnly: boolean;
  forceOff: boolean;
  restored: boolean;
}

export interface PowerActionResult {
  ok: boolean;
  code: number;
  action: string;
  wroteDjbc: boolean;
  message: string;
  error: string;
}

export interface GameBridgeSyncResult {
  ok: boolean;
  code: number;
  active: boolean;
  bundle: string;
  fastinput300Hz: boolean;
  touchReportRateHz: number;
  perfProfile: string;
  error: string;
}

export interface LogSanitizeCounts {
  imei: number;
  imsi: number;
  iccid: number;
  sn: number;
  udid: number;
  phone: number;
  email: number;
  wifiSsid: number;
  wifiBssid: number;
  wifiPsk: number;
  password: number;
  mac: number;
  publicIp: number;
  ipv6: number;
  gpsCoord: number;
  token: number;
  cookie: number;
  privateKey: number;
  sno: number;
  cta: number;
  fpUid: number;
  camFuseId: number;
}

export interface LogPingResult {
  ok: boolean;
  code: number;
  error: string;
  romVersion: string;
  recording: boolean;
  readOnly: boolean;
  offlineOnly: boolean;
  sanitizationEnforced: boolean;
}

export interface LogEstimateResult {
  ok: boolean;
  code: number;
  error: string;
  tier: string;
  category: string;
  rawBytes: number;
  rawMb: string;
  estArchiveBytes: number;
  estMb: string;
  fileCount: number;
  skippedCount: number;
  symlinkRejected: number;
  deniedRejected: number;
  freeBytes: number;
  freeMb: string;
  minFreeBytes: number;
  minFreeMb: string;
  enoughSpace: boolean;
  outDir: string;
}

export interface LogRecordStatus {
  ok: boolean;
  code: number;
  error: string;
  active: boolean;
  autoStopped: boolean;
  category: string;
  startWallSec: number;
  elapsedSec: number;
  maxSec: number;
  remainingSec: number;
  baselineHilog: number;
  baselineFault: number;
}

export interface LogExportResult {
  ok: boolean;
  code: number;
  error: string;
  tier: string;
  category: string;
  archiveName: string;
  archivePath: string;
  archiveBytes: number;
  archiveMb: string;
  rawBytes: number;
  fileCount: number;
  skippedCount: number;
  symlinkRejected: number;
  deniedRejected: number;
  romVersion: string;
  recordAutoStopped: boolean;
  recordElapsedSec: number;
  sanitizationEnforced: boolean;
  sanitizeTotal: number;
  sanitizeCounts: LogSanitizeCounts;
  excludedNotice: string;
  previewExcerpt: string;
}

export interface LogHealthSummary {
  ok: boolean;
  code: number;
  error: string;
  romVersion: string;
  kernelVersion: string;
  selinuxMode: string;
  pstoreCount: number;
  faultloggerCount: number;
  recentFaultProcs: string[];
  latestFaultEpoch: number;
  latestPstoreEpoch: number;
  avcDeniedCount: number;
  outDir: string;
  freeBytes: number;
  freeMb: string;
}

export interface LogExportItem {
  name: string;
  bytes: number;
  sizeMb: string;
  mtimeEpoch: number;
}

export interface LogListExportsResult {
  ok: boolean;
  code: number;
  error: string;
  outDir: string;
  freeBytes: number;
  freeMb: string;
  count: number;
  totalCount: number;
  items: LogExportItem[];
}

export interface LogDeleteExportResult {
  ok: boolean;
  code: number;
  error: string;
  deletedName: string;
  freedBytes: number;
  freeBytes: number;
  freeMb: string;
  outDir: string;
}

export interface DetailedFeedbackTemplateInput {
  romVersion: string;
  kernelVersion?: string;
  categoryLabel?: string;
  frequency: ReproFrequency;
  anomalySummary?: string;
  steps: string;
  attachment: string;
}

export interface InstallPackageResult {
  ok: boolean;
  code: number;
  message: string;
}

export function emptySanitizeCounts(): LogSanitizeCounts {
  return {
    imei: 0, imsi: 0, iccid: 0, sn: 0, udid: 0, phone: 0, email: 0,
    wifiSsid: 0, wifiBssid: 0, wifiPsk: 0, password: 0, mac: 0,
    publicIp: 0, ipv6: 0, gpsCoord: 0, token: 0, cookie: 0, privateKey: 0,
    sno: 0, cta: 0, fpUid: 0, camFuseId: 0
  };
}

export function formatSanitizeCountsSummary(counts: LogSanitizeCounts): string {
  const rows: [string, number][] = [
    ["IMEI", counts.imei], ["IMSI", counts.imsi], ["ICCID", counts.iccid],
    ["序列号 SN", counts.sn], ["设备标识 UDID", counts.udid], ["手机号", counts.phone],
    ["邮箱", counts.email], ["Wi-Fi SSID", counts.wifiSsid], ["Wi-Fi BSSID", counts.wifiBssid],
    ["Wi-Fi PSK", counts.wifiPsk], ["密码键值", counts.password], ["MAC 地址", counts.mac],
    ["公网 IPv4", counts.publicIp], ["IPv6 地址", counts.ipv6], ["精确经纬度", counts.gpsCoord],
    ["认证与接口密钥", counts.token], ["Cookie", counts.cookie], ["私钥块", counts.privateKey],
    ["出厂号 SNO", counts.sno], ["CTA 入网码", counts.cta],
    ["指纹标识", counts.fpUid], ["相机模组标识", counts.camFuseId]
  ];
  const nonZero: string[] = [];
  for (let i = 0; i < rows.length; ++i) {
    if (rows[i][1] > 0) nonZero.push(rows[i][0] + ": " + String(rows[i][1]) + " 条");
  }
  return nonZero.length === 0
    ? "本次日志 22 类规则全部扫描完成，命中 0 条敏感信息"
    : nonZero.join(" | ");
}

export function buildMinimalFeedbackTemplate(
  romVersion: string,
  frequency: ReproFrequency,
  steps: string,
  attachment: string,
  categoryLabel?: string
): string {
  const rv = (romVersion && romVersion.trim().length > 0) ? romVersion.trim() : "HarmonyOS-7.0.0.130-SP10-Alpha1-dijun";
  const freq: ReproFrequency = (frequency === "必现") ? "必现" : "偶现";
  const st = (steps && steps.trim().length > 0) ? steps.trim() : "1. 2. 3.";
  const att = (attachment && attachment.trim().length > 0) ? attachment.trim() : "请附上 Download/DijunLogs/ 下导出的 .tar.gz";
  const cat = (categoryLabel && categoryLabel.trim().length > 0) ? (" | 场景: " + categoryLabel.trim()) : "";
  return (
    "ROM 版本: " + rv + cat + "\n" +
    "必现或偶现: " + freq + "\n" +
    "简短复现步骤: " + st + "\n" +
    "脱敏日志附件: " + att
  );
}

export function buildDetailedFeedbackTemplate(input: DetailedFeedbackTemplateInput): string {
  const rv = (input.romVersion && input.romVersion.trim().length > 0)
    ? input.romVersion.trim()
    : "HarmonyOS-7.0.0.130-SP10-Alpha1-dijun";
  const kv = (input.kernelVersion && input.kernelVersion.trim().length > 0)
    ? input.kernelVersion.trim()
    : "未读取";
  const cat = (input.categoryLabel && input.categoryLabel.trim().length > 0)
    ? input.categoryLabel.trim()
    : "常规与卡顿";
  const freq: ReproFrequency = (input.frequency === "必现") ? "必现" : "偶现";
  const anom = (input.anomalySummary && input.anomalySummary.trim().length > 0)
    ? input.anomalySummary.trim()
    : "本机未检测到明显异常重启或崩溃记录";
  const st = (input.steps && input.steps.trim().length > 0)
    ? input.steps.trim()
    : "1. 操作步骤\n2. 预期结果\n3. 实际现象";
  const att = (input.attachment && input.attachment.trim().length > 0)
    ? input.attachment.trim()
    : "请附上 Download/DijunLogs/ 下导出的脱敏日志包 (.tar.gz)";
  return (
    "## 问题反馈排查单\n" +
    "- 设备型号: Xiaomi 15S Pro (dijun)\n" +
    "- 系统版本: " + rv + "\n" +
    "- 内核版本: " + kv + "\n" +
    "- 问题分类: " + cat + "\n" +
    "- 出现频率: " + freq + "\n" +
    "- 本机异常摘要: " + anom + "\n" +
    "- 复现步骤:\n" + st + "\n" +
    "- 脱敏日志附件: " + att
  );
}

export function defaultControlState(): ControlCenterState {
  return {
    chargeLimit: 100,
    bypass80: false,
    normalBypassEnable: false,
    gameBypassEnable: false,
    gameBypassSocMin: 80,
    ppsUnlock: true,
    powerCapW: 90,
    nightGuard: true,
    reverse10w: false,
    battPct: 0,
    battTempDeciC: 0,
    battHealthPct: 0,
    guardOnline: false,
    bypassArmedLive: false,
    bypassActiveLive: false,
    chargeEnableLive: true,
    smartChgHex: "0x00000000",

    hapPreset: 0,
    tapPct: 52,
    kbdPct: 46,
    ringPct: 58,
    clabDms: 60,
    f0TrimHz: 0,
    usbDacBp: false,
    spatial_dapDax3Profile: 0,
    spatial_dapDax3DspProfile: -1,
    a2hSync: false,
    btSpatialAudioEnable: false,
    btHeadTrackerEnable: false,
    btHeadTrackerRecenterSeq: 0,
    audioBackendConfirmed: false,
    audioBackendSpatialDapDax3Profile: -1,
    audioBackendBtSpatialEnable: false,
    audioBackendBtHeadTrackerEnable: false,
    audioBackendBtRecenterSeq: 0,

    edgeLevel: 2,
    wetTouch: true,
    gloveFilm: false,

    purityMask: 0x07,
    offlineNlp: false,
    legacyGnssNlpOrphan: false,

    physicalPowerKeyStock: true,
    torchLevel: 0,
    torchCct: 50,
    torchMa: 0,
    torchDualCctVerified: false,
    torchThermalState: 0,
    torchThermalSensorOk: true,
    torchThermalCapMa: TORCH_MAX_TOTAL_MA,
    torchMaxLevel: TORCH_MAX_LEVEL,
    torchFlashThermDeciC: -9999,
    torchShutoffLatched: false,
    torchRememberedLevel: 0,
    torchRememberedCct: 50,
    torchPowerOwner: "none",
    gameBridgeActive: false,
    gameBridgeBundle: "none",
    gameBridgeRateHz: 135,
    rebootTarget: 0,

    dispMultiScreenSameColor: true,
    dispColorModePreset: 0,
    dispDcEnable: false,
    dispDcBacklight: 0,
    dispGirPolicy: 2,
    dispDbiEnable: true,
    dispDbiRaw: 0,
    dispCie2015D75: false,
    dispNonblankBlFloorHw: 0,
    dispTruetoneEnable: false,
    dispPaperMatteEbook: false,
    dispPolicySynced: false,
    dispRuntimeStatePresent: false,
    dispCie2015Active: false,
    dispCie2015Source: "fallback_none",
    dispCie2015LutFile: "",
    dispDcHwSupported: false,
    dispFlatmodeHwSupported: false,
    dispDbiHwVal: 0,
    dispAmbientCctK: 0,
    dispRuntimePolicySynced: false
  };
}

function isHwsChar(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\v" || ch === "\f";
}

function utf8CharBytes(str: string, idx: number): { bytes: number; step: number } {
  const c = str.charCodeAt(idx);
  if (c <= 0x7F) return { bytes: 1, step: 1 };
  if (c <= 0x7FF) return { bytes: 2, step: 1 };
  if (c >= 0xD800 && c <= 0xDBFF && idx + 1 < str.length) {
    const c2 = str.charCodeAt(idx + 1);
    if (c2 >= 0xDC00 && c2 <= 0xDFFF) return { bytes: 4, step: 2 };
  }
  return { bytes: 3, step: 1 };
}

/* Aligned byte-for-byte with dijun_nlp_privacy_conf.h (#265/#313/#379) */
export function parseNlpPrivacyConfText(raw: string): NlpPrivacyParseResult {
  if (typeof raw !== "string" || raw.length === 0) {
    return { found: false, offlinePrivacyMode: false };
  }
  const MAX_BYTES = 65536;
  const MAX_LINE_BYTES = 255;
  let hasOff = false, offVal = false, hasPure = false, pureVal = false;
  let lineStart = 0, lineBytes = 0, lineBad = false, totalBytes = 0;
  let truncatedEof = false, firstLine = true;

  const flushLine = (start: number, end: number, lBytes: number, isBad: boolean): void => {
    const isFirst = firstLine;
    firstLine = false;
    if (isBad || lBytes <= 0 || lBytes > MAX_LINE_BYTES) return;
    let line = raw.slice(start, end);
    if (isFirst && line.charCodeAt(0) === 0xFEFF) line = line.slice(1);
    let lo = 0, hi = line.length;
    while (hi > lo && (line[hi - 1] === "\r" || isHwsChar(line[hi - 1]))) hi--;
    while (lo < hi && isHwsChar(line[lo])) lo++;
    if (lo >= hi || line[lo] === "#" || line[lo] === ";") return;
    let cmt = lo;
    while (cmt < hi && line[cmt] !== "#" && line[cmt] !== ";") cmt++;
    hi = cmt;
    while (hi > lo && (line[hi - 1] === "\r" || isHwsChar(line[hi - 1]))) hi--;
    const eq = line.indexOf("=", lo);
    if (eq < 0 || eq >= hi) return;
    let kEnd = eq;
    while (kEnd > lo && isHwsChar(line[kEnd - 1])) kEnd--;
    let vStart = eq + 1;
    while (vStart < hi && isHwsChar(line[vStart])) vStart++;
    const key = line.slice(lo, kEnd);
    const val = line.slice(vStart, hi);
    const valLow = val.toLowerCase();
    let parsed = -1;
    if (val === "1" || valLow === "true") parsed = 1;
    else if (val === "0" || valLow === "false") parsed = 0;
    if (parsed < 0) return;
    if (key === "offline_privacy_mode") { hasOff = true; offVal = (parsed === 1); }
    else if (key === "pure_offline_mode") { hasPure = true; pureVal = (parsed === 1); }
  };

  let i = 0;
  while (i < raw.length) {
    const ch = raw.charCodeAt(i);
    const u = utf8CharBytes(raw, i);
    if (totalBytes + u.bytes > MAX_BYTES) { truncatedEof = true; break; }
    totalBytes += u.bytes;
    if (ch === 0x0A) {
      flushLine(lineStart, i, lineBytes, lineBad);
      lineStart = i + 1; lineBytes = 0; lineBad = false; i += 1;
      continue;
    }
    if (ch === 0) lineBad = true;
    else if (!lineBad) {
      lineBytes += u.bytes;
      if (lineBytes > MAX_LINE_BYTES) lineBad = true;
    }
    i += u.step;
  }
  if (lineStart < i || truncatedEof) flushLine(lineStart, i, lineBytes, lineBad || truncatedEof);
  if (!hasOff && !hasPure) return { found: false, offlinePrivacyMode: false };
  return { found: true, offlinePrivacyMode: (hasOff && offVal) || (hasPure && pureVal) };
}

function safeParseJson(raw: any): any {
  try {
    return JSON.parse(String(raw || "{}"));
  } catch (_e) {
    hilog.warn(0xD100, "ControlBridge", "native response parse failed");
    return { ok: false, code: -74, error: "系统服务返回数据异常，请稍后重试" };
  }
}

export function parseControlStateJson(raw: string): { ok: boolean; state: ControlCenterState } {
  const s = defaultControlState();
  if (typeof raw !== "string" || raw.length === 0) return { ok: false, state: s };
  try {
    const p = JSON.parse(raw);
    if (!p || typeof p !== "object" || Array.isArray(p)) return { ok: false, state: s };

    if (typeof p.chargeLimit === "number") s.chargeLimit = p.chargeLimit;
    if (typeof p.normalBypassEnable === "boolean") {
      s.normalBypassEnable = p.normalBypassEnable;
      s.bypass80 = p.normalBypassEnable;
    } else if (typeof p.bypass80 === "boolean") {
      s.bypass80 = p.bypass80;
      s.normalBypassEnable = p.bypass80;
    }
    if (typeof p.gameBypassEnable === "boolean") s.gameBypassEnable = p.gameBypassEnable;
    if (typeof p.gameBypassSocMin === "number") {
      s.gameBypassSocMin = Math.max(20, Math.min(95, Math.round(p.gameBypassSocMin)));
    }
    if (typeof p.ppsUnlock === "boolean") s.ppsUnlock = p.ppsUnlock;
    if (typeof p.powerCapW === "number") s.powerCapW = p.powerCapW;
    if (typeof p.nightGuard === "boolean") s.nightGuard = p.nightGuard;
    if (typeof p.reverse10w === "boolean") s.reverse10w = p.reverse10w;
    if (typeof p.battPct === "number") s.battPct = p.battPct;
    if (typeof p.battTempDeciC === "number") s.battTempDeciC = p.battTempDeciC;
    if (typeof p.battHealthPct === "number") s.battHealthPct = p.battHealthPct;
    if (typeof p.guardOnline === "boolean") s.guardOnline = p.guardOnline;
    if (typeof p.bypassArmedLive === "boolean") s.bypassArmedLive = p.bypassArmedLive;
    if (typeof p.bypassActiveLive === "boolean") s.bypassActiveLive = p.bypassActiveLive;
    if (typeof p.chargeEnableLive === "boolean") s.chargeEnableLive = p.chargeEnableLive;
    if (typeof p.smartChgHex === "string") s.smartChgHex = p.smartChgHex;

    if (typeof p.hapPreset === "number") s.hapPreset = p.hapPreset;
    if (typeof p.tapPct === "number") s.tapPct = p.tapPct;
    if (typeof p.kbdPct === "number") s.kbdPct = p.kbdPct;
    if (typeof p.ringPct === "number") s.ringPct = p.ringPct;
    if (typeof p.clabDms === "number") s.clabDms = p.clabDms;
    if (typeof p.f0TrimHz === "number") s.f0TrimHz = p.f0TrimHz;
    if (typeof p.usbDacBp === "boolean") s.usbDacBp = p.usbDacBp;
    if (typeof p.spatial_dapDax3Profile === "number") s.spatial_dapDax3Profile = p.spatial_dapDax3Profile;
    s.spatial_dapDax3DspProfile = (typeof p.spatial_dapDax3DspProfile === "number")
      ? p.spatial_dapDax3DspProfile
      : dax3UiToDsp(s.spatial_dapDax3Profile);
    if (typeof p.a2hSync === "boolean") s.a2hSync = p.a2hSync;
    if (typeof p.btSpatialAudioEnable === "boolean") s.btSpatialAudioEnable = p.btSpatialAudioEnable;
    if (typeof p.btHeadTrackerEnable === "boolean") {
      s.btHeadTrackerEnable = s.btSpatialAudioEnable ? p.btHeadTrackerEnable : false;
    }
    if (typeof p.btHeadTrackerRecenterSeq === "number") s.btHeadTrackerRecenterSeq = p.btHeadTrackerRecenterSeq;
    if (typeof p.audioBackendConfirmed === "boolean") s.audioBackendConfirmed = p.audioBackendConfirmed;
    if (typeof p.audioBackendSpatialDapDax3Profile === "number") {
      s.audioBackendSpatialDapDax3Profile = p.audioBackendSpatialDapDax3Profile;
    }
    if (typeof p.audioBackendBtSpatialEnable === "boolean") {
      s.audioBackendBtSpatialEnable = p.audioBackendBtSpatialEnable;
    }
    if (typeof p.audioBackendBtHeadTrackerEnable === "boolean") {
      s.audioBackendBtHeadTrackerEnable = s.audioBackendBtSpatialEnable ? p.audioBackendBtHeadTrackerEnable : false;
    }
    if (typeof p.audioBackendBtRecenterSeq === "number") {
      s.audioBackendBtRecenterSeq = p.audioBackendBtRecenterSeq;
    }

    if (typeof p.edgeLevel === "number") s.edgeLevel = p.edgeLevel;
    if (typeof p.wetTouch === "boolean") s.wetTouch = p.wetTouch;
    if (typeof p.gloveFilm === "boolean") s.gloveFilm = p.gloveFilm;

    if (typeof p.purityMask === "number") s.purityMask = (p.purityMask | 0) & 63;
    if (typeof p.offlineNlp === "boolean") s.offlineNlp = p.offlineNlp;
    if (typeof p.legacyGnssNlpOrphan === "boolean") s.legacyGnssNlpOrphan = p.legacyGnssNlpOrphan;

    s.physicalPowerKeyStock = true;
    if (typeof p.torchLevel === "number") s.torchLevel = clampTorchLevel(p.torchLevel);
    if (typeof p.torchCct === "number") s.torchCct = clampTorchCct(p.torchCct);
    if (typeof p.torchMa === "number") s.torchMa = p.torchMa;
    if (typeof p.torchDualCctVerified === "boolean") s.torchDualCctVerified = p.torchDualCctVerified;
    if (typeof p.torchThermalState === "number") {
      s.torchThermalState = Math.max(0, Math.min(4, Math.round(p.torchThermalState)));
    }
    if (typeof p.torchThermalSensorOk === "boolean") {
      s.torchThermalSensorOk = p.torchThermalSensorOk;
    } else {
      s.torchThermalSensorOk = (s.torchThermalState !== TORCH_THERM_STATE_SENSOR_UNAVAILABLE);
    }
    if (typeof p.torchThermalCapMa === "number" && Number.isFinite(p.torchThermalCapMa)) {
      s.torchThermalCapMa = Math.max(0, Math.min(TORCH_MAX_TOTAL_MA, Math.round(p.torchThermalCapMa)));
    } else if (s.torchThermalState === TORCH_THERM_STATE_SHUTOFF) {
      s.torchThermalCapMa = 0;
    } else if (s.torchThermalState === TORCH_THERM_STATE_CRIT_CLAMP ||
               s.torchThermalState === TORCH_THERM_STATE_SENSOR_UNAVAILABLE) {
      s.torchThermalCapMa = 120;
    }
    if (typeof p.torchMaxLevel === "number" && Number.isFinite(p.torchMaxLevel)) {
      s.torchMaxLevel = clampTorchLevel(p.torchMaxLevel);
    } else {
      s.torchMaxLevel = computeMaxTorchLevelForCapMa(s.torchThermalCapMa);
    }
    if (typeof p.torchFlashThermDeciC === "number" && Number.isFinite(p.torchFlashThermDeciC)) {
      s.torchFlashThermDeciC = Math.round(p.torchFlashThermDeciC);
    }
    if (typeof p.torchShutoffLatched === "boolean") {
      s.torchShutoffLatched = p.torchShutoffLatched;
    } else {
      s.torchShutoffLatched = (s.torchThermalState === TORCH_THERM_STATE_SHUTOFF);
    }
    if (typeof p.torchRememberedLevel === "number" && Number.isFinite(p.torchRememberedLevel) &&
        p.torchRememberedLevel > 0) {
      s.torchRememberedLevel = clampTorchLevel(p.torchRememberedLevel);
    } else {
      s.torchRememberedLevel = 0;
    }
    if (typeof p.torchRememberedCct === "number" && Number.isFinite(p.torchRememberedCct) &&
        s.torchDualCctVerified) {
      s.torchRememberedCct = clampTorchCct(p.torchRememberedCct);
    } else {
      s.torchRememberedCct = 50;
    }
    if (typeof p.torchPowerOwner === "string" && p.torchPowerOwner.length > 0) {
      s.torchPowerOwner = p.torchPowerOwner;
    }
    if (typeof p.gameBridgeActive === "boolean") s.gameBridgeActive = p.gameBridgeActive;
    if (typeof p.gameBridgeBundle === "string") s.gameBridgeBundle = p.gameBridgeBundle;
    if (typeof p.gameBridgeRateHz === "number") s.gameBridgeRateHz = p.gameBridgeRateHz;
    if (typeof p.rebootTarget === "number") s.rebootTarget = p.rebootTarget;

    if (typeof p.dispMultiScreenSameColor === "boolean") {
      s.dispMultiScreenSameColor = p.dispMultiScreenSameColor;
    }
    const rawPreset = (typeof p.dispColorModePreset === "number")
      ? p.dispColorModePreset
      : (typeof p.color_mode_preset === "number" ? p.color_mode_preset : undefined);
    if (rawPreset !== undefined && Number.isFinite(rawPreset)) {
      s.dispColorModePreset = Math.max(0, Math.min(3, Math.round(rawPreset)));
    }
    if (typeof p.dispDcEnable === "boolean") s.dispDcEnable = p.dispDcEnable;
    if (typeof p.dispDcBacklight === "number" && Number.isFinite(p.dispDcBacklight)) {
      s.dispDcBacklight = Math.max(0, Math.min(16383, Math.round(p.dispDcBacklight)));
    }
    if (typeof p.dispGirPolicy === "number" && Number.isFinite(p.dispGirPolicy)) {
      s.dispGirPolicy = Math.max(0, Math.min(2, Math.round(p.dispGirPolicy)));
    }
    if (typeof p.dispDbiEnable === "boolean") s.dispDbiEnable = p.dispDbiEnable;
    if (typeof p.dispDbiRaw === "number" && Number.isFinite(p.dispDbiRaw)) {
      const dr = Math.round(p.dispDbiRaw);
      s.dispDbiRaw = (dr >= 20 && dr <= 52) ? dr : 0;
    }
    if (typeof p.dispCie2015D75 === "boolean") s.dispCie2015D75 = p.dispCie2015D75;
    if (typeof p.dispNonblankBlFloorHw === "number" && Number.isFinite(p.dispNonblankBlFloorHw)) {
      const fl = Math.round(p.dispNonblankBlFloorHw);
      s.dispNonblankBlFloorHw = (fl >= 15 && fl <= 411) ? fl : 0;
    }
    if (typeof p.dispTruetoneEnable === "boolean") s.dispTruetoneEnable = p.dispTruetoneEnable;
    if (typeof p.dispPaperMatteEbook === "boolean") s.dispPaperMatteEbook = p.dispPaperMatteEbook;
    if (typeof p.dispPolicySynced === "boolean") {
      s.dispPolicySynced = p.dispPolicySynced;
    } else if (typeof p.dispRuntimePolicySynced === "boolean") {
      s.dispPolicySynced = p.dispRuntimePolicySynced;
    } else if (typeof p.policy_synced === "boolean") {
      s.dispPolicySynced = p.policy_synced;
    } else if (typeof p.policy_synced === "number") {
      s.dispPolicySynced = p.policy_synced !== 0;
    }

    const rawRtPresent = (p.dispRuntimeStatePresent !== undefined)
      ? p.dispRuntimeStatePresent
      : p.runtime_state_present;
    const explicitRtAbsent = (rawRtPresent === false || rawRtPresent === 0);
    if (typeof rawRtPresent === "boolean") {
      s.dispRuntimeStatePresent = rawRtPresent;
    } else if (typeof rawRtPresent === "number") {
      s.dispRuntimeStatePresent = rawRtPresent !== 0;
    }

    if (!explicitRtAbsent) {
      let gotAnyRt = s.dispRuntimeStatePresent;
      const rawCieAct = (p.dispCie2015Active !== undefined) ? p.dispCie2015Active : p.cie2015_active;
      if (typeof rawCieAct === "boolean") {
        s.dispCie2015Active = rawCieAct;
        gotAnyRt = true;
      } else if (typeof rawCieAct === "number") {
        s.dispCie2015Active = rawCieAct !== 0;
        gotAnyRt = true;
      }

      const rawCieSrc = (typeof p.dispCie2015Source === "string")
        ? p.dispCie2015Source
        : (typeof p.cie2015_source === "string" ? p.cie2015_source : "");
      if (rawCieSrc === "persist" || rawCieSrc === "vendor_o2s" || rawCieSrc === "fallback_none") {
        s.dispCie2015Source = rawCieSrc;
        gotAnyRt = true;
      }

      const rawLut = (typeof p.dispCie2015LutFile === "string")
        ? p.dispCie2015LutFile.trim()
        : (typeof p.cie2015_lut_file === "string" ? p.cie2015_lut_file.trim() : "");
      const lowLut = rawLut.toLowerCase();
      if (rawLut.length > 0 && lowLut !== "none" && lowLut !== "null" && rawLut.indexOf("..") < 0) {
        s.dispCie2015LutFile = rawLut;
        gotAnyRt = true;
      } else if (rawLut.length > 0) {
        s.dispCie2015LutFile = "";
        gotAnyRt = true;
      }

      const rawDcHw = (p.dispDcHwSupported !== undefined) ? p.dispDcHwSupported : p.dc_hw_supported;
      if (typeof rawDcHw === "boolean") {
        s.dispDcHwSupported = rawDcHw;
        gotAnyRt = true;
      } else if (typeof rawDcHw === "number") {
        s.dispDcHwSupported = rawDcHw !== 0;
        gotAnyRt = true;
      }

      const rawFlatHw = (p.dispFlatmodeHwSupported !== undefined) ? p.dispFlatmodeHwSupported : p.flatmode_hw_supported;
      if (typeof rawFlatHw === "boolean") {
        s.dispFlatmodeHwSupported = rawFlatHw;
        gotAnyRt = true;
      } else if (typeof rawFlatHw === "number") {
        s.dispFlatmodeHwSupported = rawFlatHw !== 0;
        gotAnyRt = true;
      }

      const rawDbiHw = (typeof p.dispDbiHwVal === "number")
        ? p.dispDbiHwVal
        : (typeof p.dbi_hw_val === "number" ? p.dbi_hw_val : undefined);
      if (rawDbiHw !== undefined && Number.isFinite(rawDbiHw)) {
        s.dispDbiHwVal = Math.max(0, Math.min(255, Math.round(rawDbiHw)));
        gotAnyRt = true;
      }

      const rawCct = (typeof p.dispAmbientCctK === "number")
        ? p.dispAmbientCctK
        : (typeof p.ambient_cct_k === "number" ? p.ambient_cct_k : undefined);
      if (rawCct !== undefined && Number.isFinite(rawCct)) {
        const ck = Math.round(rawCct);
        s.dispAmbientCctK = (ck >= 1000 && ck <= 15000) ? ck : 0;
        gotAnyRt = true;
      }

      if (rawRtPresent === undefined && gotAnyRt) {
        s.dispRuntimeStatePresent = true;
      }

      const rawRtSynced = (p.dispRuntimePolicySynced !== undefined)
        ? p.dispRuntimePolicySynced
        : p.policy_synced;
      if (typeof rawRtSynced === "boolean") {
        s.dispRuntimePolicySynced = rawRtSynced;
      } else if (typeof rawRtSynced === "number") {
        s.dispRuntimePolicySynced = rawRtSynced !== 0;
      } else if (s.dispRuntimeStatePresent && typeof p.dispPolicySynced === "boolean") {
        s.dispRuntimePolicySynced = p.dispPolicySynced;
      }
    }
    return { ok: true, state: s };
  } catch (_e) {
    return { ok: false, state: s };
  }
}

function parseSanCounts(obj: any): LogSanitizeCounts {
  const c = emptySanitizeCounts();
  if (!obj || typeof obj !== "object") return c;
  if (typeof obj.imei === "number") c.imei = obj.imei;
  if (typeof obj.imsi === "number") c.imsi = obj.imsi;
  if (typeof obj.iccid === "number") c.iccid = obj.iccid;
  if (typeof obj.sn === "number") c.sn = obj.sn;
  if (typeof obj.udid === "number") c.udid = obj.udid;
  if (typeof obj.phone === "number") c.phone = obj.phone;
  if (typeof obj.email === "number") c.email = obj.email;
  if (typeof obj.wifiSsid === "number") c.wifiSsid = obj.wifiSsid;
  if (typeof obj.wifiBssid === "number") c.wifiBssid = obj.wifiBssid;
  if (typeof obj.wifiPsk === "number") c.wifiPsk = obj.wifiPsk;
  if (typeof obj.password === "number") c.password = obj.password;
  if (typeof obj.mac === "number") c.mac = obj.mac;
  if (typeof obj.publicIp === "number") c.publicIp = obj.publicIp;
  if (typeof obj.ipv6 === "number") c.ipv6 = obj.ipv6;
  if (typeof obj.gpsCoord === "number") c.gpsCoord = obj.gpsCoord;
  if (typeof obj.token === "number") c.token = obj.token;
  if (typeof obj.cookie === "number") c.cookie = obj.cookie;
  if (typeof obj.privateKey === "number") c.privateKey = obj.privateKey;
  if (typeof obj.sno === "number") c.sno = obj.sno;
  if (typeof obj.cta === "number") c.cta = obj.cta;
  if (typeof obj.fpUid === "number") c.fpUid = obj.fpUid;
  if (typeof obj.camFuseId === "number") c.camFuseId = obj.camFuseId;
  return c;
}

function toExportResult(p: any, fallbackTier: string, fallbackCat: string = "general"): LogExportResult {
  return {
    ok: Boolean(p && p.ok === true),
    code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
    error: (p && typeof p.error === "string") ? p.error : "",
    tier: (p && typeof p.tier === "string") ? p.tier : fallbackTier,
    category: (p && typeof p.category === "string") ? p.category : fallbackCat,
    archiveName: (p && typeof p.archiveName === "string") ? p.archiveName : "",
    archivePath: (p && typeof p.archivePath === "string") ? p.archivePath : "",
    archiveBytes: (p && typeof p.archiveBytes === "number") ? p.archiveBytes : 0,
    archiveMb: (p && typeof p.archiveMb === "string") ? p.archiveMb : "0.00",
    rawBytes: (p && typeof p.rawBytes === "number") ? p.rawBytes : 0,
    fileCount: (p && typeof p.fileCount === "number") ? p.fileCount : 0,
    skippedCount: (p && typeof p.skippedCount === "number") ? p.skippedCount : 0,
    symlinkRejected: (p && typeof p.symlinkRejected === "number") ? p.symlinkRejected : 0,
    deniedRejected: (p && typeof p.deniedRejected === "number") ? p.deniedRejected : 0,
    romVersion: (p && typeof p.romVersion === "string") ? p.romVersion : "HarmonyOS-7.0.0.130-SP10-Alpha1-dijun",
    recordAutoStopped: Boolean(p && p.recordAutoStopped === true),
    recordElapsedSec: (p && typeof p.recordElapsedSec === "number") ? p.recordElapsedSec : 0,
    sanitizationEnforced: true,
    sanitizeTotal: (p && typeof p.sanitizeTotal === "number") ? p.sanitizeTotal : 0,
    sanitizeCounts: parseSanCounts(p ? p.sanitizeCounts : undefined),
    excludedNotice: (p && typeof p.excludedNotice === "string") ? p.excludedNotice : "",
    previewExcerpt: (p && typeof p.previewExcerpt === "string") ? p.previewExcerpt : ""
  };
}

export class ControlBridge {
  private onFailClosed: ((errMsg: string) => void) | undefined = undefined;
  private fusionBridge: AnCoBridge | undefined = undefined;

  getAnCoFusionBridge(): AnCoBridge {
    if (!this.fusionBridge) {
      this.fusionBridge = new AnCoBridge();
    }
    return this.fusionBridge;
  }

  async acceptFusionPrivacyV2Async(): Promise<FusionPrivacyVerifyResult> {
    return this.getAnCoFusionBridge().acceptFusionPrivacyV2Async();
  }

  async prepareFusionEnvAsync(
    onEnvState?: (state: number) => void,
    userId: number = FUSION_DEFAULT_USER_ID
  ): Promise<AnCoActionResult> {
    return this.getAnCoFusionBridge().prepareFusionEnvAsync(onEnvState, userId);
  }

  async startFusionContainerAsync(
    onEnvState?: (state: number) => void
  ): Promise<AnCoActionResult> {
    return this.getAnCoFusionBridge().startFusionContainerAsync(onEnvState);
  }

  async stopFusionContainerAsync(
    reason: number = FUSION_STOP_REASON_MANUAL_CLEAN,
    isForce: boolean = false
  ): Promise<AnCoActionResult> {
    return this.getAnCoFusionBridge().stopFusionContainerAsync(reason, isForce);
  }

  async getFusionRuntimeStateAsync(opts?: FusionRuntimeQueryOptions): Promise<FusionRuntimeState> {
    return this.getAnCoFusionBridge().getFusionRuntimeStateAsync(opts);
  }

  setFailClosedHook(fn: ((errMsg: string) => void) | undefined): void {
    this.onFailClosed = fn;
  }

  private notifyIfDenied(ok: boolean, fallback: string): boolean {
    if (!ok && typeof this.onFailClosed === "function") {
      const detail = this.getLastError() || fallback;
      try { this.onFailClosed(detail); } catch (_e) {}
    }
    return ok;
  }

  getLastError(): string {
    try {
      if (ctrlNative && typeof ctrlNative.getLastError === "function") {
        return String(ctrlNative.getLastError() || "");
      }
    } catch (_e) {}
    return "";
  }

  getRomVersion(): string {
    try {
      if (ctrlNative && typeof ctrlNative.getRomVersion === "function") {
        const v = String(ctrlNative.getRomVersion() || "");
        if (v.length > 0) return v;
      }
    } catch (_e) {}
    return "HarmonyOS-NEXT-7.0-dijun-alpha";
  }

  loadState(): ControlCenterState {
    try {
      if (ctrlNative && typeof ctrlNative.getStateJson === "function") {
        const raw = String(ctrlNative.getStateJson() || "{}");
        const parsed = parseControlStateJson(raw);
        return parsed.state;
      }
    } catch (_e) {}
    return defaultControlState();
  }

  saveBattery(st: ControlCenterState): boolean {
    try {
      const normalBypass = Boolean(st.normalBypassEnable);
      const gameSoc = Math.max(20, Math.min(95, Math.round(st.gameBypassSocMin || 80)));
      /* Preserve N-API positional ABI: slots 4 (nightGuard) and 5 (reverse10w) fixed to 0. */
      return this.notifyIfDenied(Boolean(ctrlNative.setBattery(
        st.chargeLimit, normalBypass ? 1 : 0, st.ppsUnlock ? 1 : 0,
        st.powerCapW, 0, 0,
        st.gameBypassEnable ? 1 : 0, gameSoc
      )), "无法保存充电设置，请稍后重试");
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "setBattery threw exception");
      return this.notifyIfDenied(false, "充电设置暂不可用，请稍后重试");
    }
  }

  saveAudioHaptics(st: ControlCenterState, dirtyMask: number = AH_FIELD_ALL): boolean {
    try {
      const m = (dirtyMask | 0) & AH_FIELD_ALL;
      const spatial = Boolean(st.btSpatialAudioEnable);
      /* Contract B Fail-Closed: bt_head_tracker_enable MUST be 0 when spatial is OFF */
      const ht = spatial && Boolean(st.btHeadTrackerEnable);
      const seq = Math.max(0, st.btHeadTrackerRecenterSeq | 0);
      /* Preserve N-API positional ABI: a2hSync fixed to 0; BT Spatial 3 fields kept per Wave S2-BT-Spatial. */
      return this.notifyIfDenied(Boolean(ctrlNative.setAudioHaptics(
        st.hapPreset, st.tapPct, st.kbdPct, st.ringPct,
        st.clabDms, st.f0TrimHz,
        st.usbDacBp ? 1 : 0, st.spatial_dapDax3Profile, 0, m,
        spatial ? 1 : 0, ht ? 1 : 0, seq
      )), "无法保存音频与触感设置，请稍后重试");
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "setAudioHaptics threw exception");
      return this.notifyIfDenied(false, "音频与触感设置暂不可用，请稍后重试");
    }
  }

  saveTouchAssist(st: ControlCenterState): boolean {
    try {
      /* Preserve N-API positional ABI: wetTouch and gloveFilm fixed to 0. */
      return this.notifyIfDenied(Boolean(ctrlNative.setTouchAssist(
        st.edgeLevel, 0, 0
      )), "无法保存触控辅助设置，请稍后重试");
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "setTouchAssist threw exception");
      return this.notifyIfDenied(false, "触控辅助设置暂不可用，请稍后重试");
    }
  }

  saveDisplayColor(st: ControlCenterState): DisplayColorActionResult {
    try {
      if (ctrlNative && typeof ctrlNative.setDisplayColor === "function") {
        const raw = String(ctrlNative.setDisplayColor(
          st.dispCie2015D75 ? 1 : 0,
          st.dispDcEnable ? 1 : 0,
          Math.max(0, Math.min(16383, Math.round(st.dispDcBacklight || 0))),
          Math.max(0, Math.min(2, Math.round(st.dispGirPolicy))),
          st.dispDbiEnable ? 1 : 0,
          (st.dispDbiRaw >= 20 && st.dispDbiRaw <= 52) ? Math.round(st.dispDbiRaw) : 0,
          (st.dispNonblankBlFloorHw >= 15 && st.dispNonblankBlFloorHw <= 411)
            ? Math.round(st.dispNonblankBlFloorHw)
            : 0,
          st.dispTruetoneEnable ? 1 : 0,
          st.dispPaperMatteEbook ? 1 : 0,
          st.dispMultiScreenSameColor ? 1 : 0,
          Math.max(0, Math.min(3, Math.round(st.dispColorModePreset || 0)))
        ) || "{}");
        const p = safeParseJson(raw);
        const ok = Boolean(p && p.ok === true);
        if (!ok) this.notifyIfDenied(false, (p && p.error) ? String(p.error) : "显示与多屏同色设置保存失败");
        return {
          ok,
          code: (p && typeof p.code === "number") ? p.code : (ok ? 0 : -1),
          error: (p && typeof p.error === "string") ? p.error : "",
          configSaved: Boolean(p && (p.configSaved === true || ok)),
          displayPrimaryWritten: Boolean(p && p.displayPrimaryWritten === true),
          hotNotifySent: Boolean(p && p.hotNotifySent === true)
        };
      }
      return { ok: false, code: -38, error: "显示策略原生接口不可用", configSaved: false, displayPrimaryWritten: false };
    } catch (_e) {
      this.notifyIfDenied(false, "显示策略接口调用异常");
      return { ok: false, code: -1, error: "显示策略接口调用异常", configSaved: false, displayPrimaryWritten: false };
    }
  }

  setWaveH2DisplayFeature(feature: number, value: number): DisplayColorActionResult {
    try {
      if (ctrlNative && typeof ctrlNative.setWaveH2DisplayFeature === "function") {
        const raw = String(ctrlNative.setWaveH2DisplayFeature(feature | 0, value | 0) || "{}");
        const p = safeParseJson(raw);
        const ok = Boolean(p && p.ok === true);
        if (!ok) this.notifyIfDenied(false, (p && p.error) ? String(p.error) : "显示特性设置未生效");
        return {
          ok,
          code: (p && typeof p.code === "number") ? p.code : (ok ? 0 : -1),
          error: (p && typeof p.error === "string") ? p.error : "",
          configSaved: Boolean(p && (p.configSaved === true || ok)),
          displayPrimaryWritten: Boolean(p && p.displayPrimaryWritten === true)
        };
      }
      return { ok: false, code: -38, error: "显示特性接口不可用", configSaved: false, displayPrimaryWritten: false };
    } catch (_e) {
      this.notifyIfDenied(false, "显示特性接口调用异常");
      return { ok: false, code: -1, error: "显示特性接口调用异常", configSaved: false, displayPrimaryWritten: false };
    }
  }

  savePrivacyPurifyEx(st: ControlCenterState, dirtyMask: number): PrivacyApplyResult {
    const m = (dirtyMask | 0) & PRIV_FIELD_ALL;
    if (m === 0) {
      return { ok: true, configSaved: false, privacyApplied: false, privacyDegraded: false, privacyCode: 0, privacyMessage: "" };
    }
    try {
      if (ctrlNative && typeof ctrlNative.setPrivacyPurifyEx === "function") {
        const raw = String(ctrlNative.setPrivacyPurifyEx((st.purityMask | 0) & 63, st.offlineNlp ? 1 : 0, m) || "{}");
        const p = safeParseJson(raw);
        const ok = Boolean(p && p.ok === true);
        if (!ok) this.notifyIfDenied(false, (p && p.error) ? String(p.error) : "隐私净化配置被拒绝");
        return {
          ok,
          configSaved: Boolean(p && (p.configSaved === true || ok)),
          privacyApplied: Boolean(p && p.privacyApplied === true),
          privacyDegraded: Boolean(p && p.privacyDegraded === true),
          privacyCode: (p && typeof p.privacyCode === "number") ? p.privacyCode : (ok ? 0 : -1),
          privacyMessage: (p && typeof p.privacyMessage === "string") ? p.privacyMessage : ""
        };
      }
      const ok = this.savePrivacyPurify(st, m);
      return {
        ok,
        configSaved: ok,
        privacyApplied: ok,
        privacyDegraded: false,
        privacyCode: ok ? 0 : -1,
        privacyMessage: ok ? "双栈隐私规则已刷新" : "隐私规则刷新失败"
      };
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "setPrivacyPurifyEx threw exception");
      this.notifyIfDenied(false, "隐私净化设置暂不可用，请稍后重试");
      return { ok: false, configSaved: false, privacyApplied: false, privacyDegraded: true, privacyCode: -1, privacyMessage: "隐私净化设置暂不可用" };
    }
  }

  savePrivacyPurify(st: ControlCenterState, dirtyMask: number): boolean {
    try {
      const m = (dirtyMask | 0) & PRIV_FIELD_ALL;
      if (m === 0) return true;
      return this.notifyIfDenied(Boolean(ctrlNative.setPrivacyPurify(
        (st.purityMask | 0) & 63, st.offlineNlp ? 1 : 0, m
      )), "无法保存隐私净化设置，请稍后重试");
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "setPrivacyPurify threw exception");
      return this.notifyIfDenied(false, "隐私净化设置暂不可用，请稍后重试");
    }
  }

  setTorch(level: number, cct: number, syncMode?: TorchSyncMode): TorchActionResult {
    const l = clampTorchLevel(level);
    const c = clampTorchCct(cct);
    try {
      const raw = String(
        (syncMode && syncMode !== "agent")
          ? ctrlNative.setTorch(l, c, syncMode)
          : ctrlNative.setTorch(l, c)
      || "{}");
      const p = safeParseJson(raw);
      const ok = Boolean(p && p.ok === true);
      if (!ok) this.notifyIfDenied(false, (p && p.error) ? String(p.error) : "手电筒控制被拒绝");
      const tState = (p && typeof p.thermalState === "number")
        ? Math.max(0, Math.min(4, Math.round(p.thermalState)))
        : 0;
      const sensorOk = (p && typeof p.thermalSensorOk === "boolean")
        ? p.thermalSensorOk
        : (tState !== TORCH_THERM_STATE_SENSOR_UNAVAILABLE);
      const capMa = (p && typeof p.thermalCapMa === "number" && Number.isFinite(p.thermalCapMa))
        ? Math.max(0, Math.min(TORCH_MAX_TOTAL_MA, Math.round(p.thermalCapMa)))
        : (tState === TORCH_THERM_STATE_SHUTOFF
          ? 0
          : ((tState === TORCH_THERM_STATE_CRIT_CLAMP || tState === TORCH_THERM_STATE_SENSOR_UNAVAILABLE)
            ? 120
            : TORCH_MAX_TOTAL_MA));
      const maxLevel = (p && typeof p.maxLevel === "number" && Number.isFinite(p.maxLevel))
        ? clampTorchLevel(p.maxLevel)
        : computeMaxTorchLevelForCapMa(capMa);
      const thermDeciC = (p && typeof p.flashThermDeciC === "number" && Number.isFinite(p.flashThermDeciC))
        ? Math.round(p.flashThermDeciC)
        : -9999;
      const outLevel = (p && typeof p.level === "number") ? p.level : l;
      const isProbe = Boolean((p && p.probeOnly === true) || syncMode === "probe");
      const isForceOff = Boolean((p && p.forceOff === true) || syncMode === "force_off");
      const shutoffLatched = Boolean((p && p.shutoffLatched === true) || tState === TORCH_THERM_STATE_SHUTOFF);
      const owner = (p && typeof p.powerOwner === "string" && p.powerOwner.length > 0)
        ? p.powerOwner
        : ((!isProbe && outLevel > 0) ? (syncMode === "system" ? "system" : "agent") : "none");
      return {
        ok,
        code: (p && typeof p.code === "number") ? p.code : (ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        level: outLevel,
        cct: (p && typeof p.cct === "number") ? p.cct : c,
        effMa: (p && typeof p.effMa === "number") ? p.effMa : 0,
        led1Ma: (p && typeof p.led1Ma === "number") ? p.led1Ma : 0,
        led2Ma: (p && typeof p.led2Ma === "number") ? p.led2Ma : 0,
        dualCctVerified: Boolean(p && p.dualCctVerified === true),
        thermalState: tState,
        thermalSensorOk: sensorOk,
        thermalCapMa: capMa,
        maxLevel,
        flashThermDeciC: thermDeciC,
        shutoffLatched,
        powerOwner: owner,
        syncOff: Boolean((p && p.syncOff === true) || syncMode === "sync_off"),
        probeOnly: isProbe,
        forceOff: isForceOff,
        restored: Boolean(p && p.restored === true)
      };
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "setTorch threw exception");
      return {
        ok: false, code: -1, error: "手电筒控制暂不可用，请稍后重试",
        level: l, cct: c, effMa: 0, led1Ma: 0, led2Ma: 0, dualCctVerified: false,
        thermalState: 0, thermalSensorOk: true, thermalCapMa: TORCH_MAX_TOTAL_MA,
        maxLevel: TORCH_MAX_LEVEL, flashThermDeciC: -9999, shutoffLatched: false,
        powerOwner: "none", syncOff: syncMode === "sync_off",
        probeOnly: syncMode === "probe", forceOff: syncMode === "force_off",
        restored: false
      };
    }
  }

  execPowerAction(action: PowerMenuAction, confirmed: boolean): PowerActionResult {
    const check = validatePowerActionContract(action, confirmed);
    if (!check.ok) {
      return {
        ok: false, code: -13, action, wroteDjbc: false,
        message: "", error: check.reason
      };
    }
    try {
      const raw = String(ctrlNative.execPowerAction(action, 1) || "{}");
      const p = safeParseJson(raw);
      const ok = Boolean(p && p.ok === true);
      return {
        ok,
        code: (p && typeof p.code === "number") ? p.code : (ok ? 0 : -1),
        action,
        wroteDjbc: Boolean(p && p.wroteDjbc === true),
        message: (p && typeof p.message === "string") ? p.message : "",
        error: (p && typeof p.error === "string") ? p.error : ""
      };
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "execPowerAction threw exception");
      return {
        ok: false, code: -1, action, wroteDjbc: false,
        message: "", error: "电源操作暂不可用，请稍后重试"
      };
    }
  }

  syncGameBridge(kvPayload: string): GameBridgeSyncResult {
    try {
      const raw = String(ctrlNative.syncGameBridge(kvPayload) || "{}");
      const p = safeParseJson(raw);
      const ok = Boolean(p && p.ok === true);
      return {
        ok,
        code: (p && typeof p.code === "number") ? p.code : (ok ? 0 : -1),
        active: Boolean(p && p.active === true),
        bundle: (p && typeof p.bundle === "string") ? p.bundle : "none",
        fastinput300Hz: Boolean(p && p.fastinput300Hz === true),
        touchReportRateHz: (p && typeof p.touchReportRateHz === "number") ? p.touchReportRateHz : 135,
        perfProfile: (p && typeof p.perfProfile === "string") ? p.perfProfile : "DAILY_BALANCED",
        error: (p && typeof p.error === "string") ? p.error : ""
      };
    } catch (_e) {
      return {
        ok: false, code: -1, active: false, bundle: "none",
        fastinput300Hz: false, touchReportRateHz: 135, perfProfile: "DAILY_BALANCED",
        error: "游戏桥接同步调用异常"
      };
    }
  }

  armRebootTarget(mode: number, otaPkgPath: string): boolean {
    try {
      return Boolean(ctrlNative.armRebootTarget(mode, otaPkgPath));
    } catch (_e) {
      return false;
    }
  }

  installPackage(uri: string): string {
    try {
      return String(ctrlNative.installPackage(uri) || "安装失败，系统安装服务未返回有效响应");
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "installPackage threw exception");
      return "安装服务暂不可用，请稍后重试";
    }
  }

  async installPackageAsync(uri: string): Promise<InstallPackageResult> {
    try {
      if (ctrlNative && typeof ctrlNative.installPackageAsync === "function") {
        const raw = await ctrlNative.installPackageAsync(uri);
        const p = safeParseJson(raw);
        return {
          ok: Boolean(p && p.ok === true),
          code: (p && typeof p.code === "number") ? p.code : -1,
          message: (p && typeof p.message === "string")
            ? p.message
            : ((p && typeof p.error === "string") ? p.error : "安装请求未通过校验，请重试")
        };
      }
      return { ok: false, code: -38, message: "安装服务暂不可用，请稍后重试" };
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "installPackageAsync threw exception");
      return { ok: false, code: -1, message: "安装服务连接异常，请稍后重试" };
    }
  }

  async installStagedFdsAsync(fds: number[], filenames: string[]): Promise<InstallPackageResult> {
    try {
      if (ctrlNative && typeof ctrlNative.installStagedFdsAsync === "function") {
        const raw = await ctrlNative.installStagedFdsAsync(fds, filenames);
        const p = safeParseJson(raw);
        return {
          ok: Boolean(p && p.ok === true),
          code: (p && typeof p.code === "number") ? p.code : -1,
          message: (p && typeof p.message === "string")
            ? p.message
            : ((p && typeof p.error === "string") ? p.error : "安装包校验未通过，请重试")
        };
      }
      return { ok: false, code: -38, message: "安装服务暂不可用，请稍后重试" };
    } catch (_e) {
      hilog.error(0xD100, "ControlBridge", "installStagedFdsAsync threw exception");
      return { ok: false, code: -1, message: "安装服务连接异常，请稍后重试" };
    }
  }

  async logPingAsync(): Promise<LogPingResult> {
    try {
      const raw = await ctrlNative.logPingAsync();
      const p = safeParseJson(raw);
      return {
        ok: Boolean(p && p.ok === true),
        code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        romVersion: (p && typeof p.romVersion === "string") ? p.romVersion : "HarmonyOS-NEXT-7.0-dijun-alpha",
        recording: Boolean(p && p.recording === true),
        readOnly: true, offlineOnly: true, sanitizationEnforced: true
      };
    } catch (_e) {
      hilog.warn(0xD100, "ControlBridge", "logPingAsync connection failed");
      return {
        ok: false, code: -1, error: "日志服务暂未连接，请稍后重试",
        romVersion: "HarmonyOS-NEXT-7.0-dijun-alpha",
        recording: false, readOnly: true, offlineOnly: true, sanitizationEnforced: true
      };
    }
  }

  async logEstimateAsync(tier: LogTier, category?: LogCategory): Promise<LogEstimateResult> {
    const catStr = category || "general";
    try {
      const raw = category
        ? await ctrlNative.logEstimateAsync(tier, category)
        : await ctrlNative.logEstimateAsync(tier);
      const p = safeParseJson(raw);
      return {
        ok: Boolean(p && p.ok === true),
        code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        tier: (p && typeof p.tier === "string") ? p.tier : tier,
        category: (p && typeof p.category === "string") ? p.category : catStr,
        rawBytes: (p && typeof p.rawBytes === "number") ? p.rawBytes : 0,
        rawMb: (p && typeof p.rawMb === "string") ? p.rawMb : "0.00",
        estArchiveBytes: (p && typeof p.estArchiveBytes === "number") ? p.estArchiveBytes : 0,
        estMb: (p && typeof p.estMb === "string") ? p.estMb : "0.00",
        fileCount: (p && typeof p.fileCount === "number") ? p.fileCount : 0,
        skippedCount: (p && typeof p.skippedCount === "number") ? p.skippedCount : 0,
        symlinkRejected: (p && typeof p.symlinkRejected === "number") ? p.symlinkRejected : 0,
        deniedRejected: (p && typeof p.deniedRejected === "number") ? p.deniedRejected : 0,
        freeBytes: (p && typeof p.freeBytes === "number") ? p.freeBytes : 0,
        freeMb: (p && typeof p.freeMb === "string") ? p.freeMb : "0.0",
        minFreeBytes: (p && typeof p.minFreeBytes === "number") ? p.minFreeBytes : 0,
        minFreeMb: (p && typeof p.minFreeMb === "string") ? p.minFreeMb : "256.0",
        enoughSpace: Boolean(p && p.enoughSpace === true),
        outDir: (p && typeof p.outDir === "string") ? p.outDir : ""
      };
    } catch (_e) {
      return {
        ok: false, code: -1, error: "日志体积预估调用异常", tier, category: catStr,
        rawBytes: 0, rawMb: "0.00", estArchiveBytes: 0, estMb: "0.00",
        fileCount: 0, skippedCount: 0, symlinkRejected: 0, deniedRejected: 0,
        freeBytes: 0, freeMb: "0.0", minFreeBytes: 0, minFreeMb: "256.0",
        enoughSpace: false, outDir: ""
      };
    }
  }

  async logExportAsync(tier: LogTier, category?: LogCategory): Promise<LogExportResult> {
    const catStr = category || "general";
    try {
      const raw = category
        ? await ctrlNative.logExportAsync(tier, category)
        : await ctrlNative.logExportAsync(tier);
      return toExportResult(safeParseJson(raw), tier, catStr);
    } catch (_e) {
      return toExportResult({ ok: false, code: -1, error: "日志导出接口调用异常" }, tier, catStr);
    }
  }

  async logStartRecordAsync(category?: LogCategory): Promise<LogRecordStatus> {
    const catStr = category || "general";
    try {
      const raw = category
        ? await ctrlNative.logStartRecordAsync(category)
        : await ctrlNative.logStartRecordAsync();
      const p = safeParseJson(raw);
      return {
        ok: Boolean(p && p.ok === true),
        code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        active: Boolean(p && p.active === true),
        autoStopped: Boolean(p && p.autoStopped === true),
        category: (p && typeof p.category === "string") ? p.category : catStr,
        startWallSec: (p && typeof p.startWallSec === "number") ? p.startWallSec : 0,
        elapsedSec: (p && typeof p.elapsedSec === "number") ? p.elapsedSec : 0,
        maxSec: (p && typeof p.maxSec === "number") ? p.maxSec : 600,
        remainingSec: (p && typeof p.remainingSec === "number") ? p.remainingSec : 600,
        baselineHilog: (p && typeof p.baselineHilog === "number") ? p.baselineHilog : 0,
        baselineFault: (p && typeof p.baselineFault === "number") ? p.baselineFault : 0
      };
    } catch (_e) {
      return {
        ok: false, code: -1, error: "启动录制调用异常",
        active: false, autoStopped: false, category: catStr, startWallSec: 0, elapsedSec: 0,
        maxSec: 600, remainingSec: 0, baselineHilog: 0, baselineFault: 0
      };
    }
  }

  async logRecordStatusAsync(): Promise<LogRecordStatus> {
    try {
      const raw = await ctrlNative.logRecordStatusAsync();
      const p = safeParseJson(raw);
      return {
        ok: Boolean(p && p.ok === true),
        code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        active: Boolean(p && p.active === true),
        autoStopped: Boolean(p && p.autoStopped === true),
        category: (p && typeof p.category === "string") ? p.category : "general",
        startWallSec: (p && typeof p.startWallSec === "number") ? p.startWallSec : 0,
        elapsedSec: (p && typeof p.elapsedSec === "number") ? p.elapsedSec : 0,
        maxSec: (p && typeof p.maxSec === "number") ? p.maxSec : 600,
        remainingSec: (p && typeof p.remainingSec === "number") ? p.remainingSec : 0,
        baselineHilog: (p && typeof p.baselineHilog === "number") ? p.baselineHilog : 0,
        baselineFault: (p && typeof p.baselineFault === "number") ? p.baselineFault : 0
      };
    } catch (_e) {
      return {
        ok: false, code: -1, error: "查询录制状态异常",
        active: false, autoStopped: false, category: "general", startWallSec: 0, elapsedSec: 0,
        maxSec: 600, remainingSec: 0, baselineHilog: 0, baselineFault: 0
      };
    }
  }

  async logStopAndPackAsync(): Promise<LogExportResult> {
    try {
      const raw = await ctrlNative.logStopAndPackAsync();
      return toExportResult(safeParseJson(raw), "record", "general");
    } catch (_e) {
      return toExportResult({ ok: false, code: -1, error: "停止录制并打包异常" }, "record", "general");
    }
  }

  async logCancelRecordAsync(): Promise<boolean> {
    try {
      const raw = await ctrlNative.logCancelRecordAsync();
      const p = safeParseJson(raw);
      return Boolean(p && p.ok === true);
    } catch (_e) {
      return false;
    }
  }

  async logHealthSummaryAsync(): Promise<LogHealthSummary> {
    try {
      if (!ctrlNative || typeof ctrlNative.logHealthSummaryAsync !== "function") {
        return {
          ok: false, code: -38, error: "本机状态摘要接口暂不可用",
          romVersion: this.getRomVersion(), kernelVersion: "", selinuxMode: "unknown",
          pstoreCount: 0, faultloggerCount: 0, recentFaultProcs: [],
          latestFaultEpoch: 0, latestPstoreEpoch: 0, avcDeniedCount: 0,
          outDir: "", freeBytes: 0, freeMb: "0.0"
        };
      }
      const raw = await ctrlNative.logHealthSummaryAsync();
      const p = safeParseJson(raw);
      const procs: string[] = [];
      if (p && Array.isArray(p.recentFaultProcs)) {
        for (let i = 0; i < p.recentFaultProcs.length && i < 8; ++i) {
          const item = String(p.recentFaultProcs[i] || "").trim();
          if (item.length > 0) procs.push(item);
        }
      }
      return {
        ok: Boolean(p && p.ok === true),
        code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        romVersion: (p && typeof p.romVersion === "string" && p.romVersion.length > 0)
          ? p.romVersion
          : this.getRomVersion(),
        kernelVersion: (p && typeof p.kernelVersion === "string") ? p.kernelVersion : "",
        selinuxMode: (p && typeof p.selinuxMode === "string") ? p.selinuxMode : "unknown",
        pstoreCount: (p && typeof p.pstoreCount === "number") ? p.pstoreCount : 0,
        faultloggerCount: (p && typeof p.faultloggerCount === "number") ? p.faultloggerCount : 0,
        recentFaultProcs: procs,
        latestFaultEpoch: (p && typeof p.latestFaultEpoch === "number") ? p.latestFaultEpoch : 0,
        latestPstoreEpoch: (p && typeof p.latestPstoreEpoch === "number") ? p.latestPstoreEpoch : 0,
        avcDeniedCount: (p && typeof p.avcDeniedCount === "number") ? p.avcDeniedCount : 0,
        outDir: (p && typeof p.outDir === "string") ? p.outDir : "",
        freeBytes: (p && typeof p.freeBytes === "number") ? p.freeBytes : 0,
        freeMb: (p && typeof p.freeMb === "string") ? p.freeMb : "0.0"
      };
    } catch (_e) {
      return {
        ok: false, code: -1, error: "读取本机状态摘要异常",
        romVersion: this.getRomVersion(), kernelVersion: "", selinuxMode: "unknown",
        pstoreCount: 0, faultloggerCount: 0, recentFaultProcs: [],
        latestFaultEpoch: 0, latestPstoreEpoch: 0, avcDeniedCount: 0,
        outDir: "", freeBytes: 0, freeMb: "0.0"
      };
    }
  }

  async logListExportsAsync(): Promise<LogListExportsResult> {
    try {
      if (!ctrlNative || typeof ctrlNative.logListExportsAsync !== "function") {
        return {
          ok: false, code: -38, error: "历史日志列表接口暂不可用",
          outDir: "", freeBytes: 0, freeMb: "0.0", count: 0, totalCount: 0, items: []
        };
      }
      const raw = await ctrlNative.logListExportsAsync();
      const p = safeParseJson(raw);
      const items: LogExportItem[] = [];
      if (p && Array.isArray(p.items)) {
        for (let i = 0; i < p.items.length && i < 32; ++i) {
          const it = p.items[i];
          if (it && typeof it.name === "string" && it.name.length > 0) {
            items.push({
              name: it.name,
              bytes: (typeof it.bytes === "number") ? it.bytes : 0,
              sizeMb: (typeof it.sizeMb === "string") ? it.sizeMb : "0.00",
              mtimeEpoch: (typeof it.mtimeEpoch === "number") ? it.mtimeEpoch : 0
            });
          }
        }
      }
      return {
        ok: Boolean(p && p.ok === true),
        code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        outDir: (p && typeof p.outDir === "string") ? p.outDir : "",
        freeBytes: (p && typeof p.freeBytes === "number") ? p.freeBytes : 0,
        freeMb: (p && typeof p.freeMb === "string") ? p.freeMb : "0.0",
        count: (p && typeof p.count === "number") ? p.count : items.length,
        totalCount: (p && typeof p.totalCount === "number") ? p.totalCount : items.length,
        items
      };
    } catch (_e) {
      return {
        ok: false, code: -1, error: "读取历史日志列表异常",
        outDir: "", freeBytes: 0, freeMb: "0.0", count: 0, totalCount: 0, items: []
      };
    }
  }

  async logDeleteExportAsync(archiveName: string): Promise<LogDeleteExportResult> {
    try {
      if (!ctrlNative || typeof ctrlNative.logDeleteExportAsync !== "function") {
        return {
          ok: false, code: -38, error: "清理历史日志接口暂不可用",
          deletedName: "", freedBytes: 0, freeBytes: 0, freeMb: "0.0", outDir: ""
        };
      }
      const raw = await ctrlNative.logDeleteExportAsync(String(archiveName || ""));
      const p = safeParseJson(raw);
      return {
        ok: Boolean(p && p.ok === true),
        code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        deletedName: (p && typeof p.deletedName === "string") ? p.deletedName : "",
        freedBytes: (p && typeof p.freedBytes === "number") ? p.freedBytes : 0,
        freeBytes: (p && typeof p.freeBytes === "number") ? p.freeBytes : 0,
        freeMb: (p && typeof p.freeMb === "string") ? p.freeMb : "0.0",
        outDir: (p && typeof p.outDir === "string") ? p.outDir : ""
      };
    } catch (_e) {
      return {
        ok: false, code: -1, error: "清理历史日志调用异常",
        deletedName: "", freedBytes: 0, freeBytes: 0, freeMb: "0.0", outDir: ""
      };
    }
  }
}
