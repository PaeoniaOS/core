/* SPDX-License-Identifier: Apache-2.0
 * ControlBridge.ts - Slimmed & upgraded N-API bridge for Device Services (org.uniohos.device.services).
 * Zero 0-consumer shell toggles; safe default offlineNlp=false; dual-stack privacy apply;
 * 256-level torch + conditional dual-CCT; advanced reboot contract; game bridge sync.
 */
import ctrlNative from "@app:org.uniohos.device.services/entry/dijuncontrolnapi";
import { clampTorchLevel, clampTorchCct } from "./TorchMath";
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
export type ReproFrequency = "必现" | "偶现";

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

  /* Section 5: android_compat */
  ancoEnabled: boolean;
  gmsOverlayRo: boolean;
  ancoHwAccel: boolean;

  /* Section 6: system_tools + torch + game_bridge */
  powerMenuAdvanced: boolean; /* Always false under P0-09 */
  physicalPowerKeyStock: boolean;
  torchLevel: number;
  torchCct: number;
  torchMa: number;
  torchDualCctVerified: boolean;
  torchThermalState: number;
  gameBridgeActive: boolean;
  gameBridgeBundle: string;
  gameBridgeRateHz: number;
  rebootTarget: number;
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

export interface InstallPackageResult {
  ok: boolean;
  code: number;
  message: string;
}

export function emptySanitizeCounts(): LogSanitizeCounts {
  return {
    imei: 0, imsi: 0, iccid: 0, sn: 0, udid: 0, phone: 0, email: 0,
    wifiSsid: 0, wifiBssid: 0, wifiPsk: 0, password: 0, mac: 0,
    publicIp: 0, ipv6: 0, gpsCoord: 0, token: 0, cookie: 0, privateKey: 0
  };
}

export function formatSanitizeCountsSummary(counts: LogSanitizeCounts): string {
  const rows: [string, number][] = [
    ["IMEI", counts.imei], ["IMSI", counts.imsi], ["ICCID", counts.iccid],
    ["序列号 SN", counts.sn], ["设备标识 UDID", counts.udid], ["手机号", counts.phone],
    ["邮箱", counts.email], ["Wi-Fi SSID", counts.wifiSsid], ["Wi-Fi BSSID", counts.wifiBssid],
    ["Wi-Fi PSK", counts.wifiPsk], ["密码键值", counts.password], ["MAC 地址", counts.mac],
    ["公网 IPv4", counts.publicIp], ["IPv6 地址", counts.ipv6], ["精确经纬度", counts.gpsCoord],
    ["认证 Token", counts.token], ["Cookie", counts.cookie], ["私钥块", counts.privateKey]
  ];
  const nonZero: string[] = [];
  for (let i = 0; i < rows.length; ++i) {
    if (rows[i][1] > 0) nonZero.push(rows[i][0] + ": " + String(rows[i][1]) + " 条");
  }
  return nonZero.length === 0
    ? "本次日志 18 类规则全部扫描完成，命中 0 条敏感信息"
    : nonZero.join(" | ");
}

export function buildMinimalFeedbackTemplate(
  romVersion: string,
  frequency: ReproFrequency,
  steps: string,
  attachment: string
): string {
  const rv = (romVersion && romVersion.trim().length > 0) ? romVersion.trim() : "HarmonyOS-NEXT-7.0-dijun-alpha";
  const freq: ReproFrequency = (frequency === "必现") ? "必现" : "偶现";
  const st = (steps && steps.trim().length > 0) ? steps.trim() : "1. 2. 3.";
  const att = (attachment && attachment.trim().length > 0) ? attachment.trim() : "请附上 Download/DijunLogs/ 下导出的 .tar.gz";
  return (
    "ROM 版本: " + rv + "\n" +
    "必现或偶现: " + freq + "\n" +
    "简短复现步骤: " + st + "\n" +
    "脱敏日志附件: " + att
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
    spatial_dapDax3Profile: 1,
    spatial_dapDax3DspProfile: 0,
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

    purityMask: 63,
    offlineNlp: false,
    legacyGnssNlpOrphan: false,

    ancoEnabled: false,
    gmsOverlayRo: false,
    ancoHwAccel: false,

    powerMenuAdvanced: false,
    physicalPowerKeyStock: true,
    torchLevel: 0,
    torchCct: 50,
    torchMa: 0,
    torchDualCctVerified: false,
    torchThermalState: 0,
    gameBridgeActive: false,
    gameBridgeBundle: "none",
    gameBridgeRateHz: 135,
    rebootTarget: 0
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
    return { ok: false, code: -74, error: "原生接口返回 JSON 解析失败" };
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

    if (typeof p.ancoEnabled === "boolean") s.ancoEnabled = p.ancoEnabled;
    if (typeof p.gmsOverlayRo === "boolean") s.gmsOverlayRo = p.gmsOverlayRo;
    if (typeof p.ancoHwAccel === "boolean") s.ancoHwAccel = p.ancoHwAccel;

    s.powerMenuAdvanced = false;
    s.physicalPowerKeyStock = true;
    if (typeof p.torchLevel === "number") s.torchLevel = clampTorchLevel(p.torchLevel);
    if (typeof p.torchCct === "number") s.torchCct = clampTorchCct(p.torchCct);
    if (typeof p.torchMa === "number") s.torchMa = p.torchMa;
    if (typeof p.torchDualCctVerified === "boolean") s.torchDualCctVerified = p.torchDualCctVerified;
    if (typeof p.torchThermalState === "number") s.torchThermalState = p.torchThermalState;
    if (typeof p.gameBridgeActive === "boolean") s.gameBridgeActive = p.gameBridgeActive;
    if (typeof p.gameBridgeBundle === "string") s.gameBridgeBundle = p.gameBridgeBundle;
    if (typeof p.gameBridgeRateHz === "number") s.gameBridgeRateHz = p.gameBridgeRateHz;
    if (typeof p.rebootTarget === "number") s.rebootTarget = p.rebootTarget;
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
  return c;
}

function toExportResult(p: any, fallbackTier: string): LogExportResult {
  return {
    ok: Boolean(p && p.ok === true),
    code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
    error: (p && typeof p.error === "string") ? p.error : "",
    tier: (p && typeof p.tier === "string") ? p.tier : fallbackTier,
    archiveName: (p && typeof p.archiveName === "string") ? p.archiveName : "",
    archivePath: (p && typeof p.archivePath === "string") ? p.archivePath : "",
    archiveBytes: (p && typeof p.archiveBytes === "number") ? p.archiveBytes : 0,
    archiveMb: (p && typeof p.archiveMb === "string") ? p.archiveMb : "0.00",
    rawBytes: (p && typeof p.rawBytes === "number") ? p.rawBytes : 0,
    fileCount: (p && typeof p.fileCount === "number") ? p.fileCount : 0,
    skippedCount: (p && typeof p.skippedCount === "number") ? p.skippedCount : 0,
    symlinkRejected: (p && typeof p.symlinkRejected === "number") ? p.symlinkRejected : 0,
    deniedRejected: (p && typeof p.deniedRejected === "number") ? p.deniedRejected : 0,
    romVersion: (p && typeof p.romVersion === "string") ? p.romVersion : "HarmonyOS-NEXT-7.0-dijun-alpha",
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
      return this.notifyIfDenied(Boolean(ctrlNative.setBattery(
        st.chargeLimit, normalBypass ? 1 : 0, st.ppsUnlock ? 1 : 0,
        st.powerCapW, st.nightGuard ? 1 : 0, st.reverse10w ? 1 : 0,
        st.gameBypassEnable ? 1 : 0, gameSoc
      )), "按需控制代理拒绝写入充电策略 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "充电策略接口异常 (Fail-Closed)");
    }
  }

  saveAudioHaptics(st: ControlCenterState, dirtyMask: number = AH_FIELD_ALL): boolean {
    try {
      const m = (dirtyMask | 0) & AH_FIELD_ALL;
      const spatial = Boolean(st.btSpatialAudioEnable);
      /* Contract B Fail-Closed: bt_head_tracker_enable MUST be 0 when spatial is OFF */
      const ht = spatial && Boolean(st.btHeadTrackerEnable);
      const seq = Math.max(0, st.btHeadTrackerRecenterSeq | 0);
      return this.notifyIfDenied(Boolean(ctrlNative.setAudioHaptics(
        st.hapPreset, st.tapPct, st.kbdPct, st.ringPct,
        st.clabDms, st.f0TrimHz,
        st.usbDacBp ? 1 : 0, st.spatial_dapDax3Profile, st.a2hSync ? 1 : 0, m,
        spatial ? 1 : 0, ht ? 1 : 0, seq
      )), "按需控制代理拒绝写入音频触感配置 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "音频触感接口异常 (Fail-Closed)");
    }
  }

  saveTouchAssist(st: ControlCenterState): boolean {
    try {
      return this.notifyIfDenied(Boolean(ctrlNative.setTouchAssist(
        st.edgeLevel, st.wetTouch ? 1 : 0, st.gloveFilm ? 1 : 0
      )), "按需控制代理拒绝写入触控辅助配置 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "触控辅助接口异常 (Fail-Closed)");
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
      this.notifyIfDenied(false, "隐私净化接口异常 (Fail-Closed)");
      return { ok: false, configSaved: false, privacyApplied: false, privacyDegraded: true, privacyCode: -1, privacyMessage: "隐私净化接口异常" };
    }
  }

  savePrivacyPurify(st: ControlCenterState, dirtyMask: number): boolean {
    try {
      const m = (dirtyMask | 0) & PRIV_FIELD_ALL;
      if (m === 0) return true;
      return this.notifyIfDenied(Boolean(ctrlNative.setPrivacyPurify(
        (st.purityMask | 0) & 63, st.offlineNlp ? 1 : 0, m
      )), "按需控制代理拒绝写入隐私净化配置 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "隐私净化接口异常 (Fail-Closed)");
    }
  }

  saveAndroidCompat(_st: ControlCenterState): boolean {
    /* P1-01: Orphan android_compat.conf fake switches are retired (Fail-Closed).
     * Callers MUST use getAnCoFusionBridge() unified runtime control service. */
    return this.notifyIfDenied(
      false,
      "android_compat.conf 假开关已废除 (P1-01)，请通过安卓方案统一控制服务操作"
    );
  }

  setPowerMenuAdvanced(enabled: boolean): boolean {
    if (enabled) {
      return this.notifyIfDenied(false, "物理电源键已锁定原厂关机菜单 (P0-09)，请在设置内打开高级重启");
    }
    try {
      return this.notifyIfDenied(Boolean(ctrlNative.setPowerMenuAdvanced(0)),
        "按需控制代理拒绝写入电源菜单策略 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "电源菜单策略接口异常 (Fail-Closed)");
    }
  }

  setTorch(level: number, cct: number): TorchActionResult {
    const l = clampTorchLevel(level);
    const c = clampTorchCct(cct);
    try {
      const raw = String(ctrlNative.setTorch(l, c) || "{}");
      const p = safeParseJson(raw);
      const ok = Boolean(p && p.ok === true);
      if (!ok) this.notifyIfDenied(false, (p && p.error) ? String(p.error) : "手电筒控制被拒绝");
      return {
        ok,
        code: (p && typeof p.code === "number") ? p.code : (ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        level: (p && typeof p.level === "number") ? p.level : l,
        cct: (p && typeof p.cct === "number") ? p.cct : c,
        effMa: (p && typeof p.effMa === "number") ? p.effMa : 0,
        led1Ma: (p && typeof p.led1Ma === "number") ? p.led1Ma : 0,
        led2Ma: (p && typeof p.led2Ma === "number") ? p.led2Ma : 0,
        dualCctVerified: Boolean(p && p.dualCctVerified === true),
        thermalState: (p && typeof p.thermalState === "number") ? p.thermalState : 0
      };
    } catch (_e) {
      return {
        ok: false, code: -1, error: "手电筒接口调用异常 (Fail-Closed)",
        level: l, cct: c, effMa: 0, led1Ma: 0, led2Ma: 0, dualCctVerified: false, thermalState: 0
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
      return {
        ok: false, code: -1, action, wroteDjbc: false,
        message: "", error: "电源动作接口调用异常 (Fail-Closed)"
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
      return String(ctrlNative.installPackage(uri) || "安装失败: 代理未返回有效响应");
    } catch (_e) {
      return "安装接口调用异常 (Fail-Closed)";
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
            : ((p && typeof p.error === "string") ? p.error : "安装请求被拒绝 (Fail-Closed)")
        };
      }
      return { ok: false, code: -38, message: "原生异步安装接口不可用 (Fail-Closed)" };
    } catch (_e) {
      return { ok: false, code: -1, message: "异步安装接口调用异常 (Fail-Closed)" };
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
      return {
        ok: false, code: -1, error: "按需日志代理连接异常",
        romVersion: "HarmonyOS-NEXT-7.0-dijun-alpha",
        recording: false, readOnly: true, offlineOnly: true, sanitizationEnforced: true
      };
    }
  }

  async logEstimateAsync(tier: LogTier): Promise<LogEstimateResult> {
    try {
      const raw = await ctrlNative.logEstimateAsync(tier);
      const p = safeParseJson(raw);
      return {
        ok: Boolean(p && p.ok === true),
        code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        tier: (p && typeof p.tier === "string") ? p.tier : tier,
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
        ok: false, code: -1, error: "日志体积预估调用异常", tier,
        rawBytes: 0, rawMb: "0.00", estArchiveBytes: 0, estMb: "0.00",
        fileCount: 0, skippedCount: 0, symlinkRejected: 0, deniedRejected: 0,
        freeBytes: 0, freeMb: "0.0", minFreeBytes: 0, minFreeMb: "256.0",
        enoughSpace: false, outDir: ""
      };
    }
  }

  async logExportAsync(tier: LogTier): Promise<LogExportResult> {
    try {
      const raw = await ctrlNative.logExportAsync(tier);
      return toExportResult(safeParseJson(raw), tier);
    } catch (_e) {
      return toExportResult({ ok: false, code: -1, error: "日志导出接口调用异常" }, tier);
    }
  }

  async logStartRecordAsync(): Promise<LogRecordStatus> {
    try {
      const raw = await ctrlNative.logStartRecordAsync();
      const p = safeParseJson(raw);
      return {
        ok: Boolean(p && p.ok === true),
        code: (p && typeof p.code === "number") ? p.code : (p && p.ok ? 0 : -1),
        error: (p && typeof p.error === "string") ? p.error : "",
        active: Boolean(p && p.active === true),
        autoStopped: Boolean(p && p.autoStopped === true),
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
        active: false, autoStopped: false, startWallSec: 0, elapsedSec: 0,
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
        active: false, autoStopped: false, startWallSec: 0, elapsedSec: 0,
        maxSec: 600, remainingSec: 0, baselineHilog: 0, baselineFault: 0
      };
    }
  }

  async logStopAndPackAsync(): Promise<LogExportResult> {
    try {
      const raw = await ctrlNative.logStopAndPackAsync();
      return toExportResult(safeParseJson(raw), "record");
    } catch (_e) {
      return toExportResult({ ok: false, code: -1, error: "停止录制并打包异常" }, "record");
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
}
