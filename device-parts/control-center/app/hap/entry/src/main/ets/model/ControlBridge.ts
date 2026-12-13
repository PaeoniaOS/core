/* SPDX-License-Identifier: Apache-2.0 */
import ctrlNative from "@app:com.dijun.control/entry/dijuncontrolnapi";

export type LogTier = "minimal" | "record" | "full";
export type ReproFrequency = "必现" | "偶现";

export interface ControlCenterState {
  perfMode: number;
  refreshMode: number;
  gpuMode: number;
  aod5s: boolean;
  forceAodOff: boolean;
  dt2w: boolean;
  gameTouch: boolean;
  edgeLevel: number;

  chargeLimit: number;
  bypass80: boolean;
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

  hapPreset: number;
  tapPct: number;
  kbdPct: number;
  ringPct: number;
  clabDms: number;
  f0TrimHz: number;
  vocal200: boolean;
  spatialAudio: boolean;
  usbDacBp: boolean;
  torchGear: number;
  torchMa: number;

  fpBlind: boolean;
  stealthOn: boolean;
  purityMask: number;
  hotspotBand: number;
  callerId: boolean;
  callRec: boolean;
  offlineNlp: boolean;
  esimWakeSeq: number;

  ancoFreeze: boolean;
  emergSwap: boolean;
  wirelessCast: boolean;
  usbEjectSeq: number;
  usbHdc: boolean;
  wirelessDebug: boolean;
  usbNcm: boolean;
  rebootTarget: number;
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
    imei: 0,
    imsi: 0,
    iccid: 0,
    sn: 0,
    udid: 0,
    phone: 0,
    email: 0,
    wifiSsid: 0,
    wifiBssid: 0,
    wifiPsk: 0,
    password: 0,
    mac: 0,
    publicIp: 0,
    ipv6: 0,
    gpsCoord: 0,
    token: 0,
    cookie: 0,
    privateKey: 0
  };
}

export function formatSanitizeCountsSummary(counts: LogSanitizeCounts): string {
  const rows: [string, number][] = [
    ["IMEI", counts.imei],
    ["IMSI", counts.imsi],
    ["ICCID", counts.iccid],
    ["序列号 SN", counts.sn],
    ["设备标识 UDID", counts.udid],
    ["手机号", counts.phone],
    ["邮箱", counts.email],
    ["Wi-Fi SSID", counts.wifiSsid],
    ["Wi-Fi BSSID", counts.wifiBssid],
    ["Wi-Fi PSK", counts.wifiPsk],
    ["密码键值", counts.password],
    ["MAC 地址", counts.mac],
    ["公网 IPv4", counts.publicIp],
    ["IPv6 地址", counts.ipv6],
    ["精确经纬度", counts.gpsCoord],
    ["认证 Token", counts.token],
    ["Cookie", counts.cookie],
    ["私钥块", counts.privateKey]
  ];
  const nonZero: string[] = [];
  for (let i = 0; i < rows.length; ++i) {
    if (rows[i][1] > 0) {
      nonZero.push(rows[i][0] + ": " + String(rows[i][1]) + " 条");
    }
  }
  if (nonZero.length === 0) {
    return "本次日志 18 类规则全部扫描完成，命中 0 条敏感信息";
  }
  return nonZero.join(" | ");
}

/* 极简内部群反馈模板: 严格仅含 ROM 版本 / 必现或偶现 / 简短复现步骤 / 脱敏日志附件 */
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
    perfMode: 1,
    refreshMode: 0,
    gpuMode: 0,
    aod5s: true,
    forceAodOff: false,
    dt2w: true,
    gameTouch: false,
    edgeLevel: 2,

    chargeLimit: 100,
    bypass80: false,
    ppsUnlock: true,
    powerCapW: 90,
    nightGuard: true,
    reverse10w: false,
    battPct: 0,
    battTempDeciC: 0,
    battHealthPct: 100,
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
    vocal200: false,
    spatialAudio: true,
    usbDacBp: false,
    torchGear: 0,
    torchMa: 0,

    fpBlind: true,
    stealthOn: true,
    purityMask: 63,
    hotspotBand: 0,
    callerId: true,
    callRec: false,
    offlineNlp: true,
    esimWakeSeq: 0,

    ancoFreeze: true,
    emergSwap: false,
    wirelessCast: false,
    usbEjectSeq: 0,
    usbHdc: false,
    wirelessDebug: false,
    usbNcm: false,
    rebootTarget: 0
  };
}

function safeParseJson(raw: any): any {
  try {
    return JSON.parse(String(raw || "{}"));
  } catch (_e) {
    return { ok: false, code: -74, error: "原生接口返回 JSON 解析失败" };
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

  setFailClosedHook(fn: ((errMsg: string) => void) | undefined): void {
    this.onFailClosed = fn;
  }

  private notifyIfDenied(ok: boolean, fallback: string): boolean {
    if (!ok && typeof this.onFailClosed === "function") {
      const detail = this.getLastError() || fallback;
      try {
        this.onFailClosed(detail);
      } catch (_e) {
      }
    }
    return ok;
  }

  getLastError(): string {
    try {
      if (ctrlNative && typeof ctrlNative.getLastError === "function") {
        return String(ctrlNative.getLastError() || "");
      }
    } catch (_e) {
    }
    return "";
  }

  getRomVersion(): string {
    try {
      if (ctrlNative && typeof ctrlNative.getRomVersion === "function") {
        const v = String(ctrlNative.getRomVersion() || "");
        if (v.length > 0) return v;
      }
    } catch (_e) {
    }
    return "HarmonyOS-NEXT-7.0-dijun-alpha";
  }

  loadState(): ControlCenterState {
    const s = defaultControlState();
    try {
      if (ctrlNative && typeof ctrlNative.getStateJson === "function") {
        const raw = String(ctrlNative.getStateJson() || "{}");
        const p = JSON.parse(raw);
        if (p && typeof p === "object") {
          if (typeof p.perfMode === "number") s.perfMode = p.perfMode;
          if (typeof p.refreshMode === "number") s.refreshMode = p.refreshMode;
          if (typeof p.gpuMode === "number") s.gpuMode = p.gpuMode;
          if (typeof p.aod5s === "boolean") s.aod5s = p.aod5s;
          if (typeof p.forceAodOff === "boolean") s.forceAodOff = p.forceAodOff;
          if (typeof p.dt2w === "boolean") s.dt2w = p.dt2w;
          if (typeof p.gameTouch === "boolean") s.gameTouch = p.gameTouch;
          if (typeof p.edgeLevel === "number") s.edgeLevel = p.edgeLevel;

          if (typeof p.chargeLimit === "number") s.chargeLimit = p.chargeLimit;
          if (typeof p.bypass80 === "boolean") s.bypass80 = p.bypass80;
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
          if (typeof p.vocal200 === "boolean") s.vocal200 = p.vocal200;
          if (typeof p.spatialAudio === "boolean") s.spatialAudio = p.spatialAudio;
          if (typeof p.usbDacBp === "boolean") s.usbDacBp = p.usbDacBp;
          if (typeof p.torchGear === "number") s.torchGear = p.torchGear;
          if (typeof p.torchMa === "number") s.torchMa = p.torchMa;

          if (typeof p.fpBlind === "boolean") s.fpBlind = p.fpBlind;
          if (typeof p.stealthOn === "boolean") s.stealthOn = p.stealthOn;
          if (typeof p.purityMask === "number") s.purityMask = p.purityMask;
          if (typeof p.hotspotBand === "number") s.hotspotBand = p.hotspotBand;
          if (typeof p.callerId === "boolean") s.callerId = p.callerId;
          if (typeof p.callRec === "boolean") s.callRec = p.callRec;
          if (typeof p.offlineNlp === "boolean") s.offlineNlp = p.offlineNlp;
          if (typeof p.esimWakeSeq === "number") s.esimWakeSeq = p.esimWakeSeq;

          if (typeof p.ancoFreeze === "boolean") s.ancoFreeze = p.ancoFreeze;
          if (typeof p.emergSwap === "boolean") s.emergSwap = p.emergSwap;
          if (typeof p.wirelessCast === "boolean") s.wirelessCast = p.wirelessCast;
          if (typeof p.usbEjectSeq === "number") s.usbEjectSeq = p.usbEjectSeq;
          if (typeof p.usbHdc === "boolean") s.usbHdc = p.usbHdc;
          if (typeof p.wirelessDebug === "boolean") s.wirelessDebug = p.wirelessDebug;
          if (typeof p.usbNcm === "boolean") s.usbNcm = p.usbNcm;
          if (typeof p.rebootTarget === "number") s.rebootTarget = p.rebootTarget;
        }
      }
    } catch (_err) {
    }
    return s;
  }

  saveGroup1(st: ControlCenterState): boolean {
    try {
      return this.notifyIfDenied(Boolean(ctrlNative.setGroup1(
        st.perfMode, st.refreshMode, st.gpuMode,
        st.aod5s ? 1 : 0, st.forceAodOff ? 1 : 0, st.dt2w ? 1 : 0,
        st.gameTouch ? 1 : 0, st.edgeLevel
      )), "只读日志代理拒绝写入系统配置 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "配置写入接口异常 (Fail-Closed)");
    }
  }

  saveGroup2(st: ControlCenterState): boolean {
    try {
      return this.notifyIfDenied(Boolean(ctrlNative.setGroup2(
        st.chargeLimit, st.bypass80 ? 1 : 0, st.ppsUnlock ? 1 : 0,
        st.powerCapW, st.nightGuard ? 1 : 0, st.reverse10w ? 1 : 0
      )), "只读日志代理拒绝写入充电策略 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "充电策略写入接口异常 (Fail-Closed)");
    }
  }

  saveGroup3(st: ControlCenterState): boolean {
    try {
      return this.notifyIfDenied(Boolean(ctrlNative.setGroup3(
        st.hapPreset, st.tapPct, st.kbdPct, st.ringPct,
        st.clabDms, st.f0TrimHz,
        st.vocal200 ? 1 : 0, st.spatialAudio ? 1 : 0, st.usbDacBp ? 1 : 0,
        st.torchGear
      )), "只读日志代理拒绝写入触感音频配置 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "触感音频写入接口异常 (Fail-Closed)");
    }
  }

  saveGroup4(st: ControlCenterState, wakeEsim: boolean): boolean {
    try {
      return this.notifyIfDenied(Boolean(ctrlNative.setGroup4(
        st.fpBlind ? 1 : 0, st.stealthOn ? 1 : 0, st.purityMask,
        st.hotspotBand, st.callerId ? 1 : 0, st.callRec ? 1 : 0,
        st.offlineNlp ? 1 : 0, wakeEsim ? 1 : 0
      )), "只读日志代理拒绝写入安全通信配置 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "安全通信写入接口异常 (Fail-Closed)");
    }
  }

  saveGroup5(st: ControlCenterState, ejectUsb: boolean): boolean {
    try {
      return this.notifyIfDenied(Boolean(ctrlNative.setGroup5(
        st.ancoFreeze ? 1 : 0, st.emergSwap ? 1 : 0,
        st.wirelessCast ? 1 : 0, ejectUsb ? 1 : 0,
        st.usbHdc ? 1 : 0, st.wirelessDebug ? 1 : 0, st.usbNcm ? 1 : 0
      )), "只读日志代理拒绝写入系统维护配置 (Fail-Closed)");
    } catch (_e) {
      return this.notifyIfDenied(false, "系统维护写入接口异常 (Fail-Closed)");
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
        readOnly: true,
        offlineOnly: true,
        sanitizationEnforced: true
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
        active: false, autoStopped: false, startWallSec: 0,
        elapsedSec: 0, maxSec: 600, remainingSec: 0,
        baselineHilog: 0, baselineFault: 0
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
        active: false, autoStopped: false, startWallSec: 0,
        elapsedSec: 0, maxSec: 600, remainingSec: 0,
        baselineHilog: 0, baselineFault: 0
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
