/* SPDX-License-Identifier: Apache-2.0
 * EuiccCardTypes.ts - Removable physical eUICC card model hints (9eSIM / ESTKme / 5ber / generic),
 * NVM storage formatting & honest percentage calculation, and profile class/summary helpers.
 */

export type EuiccCardFamily = "9eSIM" | "ESTKme" | "5ber" | "sgp23_test" | "generic";
export type EuiccMatchConfidence = "atr_exact" | "eid_prefix" | "generic";
export type EuiccNvramLevel = "healthy" | "warning" | "critical" | "unknown";

export interface EuiccCardModelHint {
  family: EuiccCardFamily;
  displayName: string;
  tip: string;
  confidence: EuiccMatchConfidence;
}

export interface EuiccNvramSummary {
  freeBytes: number;
  totalBytes: number;
  usedBytes: number;
  totalIsEstimated: boolean;
  freePercent: number;
  usedPercent: number;
  freeLabel: string;
  totalLabel: string;
  percentLabel: string;
  level: EuiccNvramLevel;
  warningText: string;
}

export interface EuiccProfileModel {
  iccid: string;
  iccidMasked: string;
  aid: string;
  spn: string;
  name: string;
  nickname: string;
  displayTitle: string;
  enabled: boolean;
  profileClass: number;
  classLabel: string;
}

export const EUICC_NVRAM_WARN_BYTES = 65536;     /* 64 KiB */
export const EUICC_NVRAM_CRITICAL_BYTES = 32768; /* 32 KiB */

function hexToAsciiPrintable(hex: string): string {
  const clean = String(hex || "").replace(/[^0-9A-Fa-f]/g, "");
  let out = "";
  for (let i = 0; i + 1 < clean.length; i += 2) {
    const code = Number.parseInt(clean.substring(i, i + 2), 16);
    if (code >= 0x20 && code <= 0x7e) {
      out += String.fromCharCode(code);
    }
  }
  return out;
}

export function detectPhysicalEuiccCard(eid: string, atrHex: string = ""): EuiccCardModelHint {
  const cleanAtr = String(atrHex || "").replace(/\s+/g, "").toUpperCase();
  const atrAscii = hexToAsciiPrintable(cleanAtr).toLowerCase();
  const cleanEid = String(eid || "").replace(/\s+/g, "").toUpperCase();

  /* 1. Exact ATR historical-byte signature hints (when provided by bridge) */
  if (atrAscii.indexOf("9esim") >= 0 || cleanAtr.indexOf("396553494D") >= 0) {
    return {
      family: "9eSIM",
      displayName: "9eSIM 实体卡",
      tip: "已匹配 ATR 特征，支持标准 SGP.22 多号码切换与写入",
      confidence: "atr_exact"
    };
  }
  if (atrAscii.indexOf("estk") >= 0 || cleanAtr.indexOf("4553544B") >= 0) {
    return {
      family: "ESTKme",
      displayName: "ESTKme 实体卡",
      tip: "已匹配 ATR 特征，建议写卡时保持网络稳定并按需同步通知",
      confidence: "atr_exact"
    };
  }
  if (atrAscii.indexOf("5ber") >= 0 || cleanAtr.indexOf("35626572") >= 0) {
    return {
      family: "5ber",
      displayName: "5ber 实体卡",
      tip: "已匹配 ATR 特征，切卡后如无信号可短暂切换飞行模式",
      confidence: "atr_exact"
    };
  }

  /* 2. Known EID prefix hints (never claim exact brand unless uniquely matched) */
  if (cleanEid.indexOf("89049032000001") === 0 || cleanEid.indexOf("89049032000000") === 0) {
    return {
      family: "sgp23_test",
      displayName: "通用 eUICC 卡 (GSMA SGP.23 标识段)",
      tip: "兼容 9eSIM、ESTKme、5ber 及标准 SGP.22 可写实体卡",
      confidence: "eid_prefix"
    };
  }
  if (cleanEid.indexOf("89044045") === 0) {
    return {
      family: "generic",
      displayName: "通用 eUICC 卡 (G+D 芯片段)",
      tip: "常见于多款 9eSIM、ESTKme、5ber 或通用可写实体卡，支持标准写卡与管理",
      confidence: "eid_prefix"
    };
  }
  if (cleanEid.indexOf("89033023") === 0) {
    return {
      family: "generic",
      displayName: "通用 eUICC 卡 (Thales 芯片段)",
      tip: "兼容标准 SGP.22 远程写卡协议，支持启用、停用与删除",
      confidence: "eid_prefix"
    };
  }
  if (cleanEid.indexOf("89086") === 0) {
    return {
      family: "generic",
      displayName: "通用 eUICC 卡 (常见国产芯片段)",
      tip: "常见于 5ber 等可写实体卡方案，支持标准 SGP.22 管理指令",
      confidence: "eid_prefix"
    };
  }

  return {
    family: "generic",
    displayName: cleanEid.length > 0 ? "通用实体 eUICC 卡" : "未识别卡型",
    tip: cleanEid.length > 0
      ? "兼容 9eSIM、ESTKme、5ber 等符合 SGP.22 标准的实体 eSIM 卡"
      : "插入可写实体 eSIM 卡后自动识别",
    confidence: "generic"
  };
}

export function formatStorageBytes(bytes: number): string {
  const b = Number.isFinite(bytes) && bytes > 0 ? Math.floor(bytes) : 0;
  if (b >= 1048576) {
    return (b / 1048576).toFixed(2) + " MB (" + formatIntegerWithCommas(b) + " 字节)";
  }
  if (b >= 1024) {
    return (b / 1024).toFixed(1) + " KB (" + formatIntegerWithCommas(b) + " 字节)";
  }
  return formatIntegerWithCommas(b) + " 字节";
}

function formatIntegerWithCommas(n: number): string {
  const s = String(Math.floor(Math.max(0, n)));
  let out = "";
  for (let i = 0; i < s.length; ++i) {
    if (i > 0 && (s.length - i) % 3 === 0) out += ",";
    out += s.charAt(i);
  }
  return out;
}

function pickEstimatedTotalNvram(freeBytes: number): number {
  if (freeBytes > 1572864) return 2097152; /* 2 MiB */
  if (freeBytes > 1048576) return 1572864; /* 1.5 MiB */
  if (freeBytes > 524288) return 1048576;  /* 1 MiB */
  return 524288;                           /* 512 KiB common removable card tier */
}

export function computeNvramSummary(
  freeBytesRaw: number,
  totalBytesRaw?: number,
  hasCard: boolean = true
): EuiccNvramSummary {
  if (!hasCard || !Number.isFinite(freeBytesRaw) || freeBytesRaw < 0) {
    return {
      freeBytes: 0,
      totalBytes: 0,
      usedBytes: 0,
      totalIsEstimated: false,
      freePercent: 0,
      usedPercent: 0,
      freeLabel: "未读取",
      totalLabel: "未读取",
      percentLabel: "--",
      level: "unknown",
      warningText: ""
    };
  }
  const freeBytes = Math.floor(freeBytesRaw);
  const hasRealTotal = typeof totalBytesRaw === "number" && Number.isFinite(totalBytesRaw) && totalBytesRaw >= freeBytes && totalBytesRaw > 0;
  const totalBytes = hasRealTotal ? Math.floor(totalBytesRaw as number) : pickEstimatedTotalNvram(freeBytes);
  const usedBytes = Math.max(0, totalBytes - freeBytes);
  const freePct = Math.max(0, Math.min(100, Math.round((freeBytes * 100) / totalBytes)));
  const usedPct = 100 - freePct;

  let level: EuiccNvramLevel = "healthy";
  let warningText = "";
  if (freeBytes < EUICC_NVRAM_CRITICAL_BYTES) {
    level = "critical";
    warningText = "剩余空间严重不足，可能无法写入新号码，建议先删除旧号码。";
  } else if (freeBytes < EUICC_NVRAM_WARN_BYTES) {
    level = "warning";
    warningText = "剩余空间偏低，写入较大运营商配置前建议清理冗余号码。";
  }

  return {
    freeBytes,
    totalBytes,
    usedBytes,
    totalIsEstimated: !hasRealTotal,
    freePercent: freePct,
    usedPercent: usedPct,
    freeLabel: formatStorageBytes(freeBytes),
    totalLabel: hasRealTotal
      ? formatStorageBytes(totalBytes)
      : ("估算参考 " + (totalBytes >= 1048576 ? (totalBytes / 1048576).toFixed(1) + " MB" : Math.round(totalBytes / 1024) + " KB")),
    percentLabel: "可用 " + String(freePct) + "%",
    level,
    warningText
  };
}

export function formatProfileClassLabel(pclass: number): string {
  if (pclass === 0) return "测试配置";
  if (pclass === 1) return "开通配置";
  if (pclass === 2) return "正式商用";
  return "未知类型";
}

export function formatSlotBackendLabel(backend: string, isEuicc: boolean, present: boolean): string {
  if (!present) return "未插卡";
  if (!isEuicc) return "普通 SIM 卡";
  if (backend === "ril_v1") return "已就绪";
  if (backend === "at") return "备用通道已就绪";
  if (backend === "mock") return "离线演示卡";
  return "通道未连接";
}

export function buildActiveProfileSummary(profiles: EuiccProfileModel[]): string {
  for (let i = 0; i < profiles.length; ++i) {
    if (profiles[i].enabled) {
      const p = profiles[i];
      const title = p.displayTitle || p.spn || p.name || p.iccidMasked;
      return title + "（" + p.iccidMasked + "）";
    }
  }
  if (profiles.length === 0) {
    return "空卡，暂无已写入号码";
  }
  return "当前未启用任何号码";
}

export function profileDisplayTitle(nickname: string, spn: string, name: string, iccidMasked: string): string {
  const n = String(nickname || "").trim();
  if (n.length > 0) return n;
  const s = String(spn || "").trim();
  if (s.length > 0) return s;
  const nm = String(name || "").trim();
  if (nm.length > 0) return nm;
  return iccidMasked || "未命名号码";
}
