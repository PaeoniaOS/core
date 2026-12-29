/* SPDX-License-Identifier: Apache-2.0
 * EuiccLpaParser.ts - Strict GSMA SGP.22 LPA URI parser & input validators.
 * Format: LPA:1$<SM-DP+>$<MatchingID>[$<OID>[$<ConfirmCodeRequired>]]
 * Enforces anti-injection, strict hostname/port/OID/flag validation, UTF-8 byte
 * limit matching euicc_es10c_set_nickname (<= 63 bytes), and EID/ICCID masking.
 */
import { getEuiccErrorByKey } from "./EuiccErrors";
import type { EuiccFriendlyError } from "./EuiccErrors";

export const EUICC_AC_MAX_BYTES = 383;           /* Matches dijun_euicc_bridge.c char ac[384] */
export const EUICC_SMDP_MAX_BYTES = 255;         /* Matches euicc_activation_code.smdp_address[256] */
export const EUICC_MATCHING_ID_MAX_BYTES = 127;  /* Matches euicc_activation_code.matching_id[128] */
export const EUICC_OID_MAX_BYTES = 63;           /* Matches euicc_activation_code.smdp_oid[64] */
export const EUICC_NICKNAME_MAX_BYTES = 63;      /* Matches euicc_es10c_set_nickname <= 63 bytes */
export const EUICC_CONFIRM_CODE_MAX_BYTES = 63;  /* Matches dijun_euicc_bridge.c char cc[64] */

export interface ParsedLpaCode {
  ok: boolean;
  rawNormalized: string;
  smdp: string;
  host: string;
  port: number;
  matchingId: string;
  oid: string;
  confirmCodeRequired: boolean;
  errorKey: string;
  error?: EuiccFriendlyError;
}

export interface SimpleValidationResult {
  ok: boolean;
  normalized: string;
  errorKey: string;
  error?: EuiccFriendlyError;
}

export function utf8ByteLen(s: string): number {
  let bytes = 0;
  for (let i = 0; i < s.length; ++i) {
    const cp = s.charCodeAt(i);
    if (cp <= 0x7f) {
      bytes += 1;
    } else if (cp <= 0x7ff) {
      bytes += 2;
    } else if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.length) {
      const lo = s.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

function hasControlChars(s: string): boolean {
  for (let i = 0; i < s.length; ++i) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

function hasInjectionChars(s: string): boolean {
  const forbidden = "<>\"'`;|&\\(){}\r\n\t\0";
  for (let i = 0; i < s.length; ++i) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
    if (forbidden.indexOf(s.charAt(i)) >= 0) return true;
  }
  return false;
}

function isValidHostOrIp(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  if (host.indexOf(" ") >= 0 || host.indexOf("/") >= 0 || host.indexOf("?") >= 0 ||
      host.indexOf("#") >= 0 || host.indexOf("@") >= 0 || host.indexOf("..") >= 0 ||
      host.indexOf("[") >= 0 || host.indexOf("]") >= 0 || host.indexOf(":") >= 0) {
    return false;
  }
  if (host.charAt(0) === "." || host.charAt(host.length - 1) === ".") return false;
  const labels = host.split(".");
  for (let i = 0; i < labels.length; ++i) {
    const lb = labels[i];
    if (lb.length === 0 || lb.length > 63) return false;
    if (lb.charAt(0) === "-" || lb.charAt(lb.length - 1) === "-") return false;
    if (!/^[A-Za-z0-9-]+$/.test(lb)) return false;
  }
  return true;
}

function failAc(errorKey: string): ParsedLpaCode {
  return {
    ok: false,
    rawNormalized: "",
    smdp: "",
    host: "",
    port: 443,
    matchingId: "",
    oid: "",
    confirmCodeRequired: false,
    errorKey,
    error: getEuiccErrorByKey(errorKey)
  };
}

export function parseLpaActivationCode(rawInput: string): ParsedLpaCode {
  const raw = typeof rawInput === "string" ? rawInput.trim() : "";
  if (raw.length === 0) return failAc("empty_ac");
  if (hasControlChars(raw)) return failAc("forbidden_chars");
  if (raw.length <= 6 || raw.substring(0, 6) !== "LPA:1$") {
    return failAc("invalid_prefix");
  }
  /* Enforce full UTF-8 byte length <= 383B to prevent silent truncation in dijun_euicc_bridge.c ac[384] */
  if (utf8ByteLen(raw) > EUICC_AC_MAX_BYTES) {
    return failAc("length_invalid");
  }
  const payload = raw.substring(6);
  if (payload.length === 0) {
    return failAc("length_invalid");
  }
  if (hasInjectionChars(payload)) {
    return failAc("forbidden_chars");
  }

  const parts = payload.split("$");
  /* Allowed segment counts after LPA:1$:
   *   2: <smdp>$<matchingId>
   *   3: <smdp>$<matchingId>$<oid>
   *   4: <smdp>$<matchingId>$<oid>$<confirmCodeRequired>
   *   5: trailing empty segment only if spec optional extension absent -> reject non-empty extra
   */
  if (parts.length < 2 || parts.length > 4) {
    return failAc("invalid_segments");
  }

  let smdp = parts[0].trim();
  const matchingId = parts[1].trim();
  const oid = parts.length >= 3 ? parts[2].trim() : "";
  const ccFlag = parts.length >= 4 ? parts[3].trim() : "";

  if (smdp.length === 0 || matchingId.length === 0) {
    return failAc("missing_smdp_or_matching_id");
  }
  if (smdp.indexOf("https://") === 0) {
    smdp = smdp.substring(8);
  } else if (smdp.indexOf("http://") === 0) {
    smdp = smdp.substring(7);
  }
  if (smdp.length === 0) return failAc("empty_smdp");

  let host = smdp;
  let port = 443;
  /* Explicitly reject bracketed IPv6 literals: current euicc_es9plus.c uses strrchr(':')
   * and getaddrinfo() rejects brackets without stripping. */
  if (smdp.indexOf("[") >= 0 || smdp.indexOf("]") >= 0) {
    return failAc("invalid_smdp_ipv6");
  }
  const firstColon = smdp.indexOf(":");
  const lastColon = smdp.lastIndexOf(":");
  if (firstColon >= 0) {
    if (firstColon !== lastColon) return failAc("invalid_smdp_ipv6");
    host = smdp.substring(0, firstColon);
    const portStr = smdp.substring(firstColon + 1);
    if (!/^\d+$/.test(portStr)) return failAc("invalid_port");
    const pNum = Number(portStr);
    if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) return failAc("invalid_port");
    port = pNum;
  }

  if (!isValidHostOrIp(host)) {
    return failAc("invalid_smdp");
  }
  if (utf8ByteLen(matchingId) > EUICC_MATCHING_ID_MAX_BYTES || /\s/.test(matchingId) || !/^[A-Za-z0-9._:@/+=-]+$/.test(matchingId)) {
    return failAc("invalid_matching_id");
  }
  if (oid.length > 0) {
    if (utf8ByteLen(oid) > EUICC_OID_MAX_BYTES || !/^\d+(?:\.\d+)*$/.test(oid)) {
      return failAc("invalid_oid");
    }
  }
  if (ccFlag !== "" && ccFlag !== "0" && ccFlag !== "1") {
    return failAc("invalid_confirm_flag");
  }

  const normalizedSmdp = port === 443 ? host : (host + ":" + String(port));
  if (utf8ByteLen(normalizedSmdp) > EUICC_SMDP_MAX_BYTES) {
    return failAc("length_invalid");
  }
  let rawNormalized = "LPA:1$" + normalizedSmdp + "$" + matchingId;
  if (oid.length > 0 || ccFlag.length > 0) {
    rawNormalized += "$" + oid;
  }
  if (ccFlag.length > 0) {
    rawNormalized += "$" + ccFlag;
  }
  if (utf8ByteLen(rawNormalized) > EUICC_AC_MAX_BYTES) {
    return failAc("length_invalid");
  }

  return {
    ok: true,
    rawNormalized,
    smdp: normalizedSmdp,
    host,
    port,
    matchingId,
    oid,
    confirmCodeRequired: ccFlag === "1",
    errorKey: ""
  };
}

export function validateConfirmationCode(rawCc: string, required: boolean): SimpleValidationResult {
  const cc = typeof rawCc === "string" ? rawCc.trim() : "";
  if (cc.length === 0) {
    if (required) {
      return { ok: false, normalized: "", errorKey: "confirm_code_required", error: getEuiccErrorByKey("confirm_code_required") };
    }
    return { ok: true, normalized: "", errorKey: "" };
  }
  /* Enforce UTF-8 byte length <= 63B matching dijun_euicc_bridge.c char cc[64] */
  if (utf8ByteLen(cc) > EUICC_CONFIRM_CODE_MAX_BYTES || hasInjectionChars(cc)) {
    return { ok: false, normalized: "", errorKey: "confirm_code_invalid", error: getEuiccErrorByKey("confirm_code_invalid") };
  }
  return { ok: true, normalized: cc, errorKey: "" };
}

export function validateNickname(rawNick: string): SimpleValidationResult {
  const nick = typeof rawNick === "string" ? rawNick.trim() : "";
  if (nick.length === 0) {
    return { ok: false, normalized: "", errorKey: "missing_params", error: getEuiccErrorByKey("missing_params") };
  }
  if (hasControlChars(nick)) {
    return { ok: false, normalized: "", errorKey: "nick_invalid", error: getEuiccErrorByKey("nick_invalid") };
  }
  if (utf8ByteLen(nick) > EUICC_NICKNAME_MAX_BYTES) {
    return { ok: false, normalized: "", errorKey: "nick_too_long", error: getEuiccErrorByKey("nick_too_long") };
  }
  return { ok: true, normalized: nick, errorKey: "" };
}

export function validateIccid(rawIccid: string): SimpleValidationResult {
  const iccid = typeof rawIccid === "string" ? rawIccid.trim() : "";
  if (!/^\d{15,22}[Ff]?$/.test(iccid)) {
    return { ok: false, normalized: "", errorKey: "iccid_invalid", error: getEuiccErrorByKey("iccid_invalid") };
  }
  return { ok: true, normalized: iccid.toUpperCase(), errorKey: "" };
}

export function maskIdentifier(value: string, head: number = 4, tail: number = 4): string {
  const s = typeof value === "string" ? value.trim() : "";
  if (s.length === 0) return "未读取";
  if (s.length <= head + tail) return s;
  const starCount = Math.max(4, Math.min(8, s.length - head - tail));
  let stars = "";
  for (let i = 0; i < starCount; ++i) stars += "*";
  return s.substring(0, head) + stars + s.substring(s.length - tail);
}

export function formatEidDisplay(eid: string, revealed: boolean): string {
  const clean = typeof eid === "string" ? eid.trim() : "";
  if (clean.length === 0) return "未读取到 EID";
  if (!revealed) {
    return maskIdentifier(clean, 6, 4);
  }
  /* Group every 4 chars for comfortable visual reading */
  let out = "";
  for (let i = 0; i < clean.length; i += 4) {
    if (i > 0) out += " ";
    out += clean.substring(i, Math.min(clean.length, i + 4));
  }
  return out;
}
