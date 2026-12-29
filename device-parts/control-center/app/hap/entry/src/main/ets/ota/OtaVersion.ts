/* SPDX-License-Identifier: Apache-2.0
 * OtaVersion.ts - Official v1.0 8-tuple integer version comparator,
 * local .sota path security validator, signing key fingerprint helpers,
 * and formatting utilities (100% aligned with sota_format.h & build_sota_package.py).
 */
import type { OtaVersionTuple } from "../../types/ota_ipc";

export const ZERO_VERSION_TUPLE: OtaVersionTuple = [0, 0, 0, 0, 0, 0, 0, 0];

export const MAX_LOCAL_SOTA_PATH_BYTES = 511;
export const MAX_KEY_FP_LEN = 40;
export const MIN_KEY_FP_LEN = 8;

const CHANNEL_TO_RANK: Record<string, number> = {
  alpha: 0,
  beta: 1,
  rc: 2,
  release: 3
};

const RANK_TO_CHANNEL: Record<number, string> = {
  0: "alpha",
  1: "beta",
  2: "rc",
  3: "release"
};

/* Mirrors _RX_VERSION in bsp/release-flash/sota-tools/build_sota_package.py */
const RX_VERSION = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?(?:\.sp([1-9][0-9]*))?(?:\.r([2-9]|[1-9][0-9]+))?(?:-(alpha|beta|rc)\.([1-9][0-9]*))?$/;

const RX_HEX_FP = /^[0-9A-Fa-f]{8,40}$/;

/* Matches optional trailing build sequence token such as -b000045 for UI display */
const RX_BUILD_SEQ = /(?:^|[^A-Za-z0-9])b([0-9]{1,9})(?:$|[^A-Za-z0-9])/i;

export function utf8ByteLength(text: string): number {
  const s = String(text || "");
  let bytes = 0;
  for (let i = 0; i < s.length; ++i) {
    const code = s.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xD800 && code <= 0xDBFF && i + 1 < s.length) {
      const nxt = s.charCodeAt(i + 1);
      if (nxt >= 0xDC00 && nxt <= 0xDFFF) {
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

export function isUint32(val: unknown): val is number {
  return typeof val === "number" && Number.isInteger(val) && val >= 0 && val <= 0xFFFFFFFF;
}

export function validateVersionTuple(tup: unknown): tup is OtaVersionTuple {
  if (!Array.isArray(tup) || tup.length !== 8) return false;
  for (let i = 0; i < 8; ++i) {
    if (!isUint32(tup[i])) return false;
  }
  if (tup[5] === 0) return false; /* revision >= 1 */
  if (tup[6] > 3) return false;   /* channel_rank in 0..3 */
  if (tup[6] === 3 && tup[7] !== 0) return false;
  if (tup[6] < 3 && tup[7] === 0) return false;
  return true;
}

export function isZeroVersionTuple(tup: unknown): boolean {
  if (!Array.isArray(tup) || tup.length !== 8) return false;
  for (let i = 0; i < 8; ++i) {
    if (tup[i] !== 0) return false;
  }
  return true;
}

export function cloneVersionTuple(tup: OtaVersionTuple): OtaVersionTuple {
  return [tup[0], tup[1], tup[2], tup[3], tup[4], tup[5], tup[6], tup[7]];
}

export function parseVersionTuple(versionStr: string): OtaVersionTuple | null {
  if (typeof versionStr !== "string" || versionStr.length === 0) return null;
  const trimmed = versionStr.trim();
  if (trimmed !== versionStr) return null;
  const m = RX_VERSION.exec(trimmed);
  if (!m) return null;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]);
  const build = m[4] !== undefined ? Number(m[4]) : 0;
  const sp = m[5] !== undefined ? Number(m[5]) : 0;
  const rev = m[6] !== undefined ? Number(m[6]) : 1;
  const chan = m[7];
  const chRank = chan !== undefined ? CHANNEL_TO_RANK[chan] : 3;
  const chSeq = chan !== undefined ? Number(m[8]) : 0;
  const tup: OtaVersionTuple = [major, minor, patch, build, sp, rev, chRank, chSeq];
  return validateVersionTuple(tup) ? tup : null;
}

/**
 * Pure integer 8-tuple comparator (NEVER uses string lexicographic sorting).
 * Returns -1 if a < b, 0 if a == b, +1 if a > b.
 */
export function compareVersionTuples(a: OtaVersionTuple, b: OtaVersionTuple): -1 | 0 | 1 {
  for (let i = 0; i < 8; ++i) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  return 0;
}

/**
 * Dual-key comparator aligned with build_sota_package.py:1464-1474:
 *   - When both version_code values are positive:
 *       targetCode < currentCode  => -1 (downgrade blocked)
 *       targetCode == currentCode => 0 only if 8-tuples are equal (caller decides whether
 *                                    same-version is "up to date" or blocked), else -1 so a
 *                                    higher tuple can never bypass the equal version_code gate
 *       targetCode > currentCode  => -1 if 8-tuple regresses, else +1
 *   - When currentCode > 0 but targetCode <= 0 => -1 (missing/invalid target code).
 *   - Otherwise compares canonical 8-tuple integer keys.
 */
export function compareVersionWithCode(
  targetTuple: OtaVersionTuple,
  targetCode: number,
  currentTuple: OtaVersionTuple,
  currentCode: number
): -1 | 0 | 1 {
  const tCmp = compareVersionTuples(targetTuple, currentTuple);
  if (currentCode > 0) {
    if (targetCode <= 0 || targetCode < currentCode) {
      return -1;
    }
    if (targetCode === currentCode) {
      return tCmp === 0 ? 0 : -1;
    }
    return tCmp < 0 ? -1 : 1;
  }
  return tCmp;
}

export function versionTuplesEqual(a: OtaVersionTuple, b: OtaVersionTuple): boolean {
  return compareVersionTuples(a, b) === 0;
}

export function formatVersionTuple(tup: OtaVersionTuple, fourSeg: boolean = true): string {
  if (!validateVersionTuple(tup)) return "未知版本";
  let base = (fourSeg || tup[3] !== 0)
    ? (String(tup[0]) + "." + String(tup[1]) + "." + String(tup[2]) + "." + String(tup[3]))
    : (String(tup[0]) + "." + String(tup[1]) + "." + String(tup[2]));
  if (tup[4] > 0) base += ".sp" + String(tup[4]);
  if (tup[5] > 1) base += ".r" + String(tup[5]);
  if (tup[6] < 3) base += "-" + RANK_TO_CHANNEL[tup[6]] + "." + String(tup[7]);
  return base;
}

/**
 * Compare optional build sequence tags (e.g. b000045 > b000044) strictly as integers.
 * Used only as a tie-breaker or diagnostic helper when callers supply build IDs.
 */
export function parseBuildSequenceNumber(buildId: string): number | null {
  if (typeof buildId !== "string" || buildId.length === 0) return null;
  const m = RX_BUILD_SEQ.exec(buildId);
  if (!m) return null;
  const n = Number(m[1]);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

export function normalizeKeyFp(fp: string): string {
  if (typeof fp !== "string" || !RX_HEX_FP.test(fp)) return "";
  return fp.toUpperCase();
}

export function keyFpEqual(a: string, b: string): boolean {
  const ua = normalizeKeyFp(a);
  const ub = normalizeKeyFp(b);
  if (!ua || !ub) return false;
  if (ua.length === ub.length) return ua === ub;
  const shorter = ua.length < ub.length ? ua : ub;
  const longer = ua.length < ub.length ? ub : ua;
  if (shorter.length < MIN_KEY_FP_LEN || longer.length !== MAX_KEY_FP_LEN) return false;
  return longer.indexOf(shorter) === 0;
}

export function hasControlChars(text: string): boolean {
  for (let i = 0; i < text.length; ++i) {
    const c = text.charCodeAt(i);
    if (c < 0x20 || c === 0x7F) return true;
  }
  return false;
}

export interface LocalPathValidation {
  ok: boolean;
  normalized: string;
  reasonKey: "" | "invalid_path" | "invalid_request";
}

/**
 * Strict local .sota path validation:
 *   - Must be absolute (starts with '/')
 *   - Rejects control chars, CR/LF, NUL, backslashes, shell metacharacters, '..'
 *   - Rejects raw block device paths (/dev/...)
 *   - Must end with lowercase '.sota' and have a non-empty filename stem
 *   - UTF-8 byte length <= 511
 */
export function validateLocalSotaPath(rawPath: string): LocalPathValidation {
  if (typeof rawPath !== "string") {
    return { ok: false, normalized: "", reasonKey: "invalid_path" };
  }
  const trimmed = rawPath.trim();
  if (trimmed.length === 0 || hasControlChars(trimmed)) {
    return { ok: false, normalized: "", reasonKey: "invalid_path" };
  }
  if (utf8ByteLength(trimmed) > MAX_LOCAL_SOTA_PATH_BYTES) {
    return { ok: false, normalized: "", reasonKey: "invalid_path" };
  }
  if (trimmed.charAt(0) !== "/") {
    return { ok: false, normalized: "", reasonKey: "invalid_path" };
  }
  if (trimmed.indexOf("\\") >= 0 || trimmed.indexOf("//") >= 0) {
    return { ok: false, normalized: "", reasonKey: "invalid_path" };
  }
  if (/[`$;|&<>(){}[\]'"]/.test(trimmed)) {
    return { ok: false, normalized: "", reasonKey: "invalid_request" };
  }
  if (trimmed.indexOf("/dev/") === 0 || trimmed === "/dev") {
    return { ok: false, normalized: "", reasonKey: "invalid_path" };
  }
  const segs = trimmed.split("/");
  for (let i = 1; i < segs.length; ++i) {
    const seg = segs[i];
    if (seg.length === 0 || seg === "." || seg === "..") {
      return { ok: false, normalized: "", reasonKey: "invalid_path" };
    }
  }
  const baseName = segs[segs.length - 1];
  if (baseName.length <= 5 || baseName.slice(-5) !== ".sota") {
    return { ok: false, normalized: "", reasonKey: "invalid_path" };
  }
  if (baseName.charAt(0) === ".") {
    return { ok: false, normalized: "", reasonKey: "invalid_path" };
  }
  return { ok: true, normalized: trimmed, reasonKey: "" };
}

export function isSafePackageFilename(filename: string): boolean {
  if (typeof filename !== "string" || filename.length <= 5 || filename.length > 180) return false;
  if (hasControlChars(filename)) return false;
  if (filename.indexOf("/") >= 0 || filename.indexOf("\\") >= 0 || filename.indexOf("..") >= 0) return false;
  if (filename.charAt(0) === ".") return false;
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*\.sota$/.test(filename)) return false;
  return true;
}

export function isValidSha256Hex(hex: string): boolean {
  return typeof hex === "string" && /^[0-9a-fA-F]{64}$/.test(hex);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return String(Math.floor(bytes)) + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KiB";
  if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(1) + " MiB";
  return (bytes / (1024 * 1024 * 1024)).toFixed(2) + " GiB";
}
