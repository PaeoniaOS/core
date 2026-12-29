/* SPDX-License-Identifier: Apache-2.0
 * OtaOnlineClient.ts - Online lightweight manifest JSON client, strict SSRF/redirect
 * firewall, default @ohos:file.fs streaming store with FIPS 180-4 SHA-256, and
 * HTTP Range resumable downloader via requestInStream.
 *
 * Security & correctness invariants:
 *   1. Strict URL validation: rejects embedded user:pass@, shell metacharacters,
 *      control chars, backslashes, non-http(s) schemes, 0.0.0.0/[::], and plaintext
 *      HTTP outside strict RFC1918 / loopback / ULA (full 4-hex first group) /
 *      link-local / .local/.lan/.home.arpa LAN hosts.
 *   2. Public HTTPS manifests strictly forbid downgrade to plaintext HTTP and SSRF
 *      jumps to loopback / link-local / private LAN targets.
 *   3. Manual hop-by-hop redirects (max 3 hops) re-running full URL & transition checks.
 *   4. onHeaders pre-gate + temp staging fallback prevent dirty .part concatenation.
 *      .part.meta is persisted before first byte write so first-run cancels resume cleanly.
 *   5. Hard size caps: 2 MiB manifest JSON, 16 GiB package stream.
 *   6. Dual-key (version_tuple, version_code) comparison matching build_sota_package.py.
 */
import fileIo from "@ohos:file.fs";
import http from "@ohos:net.http";
import type {
  OtaErrorCode,
  OtaFileStore,
  OtaFileWriter,
  OtaHttpRequest,
  OtaHttpResponse,
  OtaHttpTransport,
  OtaOnlineManifest,
  OtaPackageMode,
  OtaVersionTuple
} from "../../types/ota_ipc";
import { getOtaError } from "./OtaErrors";
import type { OtaFriendlyError } from "./OtaErrors";
import {
  ZERO_VERSION_TUPLE,
  cloneVersionTuple,
  compareVersionTuples,
  compareVersionWithCode,
  hasControlChars,
  isSafePackageFilename,
  isValidSha256Hex,
  isZeroVersionTuple,
  keyFpEqual,
  normalizeKeyFp,
  parseVersionTuple,
  utf8ByteLength,
  validateVersionTuple,
  versionTuplesEqual
} from "./OtaVersion";

export const OTA_MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
export const OTA_MAX_PACKAGE_BYTES = 16 * 1024 * 1024 * 1024;
export const OTA_MAX_URL_BYTES = 1024;
export const OTA_MAX_REDIRECTS = 3;
export const OTA_MANIFEST_SCHEMA = "paeoniaos-ota-manifest/v1";
export const OTA_HTTP_TIMEOUT_MS = 15000;
export const OTA_DOWNLOAD_TIMEOUT_MS = 60000;
export const OTA_DEFAULT_DEVICE = "dijun";
const SHA256_STREAM_CHUNK_BYTES = 1024 * 1024;

const RX_SHELL_OR_BAD_URL_CHARS = /[\s\\`$;|&<>(){}"'\[\]^]/;
const RX_SHELL_OR_BAD_IPV6_URL_CHARS = /[\s\\`$;|&<>(){}"'^]/;
const RX_HOSTNAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const RX_CANON_IPV4 = /^(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})$/;
const RX_NUMERIC_LIKE_HOST = /^(?:0x[0-9a-f]+|[0-9]+|[0-9]+\.[0-9]+|[0-9]+\.[0-9]+\.[0-9]+|0[0-9]+(?:\.[0-9]+)*)$/i;
const RX_CONTENT_RANGE = /^bytes\s+(\d+)-(\d+)\/(\d+)$/i;

/* ================= Pure Streaming FIPS 180-4 SHA-256 ================= */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export class StreamingSha256 {
  private readonly h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  private readonly w = new Uint32Array(64);
  private readonly buf = new Uint8Array(64);
  private bufLen = 0;
  private totalBytes = 0;

  private compress(block: Uint8Array, off: number): void {
    const w = this.w;
    for (let i = 0; i < 16; ++i) {
      const j = off + i * 4;
      w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; ++i) {
      const s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = this.h[0];
    let b = this.h[1];
    let c = this.h[2];
    let d = this.h[3];
    let e = this.h[4];
    let f = this.h[5];
    let g = this.h[6];
    let h = this.h[7];
    for (let i = 0; i < 64; ++i) {
      const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ ((~e) & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    this.h[0] = (this.h[0] + a) >>> 0;
    this.h[1] = (this.h[1] + b) >>> 0;
    this.h[2] = (this.h[2] + c) >>> 0;
    this.h[3] = (this.h[3] + d) >>> 0;
    this.h[4] = (this.h[4] + e) >>> 0;
    this.h[5] = (this.h[5] + f) >>> 0;
    this.h[6] = (this.h[6] + g) >>> 0;
    this.h[7] = (this.h[7] + h) >>> 0;
  }

  update(data: Uint8Array, length?: number): void {
    const len = length !== undefined ? Math.min(length, data.byteLength) : data.byteLength;
    let pos = 0;
    this.totalBytes += len;
    if (this.bufLen > 0) {
      const need = 64 - this.bufLen;
      const take = Math.min(need, len);
      this.buf.set(data.subarray(0, take), this.bufLen);
      this.bufLen += take;
      pos += take;
      if (this.bufLen === 64) {
        this.compress(this.buf, 0);
        this.bufLen = 0;
      }
    }
    while (pos + 64 <= len) {
      this.compress(data, pos);
      pos += 64;
    }
    if (pos < len) {
      this.buf.set(data.subarray(pos, len), 0);
      this.bufLen = len - pos;
    }
  }

  digestHex(): string {
    const highBits = Math.floor(this.totalBytes / 0x20000000) >>> 0;
    const lowBits = ((this.totalBytes << 3) >>> 0);
    this.buf[this.bufLen++] = 0x80;
    if (this.bufLen > 56) {
      while (this.bufLen < 64) this.buf[this.bufLen++] = 0;
      this.compress(this.buf, 0);
      this.bufLen = 0;
    }
    while (this.bufLen < 56) this.buf[this.bufLen++] = 0;
    this.buf[56] = (highBits >>> 24) & 0xFF;
    this.buf[57] = (highBits >>> 16) & 0xFF;
    this.buf[58] = (highBits >>> 8) & 0xFF;
    this.buf[59] = highBits & 0xFF;
    this.buf[60] = (lowBits >>> 24) & 0xFF;
    this.buf[61] = (lowBits >>> 16) & 0xFF;
    this.buf[62] = (lowBits >>> 8) & 0xFF;
    this.buf[63] = lowBits & 0xFF;
    this.compress(this.buf, 0);

    let out = "";
    for (let i = 0; i < 8; ++i) {
      out += this.h[i].toString(16).padStart(8, "0");
    }
    return out;
  }
}

/* ================= Default @ohos:file.fs Streaming File Store ================= */
function ensureParentDir(fsMod: any, filePath: string): void {
  const idx = filePath.lastIndexOf("/");
  if (idx <= 0) return;
  const dir = filePath.slice(0, idx);
  try {
    if (typeof fsMod.accessSync === "function" && fsMod.accessSync(dir)) return;
  } catch (_e) {
  }
  try {
    if (typeof fsMod.mkdirSync === "function") {
      fsMod.mkdirSync(dir, true);
    }
  } catch (_eMk) {
  }
}

export class OhosFileStore implements OtaFileStore {
  private getFs(): any {
    const mod: any = fileIo;
    if (!mod || typeof mod.openSync !== "function") {
      throw new Error("io_error");
    }
    return mod;
  }

  async exists(filePath: string): Promise<boolean> {
    try {
      const mod = this.getFs();
      if (typeof mod.accessSync === "function") {
        return Boolean(mod.accessSync(filePath));
      }
      return false;
    } catch (_e) {
      return false;
    }
  }

  async getSize(filePath: string): Promise<number> {
    const mod = this.getFs();
    const st = mod.statSync(filePath);
    return Number(st && st.size !== undefined ? st.size : 0);
  }

  async readText(filePath: string): Promise<string | null> {
    try {
      const mod = this.getFs();
      if (typeof mod.readTextSync === "function") {
        return String(mod.readTextSync(filePath));
      }
      const sz = await this.getSize(filePath);
      if (sz <= 0 || sz > 65536) return null;
      const mode = mod.OpenMode && typeof mod.OpenMode.READ_ONLY === "number" ? mod.OpenMode.READ_ONLY : 0;
      const f = mod.openSync(filePath, mode);
      try {
        const ab = new ArrayBuffer(sz);
        const n = Number(mod.readSync(f.fd, ab, { offset: 0, length: sz }));
        const u8 = new Uint8Array(ab, 0, Math.max(0, n));
        let s = "";
        for (let i = 0; i < u8.length; ++i) s += String.fromCharCode(u8[i]);
        return s;
      } finally {
        try { mod.closeSync(f); } catch (_eC) {}
      }
    } catch (_e) {
      return null;
    }
  }

  async writeText(filePath: string, content: string): Promise<void> {
    const mod = this.getFs();
    ensureParentDir(mod, filePath);
    const om = mod.OpenMode || {};
    const flags = (om.READ_WRITE ?? 2) | (om.CREATE ?? 0x40) | (om.TRUNC ?? 0x200);
    const f = mod.openSync(filePath, flags);
    try {
      mod.writeSync(f.fd, String(content));
      if (typeof mod.fsyncSync === "function") {
        try { mod.fsyncSync(f.fd); } catch (_eSync) {}
      }
    } finally {
      try { mod.closeSync(f); } catch (_eC) {}
    }
  }

  async openWrite(filePath: string, append: boolean): Promise<OtaFileWriter> {
    const mod = this.getFs();
    ensureParentDir(mod, filePath);
    const om = mod.OpenMode || {};
    const flags = (om.READ_WRITE ?? 2) | (om.CREATE ?? 0x40) | (append ? (om.APPEND ?? 0x400) : (om.TRUNC ?? 0x200));
    const f = mod.openSync(filePath, flags);
    let closed = false;
    return {
      async write(chunk: Uint8Array): Promise<void> {
        if (closed) throw new Error("io_error");
        const ab = chunk.buffer.slice(chunk.byteOffset, chunk.byteOffset + chunk.byteLength);
        const written = Number(mod.writeSync(f.fd, ab));
        if (written !== chunk.byteLength) throw new Error("io_error");
      },
      async close(): Promise<void> {
        if (closed) return;
        closed = true;
        try {
          if (typeof mod.fsyncSync === "function") {
            try { mod.fsyncSync(f.fd); } catch (_eSync) {}
          }
        } finally {
          mod.closeSync(f);
        }
      },
      async abort(): Promise<void> {
        if (closed) return;
        closed = true;
        try { mod.closeSync(f); } catch (_eC) {}
      }
    };
  }

  async rename(srcPath: string, dstPath: string): Promise<void> {
    const mod = this.getFs();
    ensureParentDir(mod, dstPath);
    mod.renameSync(srcPath, dstPath);
  }

  async remove(filePath: string): Promise<void> {
    try {
      const mod = this.getFs();
      mod.unlinkSync(filePath);
    } catch (_e) {
    }
  }

  async sha256File(filePath: string): Promise<string> {
    const mod = this.getFs();
    const om = mod.OpenMode || {};
    const f = mod.openSync(filePath, om.READ_ONLY ?? 0);
    const hasher = new StreamingSha256();
    const ab = new ArrayBuffer(SHA256_STREAM_CHUNK_BYTES);
    const view = new Uint8Array(ab);
    try {
      let off = 0;
      while (true) {
        const n = Number(mod.readSync(f.fd, ab, { offset: off, length: SHA256_STREAM_CHUNK_BYTES }));
        if (!Number.isFinite(n) || n <= 0) break;
        hasher.update(view, n);
        off += n;
      }
      return hasher.digestHex();
    } finally {
      try { mod.closeSync(f); } catch (_eC) {}
    }
  }
}

/* ================= Strict URL, IPv6, SSRF & Redirect Firewall ================= */
export interface ParsedOtaUrl {
  ok: boolean;
  normalized: string;
  scheme: "http" | "https" | "";
  host: string;
  port: number;
  isPrivateLan: boolean;
  isLoopbackOrLinkLocal: boolean;
  errorCode: OtaErrorCode;
  errorMessage: string;
}

function parseStrictIpv4Octets(host: string): number[] | null {
  if (!RX_CANON_IPV4.test(host)) return null;
  const parts = host.split(".");
  const out: number[] = [];
  for (let i = 0; i < 4; ++i) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out.push(n);
  }
  return out;
}

function isIpv4LoopbackOrLinkLocal(octets: number[]): boolean {
  const a = octets[0];
  const b = octets[1];
  if (a === 0) return true;                             /* 0.0.0.0/8 unspecified */
  if (a === 127) return true;                           /* 127.0.0.0/8 loopback */
  if (a === 169 && b === 254) return true;              /* 169.254.0.0/16 link-local */
  return false;
}

function isStrictIpv4PrivateLan(octets: number[]): boolean {
  const a = octets[0];
  const b = octets[1];
  if (a === 127) return true;
  if (a === 10) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

function expandIpv6ToWords(rawInner: string): number[] | null {
  if (!rawInner || rawInner.length > 45) return null;
  let inner = rawInner.toLowerCase();
  if (inner.indexOf(":::") >= 0) return null;

  /* Support canonical dotted IPv4 tail inside IPv6 (e.g. ::ffff:127.0.0.1) */
  let tailV4: number[] | null = null;
  if (inner.indexOf(".") >= 0) {
    const lastColon = inner.lastIndexOf(":");
    if (lastColon < 0) return null;
    const v4Part = inner.slice(lastColon + 1);
    tailV4 = parseStrictIpv4Octets(v4Part);
    if (!tailV4) return null;
    const hi = ((tailV4[0] << 8) | tailV4[1]).toString(16);
    const lo = ((tailV4[2] << 8) | tailV4[3]).toString(16);
    inner = inner.slice(0, lastColon + 1) + hi + ":" + lo;
  }

  if (!/^[0-9a-f:]+$/.test(inner)) return null;
  const dbl = inner.split("::");
  if (dbl.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (part.length === 0) return [];
    const gs = part.split(":");
    const out: number[] = [];
    for (let i = 0; i < gs.length; ++i) {
      if (gs[i].length === 0 || gs[i].length > 4) return null;
      out.push(parseInt(gs[i], 16));
    }
    return out;
  };

  if (dbl.length === 2) {
    const left = parseGroups(dbl[0]);
    const right = parseGroups(dbl[1]);
    if (!left || !right) return null;
    if (left.length + right.length >= 8) return null;
    const zeros = new Array<number>(8 - left.length - right.length).fill(0);
    return left.concat(zeros, right);
  }
  const full = parseGroups(inner);
  if (!full || full.length !== 8) return null;
  return full;
}

function extractIpv4Mapped(words: number[]): number[] | null {
  if (
    words[0] === 0 && words[1] === 0 && words[2] === 0 &&
    words[3] === 0 && words[4] === 0 && words[5] === 0xFFFF
  ) {
    return [
      (words[6] >>> 8) & 0xFF,
      words[6] & 0xFF,
      (words[7] >>> 8) & 0xFF,
      words[7] & 0xFF
    ];
  }
  return null;
}

function isIpv6LoopbackOrLinkLocal(words: number[]): boolean {
  const mapped = extractIpv4Mapped(words);
  if (mapped) return isIpv4LoopbackOrLinkLocal(mapped);
  const allZeroExceptLast = (
    words[0] === 0 && words[1] === 0 && words[2] === 0 &&
    words[3] === 0 && words[4] === 0 && words[5] === 0 && words[6] === 0
  );
  if (allZeroExceptLast && (words[7] === 0 || words[7] === 1)) return true; /* :: or ::1 */
  if ((words[0] & 0xFFC0) === 0xFE80) return true; /* fe80::/10 link-local */
  return false;
}

/**
 * Strict IPv6 private/ULA/loopback check using expanded 8x16-bit words.
 * Prevents short-group regex bugs such as fc::1 or fd1::1 being misclassified as ULA.
 */
export function isPrivateIpv6Literal(hostNoBrackets: string): boolean {
  const words = expandIpv6ToWords(hostNoBrackets);
  if (!words) return false;
  const mapped = extractIpv4Mapped(words);
  if (mapped) return isStrictIpv4PrivateLan(mapped);
  if (isIpv6LoopbackOrLinkLocal(words)) return true;
  if ((words[0] & 0xFE00) === 0xFC00) return true; /* strict fc00::/7 ULA (fc00..fdff) */
  return false;
}

export function isPrivateLanHost(host: string): boolean {
  const h = String(host || "").toLowerCase();
  if (h === "localhost") return true;
  if (h.charAt(0) === "[" && h.charAt(h.length - 1) === "]") {
    return isPrivateIpv6Literal(h.slice(1, -1));
  }
  const oct = parseStrictIpv4Octets(h);
  if (oct) return isStrictIpv4PrivateLan(oct);
  if (RX_NUMERIC_LIKE_HOST.test(h)) return false;
  if (h.endsWith(".local") || h.endsWith(".lan") || h.endsWith(".home.arpa")) {
    return true;
  }
  return false;
}

export function isLoopbackOrLinkLocalHost(host: string): boolean {
  const h = String(host || "").toLowerCase();
  if (h === "localhost") return true;
  if (h.charAt(0) === "[" && h.charAt(h.length - 1) === "]") {
    const words = expandIpv6ToWords(h.slice(1, -1));
    return words ? isIpv6LoopbackOrLinkLocal(words) : false;
  }
  const oct = parseStrictIpv4Octets(h);
  if (oct) return isIpv4LoopbackOrLinkLocal(oct);
  return false;
}

export function validateOtaUrl(rawUrl: string): ParsedOtaUrl {
  const fail = (msg: string, code: OtaErrorCode = "invalid_request"): ParsedOtaUrl => ({
    ok: false,
    normalized: "",
    scheme: "",
    host: "",
    port: 0,
    isPrivateLan: false,
    isLoopbackOrLinkLocal: false,
    errorCode: code,
    errorMessage: msg
  });

  if (typeof rawUrl !== "string") return fail("empty url");
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || utf8ByteLength(trimmed) > OTA_MAX_URL_BYTES) {
    return fail("url empty or too long");
  }
  if (hasControlChars(trimmed)) {
    return fail("url contains control characters");
  }
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(trimmed);
  if (!schemeMatch) return fail("missing http or https scheme");
  const schemeRaw = schemeMatch[1].toLowerCase();
  if (schemeRaw !== "http" && schemeRaw !== "https") return fail("unsupported url scheme");
  const scheme: "http" | "https" = schemeRaw;

  const rest = trimmed.slice(schemeMatch[0].length);
  let authEnd = rest.length;
  for (const sep of ["/", "?", "#"]) {
    const i = rest.indexOf(sep);
    if (i >= 0 && i < authEnd) authEnd = i;
  }
  const authority = rest.slice(0, authEnd);
  const pathPart = rest.slice(authEnd);

  if (authority.length === 0) return fail("missing host");
  if (authority.indexOf("@") >= 0) return fail("embedded credentials forbidden");
  if (pathPart.indexOf("#") >= 0) return fail("url fragment forbidden");
  if (pathPart.indexOf("..") >= 0) return fail("path traversal forbidden");

  let host = "";
  let port = scheme === "https" ? 443 : 80;
  let isLan = false;
  let isLoopLink = false;

  if (authority.charAt(0) === "[") {
    const rb = authority.indexOf("]");
    if (rb < 2) return fail("malformed ipv6 host");
    const inner = authority.slice(1, rb);
    const words = expandIpv6ToWords(inner);
    if (!words) return fail("invalid ipv6 host");
    /* Reject unspecified [::] */
    if (words.every((w) => w === 0)) return fail("unspecified ipv6 host forbidden");
    host = "[" + inner.toLowerCase() + "]";
    const after = authority.slice(rb + 1);
    if (after.length > 0) {
      if (after.charAt(0) !== ":" || !/^[0-9]+$/.test(after.slice(1))) return fail("invalid port");
      port = Number(after.slice(1));
      if (!Number.isInteger(port) || port < 1 || port > 65535) return fail("port out of range");
    }
    if (RX_SHELL_OR_BAD_IPV6_URL_CHARS.test(pathPart)) return fail("forbidden url chars");
    isLoopLink = isIpv6LoopbackOrLinkLocal(words);
    isLan = isPrivateIpv6Literal(inner);
  } else {
    if (RX_SHELL_OR_BAD_URL_CHARS.test(trimmed)) return fail("forbidden url chars");
    const colon = authority.indexOf(":");
    if (colon >= 0) {
      if (authority.indexOf(":", colon + 1) >= 0) return fail("invalid host colon");
      host = authority.slice(0, colon).toLowerCase();
      const portStr = authority.slice(colon + 1);
      if (!/^[0-9]+$/.test(portStr)) return fail("invalid port");
      port = Number(portStr);
      if (!Number.isInteger(port) || port < 1 || port > 65535) return fail("port out of range");
    } else {
      host = authority.toLowerCase();
    }
    if (host.length === 0 || host.length > 253) return fail("invalid host length");
    const oct = parseStrictIpv4Octets(host);
    if (oct) {
      if (oct[0] === 0) return fail("unspecified ipv4 host forbidden");
      isLoopLink = isIpv4LoopbackOrLinkLocal(oct);
      isLan = isStrictIpv4PrivateLan(oct);
    } else {
      if (RX_NUMERIC_LIKE_HOST.test(host)) return fail("non-canonical numeric host forbidden");
      if (!RX_HOSTNAME.test(host)) return fail("invalid hostname");
      isLoopLink = host === "localhost";
      isLan = isPrivateLanHost(host);
    }
  }

  if (scheme === "http" && !isLan) {
    return fail("https required for non-lan host");
  }

  return {
    ok: true,
    normalized: trimmed,
    scheme,
    host,
    port,
    isPrivateLan: isLan,
    isLoopbackOrLinkLocal: isLoopLink,
    errorCode: "none",
    errorMessage: ""
  };
}

/**
 * Enforce anti-downgrade & anti-SSRF transition checks when following a manifest
 * download_url or an HTTP 3xx Location header.
 */
function checkTargetTransition(source: ParsedOtaUrl, target: ParsedOtaUrl): boolean {
  if (!target.ok) return false;
  /* Strictly forbid HTTPS -> HTTP protocol downgrade (including LAN HTTPS) */
  if (source.scheme === "https" && target.scheme !== "https") {
    return false;
  }
  /* Strictly forbid public source jumping to loopback, link-local, or private LAN */
  if (!source.isPrivateLan && (target.isLoopbackOrLinkLocal || target.isPrivateLan)) {
    return false;
  }
  return true;
}

function resolveRelativeOrAbsoluteUrl(baseUrl: string, rawRef: string): ParsedOtaUrl {
  const baseParsed = validateOtaUrl(baseUrl);
  if (!baseParsed.ok) return baseParsed;
  const candidate = typeof rawRef === "string" ? rawRef.trim() : "";
  if (candidate.length === 0) return validateOtaUrl("");

  let resolved: ParsedOtaUrl;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(candidate)) {
    resolved = validateOtaUrl(candidate);
  } else {
    if (candidate.indexOf("..") >= 0 || candidate.indexOf("\\") >= 0 || hasControlChars(candidate)) {
      return {
        ok: false, normalized: "", scheme: "", host: "", port: 0,
        isPrivateLan: false, isLoopbackOrLinkLocal: false,
        errorCode: "invalid_request", errorMessage: "unsafe relative url"
      };
    }
    if (candidate.charAt(0) === "/") {
      const sm = /^(https?:\/\/[^/]+)/i.exec(baseParsed.normalized);
      if (!sm) return validateOtaUrl("");
      resolved = validateOtaUrl(sm[1] + candidate);
    } else {
      const cleanRel = candidate.indexOf("./") === 0 ? candidate.slice(2) : candidate;
      const qStrip = baseParsed.normalized.split("?")[0];
      const lastSlash = qStrip.lastIndexOf("/");
      if (lastSlash < 0) return validateOtaUrl("");
      resolved = validateOtaUrl(qStrip.slice(0, lastSlash + 1) + cleanRel);
    }
  }

  if (!checkTargetTransition(baseParsed, resolved)) {
    return {
      ok: false, normalized: "", scheme: "", host: "", port: 0,
      isPrivateLan: false, isLoopbackOrLinkLocal: false,
      errorCode: "invalid_request", errorMessage: "forbidden downgrade or ssrf target"
    };
  }
  return resolved;
}

function resolveDownloadUrl(manifestUrl: string, rawDownloadUrl: string, packageFilename: string): ParsedOtaUrl {
  const candidate = typeof rawDownloadUrl === "string" ? rawDownloadUrl.trim() : "";
  return resolveRelativeOrAbsoluteUrl(manifestUrl, candidate.length > 0 ? candidate : packageFilename);
}

/* ================= Manifest Parser ================= */
export interface ParsedManifestResult {
  ok: boolean;
  manifest?: OtaOnlineManifest;
  errorCode: OtaErrorCode;
  error: OtaFriendlyError;
}

export function parseOnlineManifest(
  rawJson: string,
  manifestUrl: string,
  expectedDevice: string = OTA_DEFAULT_DEVICE
): ParsedManifestResult {
  const fail = (code: OtaErrorCode): ParsedManifestResult => ({
    ok: false, errorCode: code, error: getOtaError(code)
  });

  if (typeof rawJson !== "string" || rawJson.length === 0) return fail("invalid_manifest");
  if (utf8ByteLength(rawJson) > OTA_MAX_MANIFEST_BYTES) return fail("invalid_manifest");

  let obj: any = null;
  try {
    obj = JSON.parse(rawJson);
  } catch (_e) {
    return fail("invalid_manifest");
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return fail("invalid_manifest");
  if (obj.schema !== OTA_MANIFEST_SCHEMA) return fail("invalid_manifest");
  if (typeof obj.device !== "string" || obj.device.trim().length === 0) return fail("invalid_manifest");
  if (expectedDevice && obj.device !== expectedDevice) return fail("invalid_manifest");
  if (obj.dsot_version !== 22) return fail("invalid_manifest");

  const pkgModeRaw = obj.package_mode;
  const pkgMode: OtaPackageMode = (
    pkgModeRaw === "samekey_delta" ||
    pkgModeRaw === "crosskey_full5" ||
    pkgModeRaw === "full_generic"
  ) ? pkgModeRaw : "unspecified";
  if (pkgMode === "unspecified") return fail("invalid_manifest");

  if (typeof obj.version !== "string") return fail("invalid_manifest");
  const parsedVer = parseVersionTuple(obj.version);
  if (!parsedVer || !validateVersionTuple(obj.version_tuple)) return fail("invalid_manifest");
  if (!versionTuplesEqual(parsedVer, obj.version_tuple)) return fail("invalid_manifest");

  if (typeof obj.version_code !== "number" || !Number.isInteger(obj.version_code) || obj.version_code <= 0 || obj.version_code > 0xFFFFFFFF) {
    return fail("invalid_manifest");
  }
  if (typeof obj.anti_rollback_seq !== "number" || !Number.isInteger(obj.anti_rollback_seq) || obj.anti_rollback_seq < 0 || obj.anti_rollback_seq > 0xFFFFFFFF) {
    return fail("invalid_manifest");
  }

  let minTuple: OtaVersionTuple = cloneVersionTuple(ZERO_VERSION_TUPLE);
  if (obj.min_version_tuple !== undefined && !isZeroVersionTuple(obj.min_version_tuple)) {
    if (!validateVersionTuple(obj.min_version_tuple)) return fail("invalid_manifest");
    minTuple = cloneVersionTuple(obj.min_version_tuple);
    if (typeof obj.min_version === "string" && obj.min_version.length > 0) {
      const mp = parseVersionTuple(obj.min_version);
      if (!mp || !versionTuplesEqual(mp, minTuple)) return fail("invalid_manifest");
    }
  } else if (typeof obj.min_version === "string" && obj.min_version.length > 0) {
    const mp = parseVersionTuple(obj.min_version);
    if (!mp) return fail("invalid_manifest");
    minTuple = mp;
  }

  const signingFp = normalizeKeyFp(obj.signing_key_fp);
  if (!signingFp) return fail("invalid_manifest");
  let sourceFp = "";
  if (obj.source_key_fp !== undefined && obj.source_key_fp !== "") {
    sourceFp = normalizeKeyFp(obj.source_key_fp);
    if (!sourceFp) return fail("invalid_manifest");
  }

  if (!isSafePackageFilename(obj.package_filename)) return fail("invalid_manifest");
  if (
    typeof obj.package_size_bytes !== "number" ||
    !Number.isSafeInteger(obj.package_size_bytes) ||
    obj.package_size_bytes <= 0 ||
    obj.package_size_bytes > OTA_MAX_PACKAGE_BYTES
  ) {
    return fail("invalid_manifest");
  }
  if (!isValidSha256Hex(obj.package_sha256)) return fail("invalid_manifest");

  const dlUrlParsed = resolveDownloadUrl(manifestUrl, obj.download_url, obj.package_filename);
  if (!dlUrlParsed.ok) return fail(dlUrlParsed.errorCode);

  const isCrossKey = Boolean(
    obj.is_cross_key ||
    pkgMode === "crosskey_full5" ||
    (sourceFp.length > 0 && !keyFpEqual(sourceFp, signingFp))
  );
  const reqAtomic = Boolean(obj.requires_atomic_multi || isCrossKey);
  if (isCrossKey && !obj.requires_atomic_multi && pkgMode !== "crosskey_full5") {
    return fail("cross_key_missing_atomic");
  }

  return {
    ok: true,
    manifest: {
      schema: OTA_MANIFEST_SCHEMA,
      generated_at_utc: typeof obj.generated_at_utc === "string" ? obj.generated_at_utc : "",
      device: obj.device,
      donor: typeof obj.donor === "string" ? obj.donor : "hmos",
      dsot_version: 22,
      package_mode: pkgMode,
      is_cross_key: isCrossKey,
      requires_atomic_multi: reqAtomic,
      version: obj.version,
      version_tuple: cloneVersionTuple(parsedVer),
      version_code: obj.version_code,
      anti_rollback_seq: obj.anti_rollback_seq,
      min_version: typeof obj.min_version === "string" ? obj.min_version : "",
      min_version_tuple: minTuple,
      min_version_code: (typeof obj.min_version_code === "number" && Number.isInteger(obj.min_version_code) && obj.min_version_code >= 0)
        ? obj.min_version_code
        : 0,
      signing_key_fp: signingFp,
      source_key_fp: sourceFp,
      target_slot: typeof obj.target_slot === "string" ? obj.target_slot : "auto",
      default_chunk_size: (typeof obj.default_chunk_size === "number" && Number.isInteger(obj.default_chunk_size))
        ? obj.default_chunk_size
        : 0,
      package_filename: obj.package_filename,
      download_url: dlUrlParsed.normalized,
      package_size_bytes: obj.package_size_bytes,
      package_sha256: obj.package_sha256.toLowerCase(),
      total_raw_bytes: (typeof obj.total_raw_bytes === "number" && Number.isSafeInteger(obj.total_raw_bytes) && obj.total_raw_bytes >= 0)
        ? obj.total_raw_bytes
        : 0,
      total_comp_bytes: (typeof obj.total_comp_bytes === "number" && Number.isSafeInteger(obj.total_comp_bytes) && obj.total_comp_bytes >= 0)
        ? obj.total_comp_bytes
        : 0,
      targets: Array.isArray(obj.targets) ? obj.targets : [],
      release_notes: typeof obj.release_notes === "string" ? obj.release_notes : ""
    },
    errorCode: "none",
    error: getOtaError("none")
  };
}

/* ================= Streaming @ohos:net.http requestInStream Adapter ================= */
interface PartMeta {
  url: string;
  sha256: string;
  totalSize: number;
  etag: string;
  lastModified: string;
}

function getHeaderCaseInsensitive(headers: Record<string, string>, name: string): string {
  const lower = name.toLowerCase();
  const keys = Object.keys(headers || {});
  for (let i = 0; i < keys.length; ++i) {
    if (keys[i].toLowerCase() === lower) {
      return String(headers[keys[i]] || "").trim();
    }
  }
  return "";
}

function normalizeHeaderMap(raw: any): Record<string, string> {
  const out: Record<string, string> = {};
  if (raw && typeof raw === "object") {
    const ks = Object.keys(raw);
    for (let i = 0; i < ks.length; ++i) {
      out[ks[i].toLowerCase()] = String(raw[ks[i]] ?? "");
    }
  }
  return out;
}

function isRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

function parseContentRange(headerVal: string): { ok: boolean; start: number; end: number; total: number } {
  const m = RX_CONTENT_RANGE.exec(String(headerVal || "").trim());
  if (!m) return { ok: false, start: -1, end: -1, total: -1 };
  const start = Number(m[1]);
  const end = Number(m[2]);
  const total = Number(m[3]);
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || !Number.isSafeInteger(total)) {
    return { ok: false, start: -1, end: -1, total: -1 };
  }
  if (start < 0 || end < start || total <= end) {
    return { ok: false, start: -1, end: -1, total: -1 };
  }
  return { ok: true, start, end, total };
}

function decodeUtf8Chunks(chunks: Uint8Array[], totalBytes: number): string {
  const merged = new Uint8Array(totalBytes);
  let off = 0;
  for (let i = 0; i < chunks.length; ++i) {
    merged.set(chunks[i], off);
    off += chunks[i].byteLength;
  }
  if (typeof TextDecoder === "function") {
    return new TextDecoder("utf-8", { fatal: false }).decode(merged);
  }
  let out = "";
  for (let i = 0; i < merged.length;) {
    const c0 = merged[i++];
    if (c0 < 0x80) {
      out += String.fromCharCode(c0);
    } else if ((c0 & 0xE0) === 0xC0 && i < merged.length) {
      out += String.fromCharCode(((c0 & 0x1F) << 6) | (merged[i++] & 0x3F));
    } else if ((c0 & 0xF0) === 0xE0 && i + 1 < merged.length) {
      out += String.fromCharCode(((c0 & 0x0F) << 12) | ((merged[i++] & 0x3F) << 6) | (merged[i++] & 0x3F));
    } else if ((c0 & 0xF8) === 0xF0 && i + 2 < merged.length) {
      const cp = (((c0 & 0x07) << 18) | ((merged[i++] & 0x3F) << 12) | ((merged[i++] & 0x3F) << 6) | (merged[i++] & 0x3F)) - 0x10000;
      out += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
    }
  }
  return out;
}

export class OhosHttpTransport implements OtaHttpTransport {
  async get(req: OtaHttpRequest): Promise<OtaHttpResponse> {
    if (!http || typeof (http as any).createHttp !== "function") {
      throw new Error("download_failed");
    }
    const client = (http as any).createHttp();
    if (typeof client.requestInStream !== "function") {
      try { if (typeof client.destroy === "function") client.destroy(); } catch (_eD) {}
      throw new Error("download_failed");
    }

    let respHeaders: Record<string, string> = {};
    let rawStatus = 0;
    let redirectStatus = 0;
    let headerSent = false;
    let ignoreBody = false;
    let redirectDetected = false;
    let intentionalStop = false;
    let aborted = false;
    let failCode: OtaErrorCode | null = null;
    const textChunks: Uint8Array[] = [];
    let bodyBytes = 0;
    const manifestCap = req.maxBytes !== undefined
      ? Math.min(req.maxBytes, OTA_MAX_MANIFEST_BYTES)
      : OTA_MAX_MANIFEST_BYTES;
    let bodyCap = req.maxBytes !== undefined
      ? Math.min(req.maxBytes, OTA_MAX_PACKAGE_BYTES)
      : OTA_MAX_PACKAGE_BYTES;

    const kill = (): void => {
      try { if (typeof client.destroy === "function") client.destroy(); } catch (_eK) {}
    };

    try {
      if (typeof client.on === "function") {
        client.on("headersReceive", (hRaw: any) => {
          respHeaders = normalizeHeaderMap(hRaw);
          const parsedStatus = Number(hRaw && (hRaw.statusCode ?? hRaw[":status"] ?? hRaw.responseCode ?? 0));
          if (parsedStatus > 0) {
            rawStatus = parsedStatus;
          }
          if (req.disableRedirects) {
            const loc = getHeaderCaseInsensitive(respHeaders, "location");
            if ((rawStatus > 0 && isRedirectStatus(rawStatus)) || (rawStatus === 0 && loc.length > 0)) {
              redirectStatus = rawStatus > 0 ? rawStatus : 302;
              redirectDetected = true;
              ignoreBody = true;
              intentionalStop = true;
              if (req.onHeaders && !headerSent) {
                headerSent = true;
                req.onHeaders(redirectStatus, respHeaders);
              }
              kill();
              return;
            }
          }
          if (req.onHeaders && !headerSent && rawStatus > 0) {
            headerSent = true;
            if (rawStatus === 206 && req.onData) {
              const cr = parseContentRange(getHeaderCaseInsensitive(respHeaders, "content-range"));
              if (cr.ok) {
                bodyCap = Math.min(bodyCap, cr.end - cr.start + 1);
              }
            }
            const act = req.onHeaders(rawStatus, respHeaders);
            if (act === "ignore_body") {
              ignoreBody = true;
              intentionalStop = true;
              kill();
            } else if (act === "abort") {
              aborted = true;
              failCode = "download_failed";
              kill();
            }
          }
        });
        client.on("dataReceive", (chunkAb: ArrayBuffer) => {
          if (aborted || ignoreBody || redirectDetected) return;
          if (typeof req.shouldCancel === "function" && req.shouldCancel()) {
            aborted = true;
            failCode = "cancelled";
            kill();
            return;
          }
          const chunk = new Uint8Array(chunkAb);
          if (req.onData) {
            /* P0-1: Fail-Closed immediately when streaming response lacks validated statusCode */
            if (!headerSent) {
              aborted = true;
              failCode = "download_failed";
              kill();
              return;
            }
            bodyBytes += chunk.byteLength;
            if (bodyBytes > bodyCap) {
              aborted = true;
              failCode = "checksum_mismatch";
              kill();
              return;
            }
            req.onData(chunk);
          } else {
            bodyBytes += chunk.byteLength;
            if (bodyBytes > manifestCap) {
              aborted = true;
              failCode = "invalid_manifest";
              kill();
              return;
            }
            textChunks.push(chunk.slice());
          }
        });
      }

      let statusRaw: any;
      try {
        statusRaw = await client.requestInStream(req.url, {
          method: "GET",
          header: req.headers,
          readTimeout: req.timeoutMs,
          connectTimeout: Math.min(req.timeoutMs, 10000),
          usingCache: false
        });
      } catch (err) {
        if (redirectDetected) {
          return { status: redirectStatus, headers: respHeaders };
        }
        if (intentionalStop && rawStatus > 0) {
          return { status: rawStatus, headers: respHeaders };
        }
        if (aborted && failCode) {
          throw new Error(failCode);
        }
        throw err;
      }
      if (redirectDetected) {
        return { status: redirectStatus, headers: respHeaders };
      }
      if (intentionalStop && rawStatus > 0) {
        return { status: rawStatus, headers: respHeaders };
      }
      const status = Number(
        typeof statusRaw === "number"
          ? statusRaw
          : (statusRaw && statusRaw.responseCode !== undefined ? statusRaw.responseCode : 0)
      ) || rawStatus;
      if (req.disableRedirects && isRedirectStatus(status)) {
        return { status, headers: respHeaders };
      }
      if (aborted) {
        throw new Error(failCode || (req.onData ? "download_failed" : "invalid_manifest"));
      }
      if (typeof req.shouldCancel === "function" && req.shouldCancel()) {
        throw new Error("cancelled");
      }
      if (req.onHeaders && !headerSent) {
        headerSent = true;
        const act = req.onHeaders(status, respHeaders);
        if (act === "abort") {
          throw new Error("download_failed");
        }
      }
      if (req.onData) {
        return { status, headers: respHeaders };
      }
      return {
        status,
        headers: respHeaders,
        bodyText: decodeUtf8Chunks(textChunks, bodyBytes)
      };
    } finally {
      if (typeof client.off === "function") {
        try { client.off("headersReceive"); } catch (_e1) {}
        try { client.off("dataReceive"); } catch (_e2) {}
      }
      kill();
    }
  }
}

/* ================= Public Interfaces & OtaOnlineClient ================= */
export interface OtaUpdateCheckResult {
  ok: boolean;
  hasUpdate: boolean;
  manifest?: OtaOnlineManifest;
  isCrossKey: boolean;
  resumedBytesHint?: number;
  errorCode: OtaErrorCode;
  error: OtaFriendlyError;
}

export interface OtaDownloadProgress {
  downloadedBytes: number;
  totalBytes: number;
  percent: number;
  resumedFromBytes: number;
  phase: "downloading" | "verifying";
}

export interface OtaDownloadResult {
  ok: boolean;
  localPath: string;
  bytesWritten: number;
  resumedFromBytes: number;
  sha256: string;
  errorCode: OtaErrorCode;
  error: OtaFriendlyError;
}

export interface OtaOnlineClientOptions {
  http?: OtaHttpTransport;
  fileStore?: OtaFileStore;
  device?: string;
}

export class OtaOnlineClient {
  private readonly httpTransport: OtaHttpTransport;
  private readonly fileStore: OtaFileStore;
  private readonly device: string;

  constructor(opts?: OtaOnlineClientOptions) {
    this.httpTransport = opts && opts.http ? opts.http : new OhosHttpTransport();
    this.fileStore = opts && opts.fileStore ? opts.fileStore : new OhosFileStore();
    this.device = opts && opts.device ? opts.device : OTA_DEFAULT_DEVICE;
  }

  private async fetchManifestWithRedirects(
    startUrl: string,
    shouldCancel?: () => boolean
  ): Promise<{ ok: boolean; finalUrl: string; bodyText: string; errorCode: OtaErrorCode }> {
    let curUrl = startUrl;
    for (let hop = 0; hop <= OTA_MAX_REDIRECTS; ++hop) {
      if (typeof shouldCancel === "function" && shouldCancel()) {
        return { ok: false, finalUrl: curUrl, bodyText: "", errorCode: "cancelled" };
      }
      const curParsed = validateOtaUrl(curUrl);
      if (!curParsed.ok) {
        return { ok: false, finalUrl: curUrl, bodyText: "", errorCode: curParsed.errorCode };
      }
      const resp = await this.httpTransport.get({
        url: curParsed.normalized,
        headers: { Accept: "application/json" },
        timeoutMs: OTA_HTTP_TIMEOUT_MS,
        maxBytes: OTA_MAX_MANIFEST_BYTES,
        disableRedirects: true,
        shouldCancel
      });
      if (typeof shouldCancel === "function" && shouldCancel()) {
        return { ok: false, finalUrl: curUrl, bodyText: "", errorCode: "cancelled" };
      }
      if (isRedirectStatus(resp.status)) {
        if (hop >= OTA_MAX_REDIRECTS) {
          return { ok: false, finalUrl: curUrl, bodyText: "", errorCode: "download_failed" };
        }
        const loc = getHeaderCaseInsensitive(resp.headers, "location");
        const nextParsed = resolveRelativeOrAbsoluteUrl(curParsed.normalized, loc);
        if (!nextParsed.ok) {
          return { ok: false, finalUrl: curUrl, bodyText: "", errorCode: nextParsed.errorCode };
        }
        curUrl = nextParsed.normalized;
        continue;
      }
      if (resp.status !== 200) {
        return { ok: false, finalUrl: curUrl, bodyText: "", errorCode: "download_failed" };
      }
      const text = typeof resp.bodyText === "string" ? resp.bodyText : "";
      if (utf8ByteLength(text) > OTA_MAX_MANIFEST_BYTES) {
        return { ok: false, finalUrl: curUrl, bodyText: "", errorCode: "invalid_manifest" };
      }
      return { ok: true, finalUrl: curParsed.normalized, bodyText: text, errorCode: "none" };
    }
    return { ok: false, finalUrl: curUrl, bodyText: "", errorCode: "download_failed" };
  }

  async checkForUpdate(
    manifestUrl: string,
    currentVersionTuple: OtaVersionTuple,
    currentKeyFp: string,
    currentVersionCode: number = 0,
    shouldCancel?: () => boolean
  ): Promise<OtaUpdateCheckResult> {
    const urlCheck = validateOtaUrl(manifestUrl);
    if (!urlCheck.ok) {
      return { ok: false, hasUpdate: false, isCrossKey: false, errorCode: urlCheck.errorCode, error: getOtaError(urlCheck.errorCode) };
    }

    let bodyText = "";
    let effectiveManifestUrl = urlCheck.normalized;
    try {
      const fr = await this.fetchManifestWithRedirects(urlCheck.normalized, shouldCancel);
      if (!fr.ok) {
        return { ok: false, hasUpdate: false, isCrossKey: false, errorCode: fr.errorCode, error: getOtaError(fr.errorCode) };
      }
      bodyText = fr.bodyText;
      effectiveManifestUrl = fr.finalUrl;
    } catch (e: any) {
      const msg = e && e.message === "cancelled"
        ? "cancelled"
        : (e && e.message === "timeout"
          ? "timeout"
          : (e && e.message === "invalid_manifest" ? "invalid_manifest" : "download_failed"));
      return { ok: false, hasUpdate: false, isCrossKey: false, errorCode: msg, error: getOtaError(msg) };
    }

    const parsed = parseOnlineManifest(bodyText, effectiveManifestUrl, this.device);
    if (!parsed.ok || !parsed.manifest) {
      return { ok: false, hasUpdate: false, isCrossKey: false, errorCode: parsed.errorCode, error: parsed.error };
    }
    const mf = parsed.manifest;
    const isCrossKey = Boolean(
      mf.is_cross_key ||
      (currentKeyFp.length > 0 && !keyFpEqual(currentKeyFp, mf.signing_key_fp))
    );

    if (validateVersionTuple(currentVersionTuple) && !isZeroVersionTuple(currentVersionTuple)) {
      const cmp = compareVersionWithCode(mf.version_tuple, mf.version_code, currentVersionTuple, currentVersionCode);
      if (cmp < 0) {
        return { ok: false, hasUpdate: false, manifest: mf, isCrossKey, errorCode: "rollback_blocked", error: getOtaError("rollback_blocked") };
      }
      if (cmp === 0) {
        return { ok: true, hasUpdate: false, manifest: mf, isCrossKey, errorCode: "none", error: getOtaError("none") };
      }
      if (
        mf.min_version_tuple &&
        !isZeroVersionTuple(mf.min_version_tuple) &&
        compareVersionTuples(currentVersionTuple, mf.min_version_tuple) < 0
      ) {
        return { ok: false, hasUpdate: false, manifest: mf, isCrossKey, errorCode: "rollback_blocked", error: getOtaError("rollback_blocked") };
      }
    } else if (currentVersionCode > 0) {
      if (mf.version_code < currentVersionCode) {
        return { ok: false, hasUpdate: false, manifest: mf, isCrossKey, errorCode: "rollback_blocked", error: getOtaError("rollback_blocked") };
      }
      if (mf.version_code === currentVersionCode) {
        return { ok: true, hasUpdate: false, manifest: mf, isCrossKey, errorCode: "none", error: getOtaError("none") };
      }
    }

    if (currentVersionCode > 0 && mf.min_version_code && mf.min_version_code > 0 && currentVersionCode < mf.min_version_code) {
      return { ok: false, hasUpdate: false, manifest: mf, isCrossKey, errorCode: "rollback_blocked", error: getOtaError("rollback_blocked") };
    }

    return { ok: true, hasUpdate: true, manifest: mf, isCrossKey, errorCode: "none", error: getOtaError("none") };
  }

  private async cleanupPartial(partPath: string, metaPath: string): Promise<void> {
    try { await this.fileStore.remove(partPath); } catch (_e1) {}
    try { await this.fileStore.remove(metaPath); } catch (_e2) {}
  }

  private async readPartMeta(metaPath: string): Promise<PartMeta | null> {
    try {
      const txt = await this.fileStore.readText(metaPath);
      if (!txt) return null;
      const j = JSON.parse(txt);
      if (!j || typeof j !== "object") return null;
      if (typeof j.url !== "string" || typeof j.sha256 !== "string" || typeof j.totalSize !== "number") {
        return null;
      }
      return {
        url: j.url,
        sha256: j.sha256.toLowerCase(),
        totalSize: j.totalSize,
        etag: typeof j.etag === "string" ? j.etag : "",
        lastModified: typeof j.lastModified === "string" ? j.lastModified : ""
      };
    } catch (_e) {
      return null;
    }
  }

  async downloadPackage(
    manifest: OtaOnlineManifest,
    destDir: string,
    opts?: {
      onProgress?: (p: OtaDownloadProgress) => void;
      shouldCancel?: () => boolean;
      retriedReset?: boolean;
      redirectDepth?: number;
      overrideUrl?: string;
      initialOriginUrl?: string;
    }
  ): Promise<OtaDownloadResult> {
    const fail = (code: OtaErrorCode, resumedFrom: number = 0): OtaDownloadResult => ({
      ok: false, localPath: "", bytesWritten: 0, resumedFromBytes: resumedFrom, sha256: "", errorCode: code, error: getOtaError(code)
    });

    const originUrl = opts && opts.initialOriginUrl ? opts.initialOriginUrl : manifest.download_url;
    const reqUrl = opts && opts.overrideUrl ? opts.overrideUrl : manifest.download_url;
    const originParsed = validateOtaUrl(originUrl);
    if (!originParsed.ok) return fail(originParsed.errorCode);
    const urlCheck = validateOtaUrl(reqUrl);
    if (!urlCheck.ok || !checkTargetTransition(originParsed, urlCheck)) {
      return fail(urlCheck.ok ? "invalid_request" : urlCheck.errorCode);
    }
    if (!isSafePackageFilename(manifest.package_filename)) return fail("invalid_manifest");
    if (
      !isValidSha256Hex(manifest.package_sha256) ||
      !Number.isSafeInteger(manifest.package_size_bytes) ||
      manifest.package_size_bytes <= 0 ||
      manifest.package_size_bytes > OTA_MAX_PACKAGE_BYTES
    ) {
      return fail("invalid_manifest");
    }

    const cleanDir = destDir.replace(/\/+$/, "");
    const finalPath = cleanDir + "/" + manifest.package_filename;
    const partPath = finalPath + ".part";
    const metaPath = finalPath + ".part.meta";
    const store = this.fileStore;
    const expectedTotal = manifest.package_size_bytes;
    const expectedSha = manifest.package_sha256.toLowerCase();
    const shouldCancel = opts && opts.shouldCancel ? opts.shouldCancel : (() => false);
    const onProgress = opts && opts.onProgress ? opts.onProgress : undefined;
    const redirectDepth = opts && opts.redirectDepth ? opts.redirectDepth : 0;

    /* Check if valid partial file exists for Range resume */
    let resumeOffset = 0;
    let prevMeta: PartMeta | null = null;
    try {
      if (await store.exists(partPath)) {
        const pSize = await store.getSize(partPath);
        const meta = await this.readPartMeta(metaPath);
        if (
          meta &&
          meta.url === originParsed.normalized &&
          meta.sha256 === expectedSha &&
          meta.totalSize === expectedTotal &&
          pSize > 0 &&
          pSize < expectedTotal
        ) {
          resumeOffset = pSize;
          prevMeta = meta;
        } else {
          await this.cleanupPartial(partPath, metaPath);
        }
      }
    } catch (_ePart) {
      await this.cleanupPartial(partPath, metaPath);
      resumeOffset = 0;
      prevMeta = null;
    }

    const reqHeaders: Record<string, string> = {};
    if (resumeOffset > 0) {
      reqHeaders.Range = "bytes=" + String(resumeOffset) + "-";
      if (prevMeta && prevMeta.etag.length > 0) {
        reqHeaders["If-Range"] = prevMeta.etag;
      }
    }

    let writer: OtaFileWriter | null = null;
    let writeChain: Promise<void> = Promise.resolve();
    let metaPromise: Promise<void> | null = null;
    let headerDecision: "pending" | "truncate" | "append" | "ignore" | "abort" = "pending";
    let headerStatus = 0;
    let headerMap: Record<string, string> = {};
    let resetNeeded = false;
    let streamError: OtaErrorCode | null = null;
    let writtenTotal = resumeOffset;
    let effectiveResume = resumeOffset;

    const persistMeta = (etag: string, lm: string): Promise<void> => {
      return store.writeText(metaPath, JSON.stringify({
        url: originParsed.normalized,
        sha256: expectedSha,
        totalSize: expectedTotal,
        etag,
        lastModified: lm
      }));
    };

    const decideHeaders = (status: number, headers: Record<string, string>): "proceed" | "abort" | "ignore_body" => {
      headerStatus = status;
      headerMap = headers;
      if (isRedirectStatus(status)) {
        headerDecision = "ignore";
        return "ignore_body";
      }
      if (status === 416 && resumeOffset > 0) {
        headerDecision = "ignore";
        resetNeeded = true;
        return "ignore_body";
      }
      if (status !== 200 && status !== 206) {
        headerDecision = "abort";
        streamError = "download_failed";
        return "abort";
      }
      const respEtag = getHeaderCaseInsensitive(headers, "etag");
      const respLm = getHeaderCaseInsensitive(headers, "last-modified");

      if (status === 206) {
        if (resumeOffset <= 0) {
          headerDecision = "abort";
          resetNeeded = true;
          streamError = "download_failed";
          return "abort";
        }
        const cr = parseContentRange(getHeaderCaseInsensitive(headers, "content-range"));
        if (!cr.ok || cr.start !== resumeOffset || cr.total !== expectedTotal) {
          headerDecision = "abort";
          resetNeeded = true;
          streamError = "checksum_mismatch";
          return "abort";
        }
        if (prevMeta && prevMeta.etag.length > 0 && respEtag !== prevMeta.etag) {
          headerDecision = "abort";
          resetNeeded = true;
          streamError = "checksum_mismatch";
          return "abort";
        }
        if (prevMeta && prevMeta.etag.length === 0 && prevMeta.lastModified.length > 0 && respLm !== prevMeta.lastModified) {
          headerDecision = "abort";
          resetNeeded = true;
          streamError = "checksum_mismatch";
          return "abort";
        }
        headerDecision = "append";
        effectiveResume = resumeOffset;
        writtenTotal = resumeOffset;
        return "proceed";
      }

      /* status === 200: P1-2 ALWAYS delete/truncate stale .part BEFORE persisting new .part.meta */
      headerDecision = "truncate";
      effectiveResume = 0;
      writtenTotal = 0;
      metaPromise = (async () => {
        await this.cleanupPartial(partPath, metaPath);
        await persistMeta(respEtag, respLm);
      })();
      return "proceed";
    };

    const ensureWriter = async (append: boolean): Promise<OtaFileWriter> => {
      if (!writer) {
        writer = await store.openWrite(partPath, append);
      }
      return writer;
    };

    try {
      const resp = await this.httpTransport.get({
        url: urlCheck.normalized,
        headers: reqHeaders,
        timeoutMs: OTA_DOWNLOAD_TIMEOUT_MS,
        maxBytes: expectedTotal,
        disableRedirects: true,
        shouldCancel,
        onHeaders: decideHeaders,
        onData: (chunk: Uint8Array) => {
          if (streamError || headerDecision === "abort" || headerDecision === "ignore" || !chunk || chunk.byteLength === 0) {
            return;
          }
          if (shouldCancel()) {
            streamError = "cancelled";
            return;
          }
          const copy = chunk.slice();
          if (headerDecision === "pending") {
            /* P0-1: Never buffer unvalidated streaming body in RAM; Fail-Closed immediately */
            streamError = "download_failed";
            headerDecision = "abort";
            return;
          }
          const appendMode = headerDecision === "append";
          writeChain = writeChain.then(async () => {
            if (streamError) return;
            if (metaPromise) {
              await metaPromise;
              metaPromise = null;
            }
            const w = await ensureWriter(appendMode);
            if (writtenTotal + copy.byteLength > expectedTotal || writtenTotal + copy.byteLength > OTA_MAX_PACKAGE_BYTES) {
              streamError = "checksum_mismatch";
              return;
            }
            await w.write(copy);
            writtenTotal += copy.byteLength;
            if (onProgress) {
              onProgress({
                downloadedBytes: writtenTotal,
                totalBytes: expectedTotal,
                percent: Math.min(99, Math.floor((writtenTotal * 100) / expectedTotal)),
                resumedFromBytes: effectiveResume,
                phase: "downloading"
              });
            }
          }).catch(() => {
            streamError = "io_error";
          });
        }
      });

      /* Handle transports that resolved without calling onHeaders beforehand (empty body / redirect / error) */
      if (headerDecision === "pending") {
        decideHeaders(resp.status, resp.headers);
      }
      await writeChain;
      if (metaPromise) {
        await metaPromise;
        metaPromise = null;
      }

      /* Follow safe manual redirects (<= 3 hops) */
      if (isRedirectStatus(headerStatus || resp.status)) {
        if (writer) await writer.abort();
        if (redirectDepth >= OTA_MAX_REDIRECTS) {
          return fail("download_failed", effectiveResume);
        }
        const loc = getHeaderCaseInsensitive(headerMap, "location") || getHeaderCaseInsensitive(resp.headers, "location");
        const nextParsed = resolveRelativeOrAbsoluteUrl(urlCheck.normalized, loc);
        if (!nextParsed.ok || !checkTargetTransition(originParsed, nextParsed)) {
          return fail(nextParsed.ok ? "invalid_request" : nextParsed.errorCode, effectiveResume);
        }
        return await this.downloadPackage(manifest, destDir, {
          onProgress,
          shouldCancel,
          retriedReset: opts ? opts.retriedReset : false,
          redirectDepth: redirectDepth + 1,
          overrideUrl: nextParsed.normalized,
          initialOriginUrl: originParsed.normalized
        });
      }

      /* Retry cleanly from byte 0 on 416 or bad 206 Content-Range / ETag */
      if (resetNeeded) {
        if (writer) await writer.abort();
        await this.cleanupPartial(partPath, metaPath);
        if (!(opts && opts.retriedReset)) {
          return await this.downloadPackage(manifest, destDir, {
            onProgress,
            shouldCancel,
            retriedReset: true,
            redirectDepth,
            overrideUrl: urlCheck.normalized,
            initialOriginUrl: originParsed.normalized
          });
        }
        return fail(headerStatus === 416 ? "download_failed" : "checksum_mismatch", 0);
      }

      if (streamError === "checksum_mismatch" || streamError === "io_error") {
        if (writer) await writer.abort();
        await this.cleanupPartial(partPath, metaPath);
        return fail(streamError, effectiveResume);
      }

      if (streamError === "cancelled" || shouldCancel()) {
        if (writer) await writer.close();
        if (writtenTotal === 0) {
          await this.cleanupPartial(partPath, metaPath);
        }
        return fail("cancelled", effectiveResume);
      }

      if (streamError) {
        if (writer) await writer.abort();
        await this.cleanupPartial(partPath, metaPath);
        return fail(streamError, effectiveResume);
      }

      if (headerDecision === "abort") {
        if (writer) await writer.abort();
        await this.cleanupPartial(partPath, metaPath);
        return fail("download_failed", effectiveResume);
      }

      if (writer) {
        await writer.close();
        writer = null;
      }

      const actualSize = await store.getSize(partPath);
      if (actualSize !== expectedTotal) {
        await this.cleanupPartial(partPath, metaPath);
        return fail("checksum_mismatch", effectiveResume);
      }

      if (onProgress) {
        onProgress({
          downloadedBytes: actualSize,
          totalBytes: expectedTotal,
          percent: 100,
          resumedFromBytes: effectiveResume,
          phase: "verifying"
        });
      }

      const actualSha = (await store.sha256File(partPath)).toLowerCase();
      if (!isValidSha256Hex(actualSha) || actualSha !== expectedSha) {
        await this.cleanupPartial(partPath, metaPath);
        return fail("checksum_mismatch", effectiveResume);
      }

      await store.rename(partPath, finalPath);
      try { await store.remove(metaPath); } catch (_eRmMeta) {}

      return {
        ok: true,
        localPath: finalPath,
        bytesWritten: actualSize,
        resumedFromBytes: effectiveResume,
        sha256: actualSha,
        errorCode: "none",
        error: getOtaError("none")
      };
    } catch (e: any) {
      await writeChain.catch(() => {});
      if (metaPromise) {
        await (metaPromise as Promise<void>).catch(() => {});
      }
      const errMsg = e && typeof e.message === "string" ? e.message : "";
      const headerOk = headerDecision === "truncate" || headerDecision === "append";
      const isChecksumErr = streamError === "checksum_mismatch" || errMsg === "checksum_mismatch";
      if (resetNeeded) {
        if (writer) {
          await (writer as OtaFileWriter).abort().catch(() => {});
        }
        await this.cleanupPartial(partPath, metaPath);
        if (!(opts && opts.retriedReset)) {
          return await this.downloadPackage(manifest, destDir, {
            onProgress,
            shouldCancel,
            retriedReset: true,
            redirectDepth,
            overrideUrl: urlCheck.normalized,
            initialOriginUrl: originParsed.normalized
          });
        }
        return fail("checksum_mismatch", 0);
      }
      if (isChecksumErr) {
        if (writer) {
          await (writer as OtaFileWriter).abort().catch(() => {});
        }
        await this.cleanupPartial(partPath, metaPath);
        return fail("checksum_mismatch", effectiveResume);
      }
      if ((shouldCancel() || errMsg === "cancelled" || streamError === "cancelled") && streamError !== "io_error") {
        if (writer) await (writer as OtaFileWriter).close().catch(() => {});
        if (!headerOk || writtenTotal === 0) {
          await this.cleanupPartial(partPath, metaPath);
        }
        return fail("cancelled", effectiveResume);
      }
      const code: OtaErrorCode = errMsg === "timeout"
        ? "timeout"
        : (streamError === "io_error"
          ? "io_error"
          : (errMsg === "invalid_manifest" ? "invalid_manifest" : "download_failed"));
      /* P0-1: Only preserve .part/.part.meta on clean network interruption after validated 200/206 headers */
      const preserveForResume = Boolean(
        headerOk &&
        streamError === null &&
        (code === "download_failed" || code === "timeout") &&
        writtenTotal > 0
      );
      if (preserveForResume) {
        if (writer) await (writer as OtaFileWriter).close().catch(() => {});
      } else {
        if (writer) await (writer as OtaFileWriter).abort().catch(() => {});
        await this.cleanupPartial(partPath, metaPath);
      }
      return fail(code, effectiveResume);
    }
  }
}
