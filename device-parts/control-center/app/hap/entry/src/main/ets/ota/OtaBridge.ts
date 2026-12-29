/* SPDX-License-Identifier: Apache-2.0
 * OtaBridge.ts - Byte-level JSON-RPC client for Wave O2-A (dijun_ota_daemon)
 * over /dev/unix/socket/dijun/ota.v1 (single line + trailing LF <= 4096 B total).
 *
 * Strictly enforces:
 *   - 5 commands: get_status, inspect_package, start_update, cancel_update, request_reboot
 *   - 9 states: idle | checking | verifying | flashing_small | flashing_super |
 *               staging_recovery | pending_reboot | failed | cancelled
 *   - 3 modes: none | live_ab | recovery_handoff
 *   - 24 unified error codes translated exclusively through OtaErrors.ts
 *   - Strict UTF-8 Uint8Array encoding/decoding (no String.fromCharCode mojibake)
 *   - Total wire frame including trailing '\n' <= 4096 bytes
 */
import netSocket from "@ohos:net.socket";
import hilog from "@ohos:hilog";
import type {
  OtaCommand,
  OtaErrorCode,
  OtaIpcRequest,
  OtaIpcResponse,
  OtaMode,
  OtaPackageInfo,
  OtaPackageMode,
  OtaSocketTransport,
  OtaState,
  OtaStatusSnapshot,
  OtaVersionTuple
} from "../../types/ota_ipc";
import { getOtaError, normalizeOtaErrorCode } from "./OtaErrors";
import type { OtaFriendlyError } from "./OtaErrors";
import {
  ZERO_VERSION_TUPLE,
  cloneVersionTuple,
  normalizeKeyFp,
  parseVersionTuple,
  validateLocalSotaPath,
  validateVersionTuple
} from "./OtaVersion";

export const OTA_IPC_SOCKET_PATH = "/dev/unix/socket/dijun/ota.v1";
export const OTA_IPC_MAX_LINE_BYTES = 4096;
export const OTA_IPC_MAX_PAYLOAD_BYTES = OTA_IPC_MAX_LINE_BYTES - 1; /* reserves 1 byte for trailing LF */
export const OTA_IPC_DEFAULT_TIMEOUT_MS = 5000;
export const OTA_IPC_INSPECT_TIMEOUT_MS = 30000;

export const OTA_COMMANDS: readonly OtaCommand[] = [
  "get_status",
  "inspect_package",
  "start_update",
  "cancel_update",
  "request_reboot"
] as const;

export const OTA_STATES: readonly OtaState[] = [
  "idle",
  "checking",
  "verifying",
  "flashing_small",
  "flashing_super",
  "staging_recovery",
  "pending_reboot",
  "failed",
  "cancelled"
] as const;

export const OTA_MODES: readonly OtaMode[] = [
  "none",
  "live_ab",
  "recovery_handoff"
] as const;

/* ================= Strict UTF-8 Codecs (TextEncoder/TextDecoder safe fallback) ================= */
export function encodeUtf8(str: string): Uint8Array {
  if (typeof TextEncoder === "function") {
    return new TextEncoder().encode(str);
  }
  const out: number[] = [];
  for (let i = 0; i < str.length; ++i) {
    let cp = str.charCodeAt(i);
    if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < str.length) {
      const lo = str.charCodeAt(i + 1);
      if (lo >= 0xDC00 && lo <= 0xDFFF) {
        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
        i += 1;
      }
    }
    if (cp < 0x80) {
      out.push(cp);
    } else if (cp < 0x800) {
      out.push(0xC0 | (cp >> 6), 0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
      out.push(0xE0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
    } else {
      out.push(
        0xF0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3F),
        0x80 | ((cp >> 6) & 0x3F),
        0x80 | (cp & 0x3F)
      );
    }
  }
  return new Uint8Array(out);
}

export function decodeUtf8Fallback(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if (b0 >= 0xC2 && b0 <= 0xDF) {
      if (i >= bytes.length) throw new Error("io_error");
      const b1 = bytes[i++];
      if ((b1 & 0xC0) !== 0x80) throw new Error("io_error");
      out += String.fromCharCode(((b0 & 0x1F) << 6) | (b1 & 0x3F));
    } else if (b0 >= 0xE0 && b0 <= 0xEF) {
      if (i + 1 >= bytes.length) throw new Error("io_error");
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      if ((b1 & 0xC0) !== 0x80 || (b2 & 0xC0) !== 0x80) throw new Error("io_error");
      const cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F);
      if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) throw new Error("io_error");
      out += String.fromCharCode(cp);
    } else if (b0 >= 0xF0 && b0 <= 0xF4) {
      if (i + 2 >= bytes.length) throw new Error("io_error");
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      const b3 = bytes[i++];
      if ((b1 & 0xC0) !== 0x80 || (b2 & 0xC0) !== 0x80 || (b3 & 0xC0) !== 0x80) throw new Error("io_error");
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F);
      if (cp < 0x10000 || cp > 0x10FFFF) throw new Error("io_error");
      const u = cp - 0x10000;
      out += String.fromCharCode(0xD800 + (u >> 10), 0xDC00 + (u & 0x3FF));
    } else {
      throw new Error("io_error");
    }
  }
  return out;
}

export function decodeUtf8(bytes: Uint8Array): string {
  if (typeof TextDecoder === "function") {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (_e) {
      throw new Error("io_error");
    }
  }
  return decodeUtf8Fallback(bytes);
}

export function isOtaCommand(v: unknown): v is OtaCommand {
  return typeof v === "string" && (OTA_COMMANDS as readonly string[]).indexOf(v) >= 0;
}

export function isOtaState(v: unknown): v is OtaState {
  return typeof v === "string" && (OTA_STATES as readonly string[]).indexOf(v) >= 0;
}

export function isOtaMode(v: unknown): v is OtaMode {
  return typeof v === "string" && (OTA_MODES as readonly string[]).indexOf(v) >= 0;
}

export interface OtaBridgeResult<T> {
  ok: boolean;
  data?: T;
  errorCode: OtaErrorCode;
  error: OtaFriendlyError;
  snapshot?: OtaStatusSnapshot;
}

export interface EncodeLineResult {
  ok: boolean;
  line: string;
  errorCode: OtaErrorCode;
}

/**
 * Encode one JSON-RPC request into a strict single-line frame:
 *   - Rejects raw CR/LF/NUL in id/path before JSON escaping
 *   - Must begin with '{'
 *   - Total UTF-8 wire length INCLUDING trailing '\n' <= 4096 bytes (payload <= 4095 B)
 */
export function encodeOtaRequestLine(req: OtaIpcRequest): EncodeLineResult {
  if (!req || !isOtaCommand(req.cmd)) {
    return { ok: false, line: "", errorCode: "invalid_request" };
  }
  if (typeof req.id === "string" && /[\r\n\0]/.test(req.id)) {
    return { ok: false, line: "", errorCode: "invalid_request" };
  }
  if (typeof req.path === "string" && /[\r\n\0]/.test(req.path)) {
    return { ok: false, line: "", errorCode: "invalid_request" };
  }
  let serialized = "";
  try {
    serialized = JSON.stringify(req);
  } catch (_e) {
    return { ok: false, line: "", errorCode: "invalid_request" };
  }
  if (serialized.length === 0 || serialized.charAt(0) !== "{") {
    return { ok: false, line: "", errorCode: "invalid_request" };
  }
  if (
    serialized.indexOf("\n") >= 0 ||
    serialized.indexOf("\r") >= 0 ||
    serialized.indexOf("\0") >= 0
  ) {
    return { ok: false, line: "", errorCode: "invalid_request" };
  }
  if (encodeUtf8(serialized).byteLength + 1 > OTA_IPC_MAX_LINE_BYTES) {
    return { ok: false, line: "", errorCode: "invalid_request" };
  }
  return { ok: true, line: serialized, errorCode: "none" };
}

export function decodeOtaResponseLine(raw: string): { ok: boolean; reply?: OtaIpcResponse; errorCode: OtaErrorCode } {
  if (typeof raw !== "string") {
    return { ok: false, errorCode: "daemon_offline" };
  }
  if (encodeUtf8(raw).byteLength > OTA_IPC_MAX_LINE_BYTES) {
    return { ok: false, errorCode: "invalid_request" };
  }
  const trimmed = raw.replace(/[\r\n]+$/, "");
  if (trimmed.length === 0 || trimmed.charAt(0) !== "{") {
    return { ok: false, errorCode: "io_error" };
  }
  if (trimmed.indexOf("\n") >= 0 || trimmed.indexOf("\r") >= 0 || trimmed.indexOf("\0") >= 0) {
    return { ok: false, errorCode: "invalid_request" };
  }
  let parsed: any = null;
  try {
    parsed = JSON.parse(trimmed);
  } catch (_e) {
    return { ok: false, errorCode: "io_error" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, errorCode: "io_error" };
  }
  return { ok: true, reply: parsed as OtaIpcResponse, errorCode: "none" };
}

function clampProgress(val: unknown): number {
  const n = Number(val);
  if (!Number.isFinite(n)) return 0;
  if (n < 0) return 0;
  if (n > 100) return 100;
  return Math.round(n);
}

function parseTupleOrFallback(rawTuple: unknown, rawVersion: string): OtaVersionTuple {
  if (validateVersionTuple(rawTuple)) {
    return cloneVersionTuple(rawTuple);
  }
  const parsed = parseVersionTuple(rawVersion);
  return parsed ? parsed : cloneVersionTuple(ZERO_VERSION_TUPLE);
}

function normalizePkgMode(raw: unknown): OtaPackageMode {
  if (raw === "samekey_delta" || raw === "crosskey_full5" || raw === "full_generic") {
    return raw;
  }
  return "unspecified";
}

export function normalizeStatusSnapshot(reply: OtaIpcResponse): OtaStatusSnapshot {
  const state: OtaState = isOtaState(reply.state) ? reply.state : (reply.ok ? "idle" : "failed");
  const mode: OtaMode = isOtaMode(reply.mode) ? reply.mode : "none";
  const errCode: OtaErrorCode = reply.ok && reply.error_code === undefined
    ? "none"
    : normalizeOtaErrorCode(reply.error_code !== undefined ? reply.error_code : (reply.ok ? "none" : "io_error"));
  const curVer = typeof reply.current_version === "string" ? reply.current_version : "";
  const tgtVer = typeof reply.target_version === "string" ? reply.target_version : "";
  const curTup = parseTupleOrFallback(reply.current_version_tuple, curVer);
  const tgtTup = validateVersionTuple(reply.target_version_tuple)
    ? cloneVersionTuple(reply.target_version_tuple)
    : (tgtVer.length > 0 ? (parseVersionTuple(tgtVer) || undefined) : undefined);

  let tempDeciC = 0;
  if (typeof reply.temp_deci_c === "number" && Number.isFinite(reply.temp_deci_c)) {
    tempDeciC = Math.round(reply.temp_deci_c);
  } else if (typeof reply.temp_c === "number" && Number.isFinite(reply.temp_c)) {
    tempDeciC = Math.round(reply.temp_c * 10);
  }
  const batt = (typeof reply.battery_pct === "number" && Number.isFinite(reply.battery_pct))
    ? Math.max(0, Math.min(100, Math.round(reply.battery_pct)))
    : -1;
  const isCrossKey = Boolean(reply.is_cross_key || mode === "recovery_handoff");
  const canReboot = Boolean(state === "pending_reboot" && reply.can_reboot === true);

  return {
    ok: Boolean(reply.ok),
    state,
    mode,
    progress: clampProgress(reply.progress),
    error_code: errCode,
    stage_label: typeof reply.stage_label === "string" ? reply.stage_label : "",
    current_version: curVer,
    current_version_tuple: curTup,
    current_version_code: (typeof reply.current_version_code === "number" && Number.isFinite(reply.current_version_code))
      ? Math.max(0, Math.floor(reply.current_version_code))
      : 0,
    current_key_fp: typeof reply.current_key_fp === "string" ? normalizeKeyFp(reply.current_key_fp) : "",
    active_slot: typeof reply.active_slot === "string" ? reply.active_slot : "",
    target_slot: typeof reply.target_slot === "string" ? reply.target_slot : "",
    target_version: tgtVer,
    target_version_tuple: tgtTup,
    target_key_fp: typeof reply.target_key_fp === "string" ? normalizeKeyFp(reply.target_key_fp) : "",
    is_cross_key: isCrossKey,
    requires_atomic_multi: Boolean(reply.requires_atomic_multi || isCrossKey),
    package_size_bytes: (typeof reply.package_size_bytes === "number" && Number.isFinite(reply.package_size_bytes))
      ? Math.max(0, Math.floor(reply.package_size_bytes))
      : 0,
    bytes_written: (typeof reply.bytes_written === "number" && Number.isFinite(reply.bytes_written))
      ? Math.max(0, Math.floor(reply.bytes_written))
      : 0,
    bytes_total: (typeof reply.bytes_total === "number" && Number.isFinite(reply.bytes_total))
      ? Math.max(0, Math.floor(reply.bytes_total))
      : 0,
    battery_pct: batt,
    temp_deci_c: tempDeciC,
    throttled: Boolean(reply.throttled),
    can_reboot: canReboot
  };
}

function normalizePackageInfo(pkg: Partial<OtaPackageInfo> & Record<string, any>, fallbackPath: string, fallbackMode: OtaMode): OtaPackageInfo | null {
  if (!pkg || typeof pkg !== "object") return null;
  const ver = typeof pkg.version === "string" ? pkg.version : "";
  const vTuple = validateVersionTuple(pkg.version_tuple)
    ? cloneVersionTuple(pkg.version_tuple)
    : parseVersionTuple(ver);
  if (!vTuple) return null;
  const minVer = typeof pkg.min_version === "string" ? pkg.min_version : "";
  const minTuple = validateVersionTuple(pkg.min_version_tuple)
    ? cloneVersionTuple(pkg.min_version_tuple)
    : (minVer.length > 0 ? (parseVersionTuple(minVer) || undefined) : undefined);
  const pkgMode = normalizePkgMode(pkg.package_mode);
  const isCrossKey = Boolean(pkg.is_cross_key || pkgMode === "crosskey_full5");
  const mode: OtaMode = isOtaMode(pkg.mode) && pkg.mode !== "none"
    ? pkg.mode
    : (isCrossKey ? "recovery_handoff" : (fallbackMode !== "none" ? fallbackMode : "live_ab"));
  const targetNames: string[] = [];
  if (Array.isArray(pkg.targets)) {
    for (let i = 0; i < pkg.targets.length; ++i) {
      const item = pkg.targets[i];
      if (typeof item === "string") targetNames.push(item);
      else if (item && typeof item === "object" && typeof item.name === "string") targetNames.push(item.name);
    }
  }
  return {
    path: typeof pkg.path === "string" && pkg.path.length > 0 ? pkg.path : fallbackPath,
    version: ver.length > 0 ? ver : "",
    version_tuple: vTuple,
    version_code: (typeof pkg.version_code === "number" && Number.isFinite(pkg.version_code))
      ? Math.max(0, Math.floor(pkg.version_code))
      : 0,
    anti_rollback_seq: (typeof pkg.anti_rollback_seq === "number" && Number.isFinite(pkg.anti_rollback_seq))
      ? Math.max(0, Math.floor(pkg.anti_rollback_seq))
      : 0,
    min_version: minVer,
    min_version_tuple: minTuple,
    min_version_code: (typeof pkg.min_version_code === "number" && Number.isFinite(pkg.min_version_code))
      ? Math.max(0, Math.floor(pkg.min_version_code))
      : 0,
    package_mode: pkgMode,
    is_cross_key: isCrossKey,
    requires_atomic_multi: Boolean(pkg.requires_atomic_multi || isCrossKey),
    signing_key_fp: typeof pkg.signing_key_fp === "string" ? normalizeKeyFp(pkg.signing_key_fp) : "",
    source_key_fp: typeof pkg.source_key_fp === "string" ? normalizeKeyFp(pkg.source_key_fp) : "",
    target_slot: typeof pkg.target_slot === "string" ? pkg.target_slot : "",
    package_size_bytes: (typeof pkg.package_size_bytes === "number" && Number.isFinite(pkg.package_size_bytes))
      ? Math.max(0, Math.floor(pkg.package_size_bytes))
      : 0,
    total_raw_bytes: (typeof pkg.total_raw_bytes === "number" && Number.isFinite(pkg.total_raw_bytes))
      ? Math.max(0, Math.floor(pkg.total_raw_bytes))
      : 0,
    target_count: (typeof pkg.target_count === "number" && Number.isFinite(pkg.target_count))
      ? Math.max(0, Math.floor(pkg.target_count))
      : targetNames.length,
    mode,
    targets: targetNames
  };
}

/**
 * Default OHOS LocalSocket adapter backed by @ohos:net.socket.
 * Uses strict UTF-8 Uint8Array framing with total wire frame (incl. '\n') <= 4096 B.
 */
export class OhosLocalSocketTransport implements OtaSocketTransport {
  async sendLine(line: string, sockPath: string, timeoutMs: number): Promise<string> {
    if (!netSocket || typeof (netSocket as any).constructLocalSocketInstance !== "function") {
      throw new Error("daemon_offline");
    }
    const frameBytes = encodeUtf8(line + "\n");
    if (frameBytes.byteLength > OTA_IPC_MAX_LINE_BYTES) {
      throw new Error("invalid_request");
    }
    const sendBuf = frameBytes.buffer.slice(frameBytes.byteOffset, frameBytes.byteOffset + frameBytes.byteLength);

    const client = (netSocket as any).constructLocalSocketInstance();
    let settled = false;
    const rxBytes: number[] = [];
    let timer: any = undefined;
    try {
      return await new Promise<string>((resolve, reject) => {
        const finish = (err: Error | null, val?: string): void => {
          if (settled) return;
          settled = true;
          if (timer !== undefined) {
            clearTimeout(timer);
            timer = undefined;
          }
          if (err) reject(err);
          else resolve(val || "");
        };
        timer = setTimeout(() => finish(new Error("timeout")), Math.max(500, timeoutMs));
        if (typeof client.on === "function") {
          client.on("message", (msg: any) => {
            try {
              const rawMsg = msg && msg.message ? msg.message : new ArrayBuffer(0);
              const bytes = rawMsg instanceof Uint8Array ? rawMsg : new Uint8Array(rawMsg);
              for (let i = 0; i < bytes.length; ++i) {
                const b = bytes[i];
                if (b === 0x0A) {
                  if (rxBytes.length + 1 > OTA_IPC_MAX_LINE_BYTES) {
                    finish(new Error("invalid_request"));
                    return;
                  }
                  finish(null, decodeUtf8(new Uint8Array(rxBytes)));
                  return;
                }
                rxBytes.push(b);
                if (rxBytes.length > OTA_IPC_MAX_PAYLOAD_BYTES) {
                  finish(new Error("invalid_request"));
                  return;
                }
              }
            } catch (_e) {
              finish(new Error("io_error"));
            }
          });
          client.on("close", () => {
            if (rxBytes.length > 0) {
              try {
                finish(null, decodeUtf8(new Uint8Array(rxBytes)));
              } catch (_eDec) {
                finish(new Error("io_error"));
              }
            } else {
              finish(new Error("daemon_offline"));
            }
          });
          client.on("error", () => finish(new Error("daemon_offline")));
        }
        Promise.resolve(client.connect({ address: { address: sockPath, family: 1 }, timeout: timeoutMs }))
          .then(() => client.send({ data: sendBuf }))
          .catch(() => finish(new Error("daemon_offline")));
      });
    } finally {
      try {
        if (typeof client.close === "function") {
          await Promise.resolve(client.close());
        }
      } catch (_eClose) {
      }
    }
  }
}

export interface OtaBridgeOptions {
  transport?: OtaSocketTransport;
  sockPath?: string;
}

export class OtaBridge {
  private readonly transport: OtaSocketTransport;
  private readonly sockPath: string;
  private seq = 0;

  constructor(opts?: OtaBridgeOptions) {
    this.transport = opts && opts.transport ? opts.transport : new OhosLocalSocketTransport();
    this.sockPath = opts && opts.sockPath ? opts.sockPath : OTA_IPC_SOCKET_PATH;
  }

  private nextId(): string {
    this.seq += 1;
    return "ui-" + String(this.seq);
  }

  private async call(req: OtaIpcRequest, timeoutMs: number): Promise<OtaBridgeResult<OtaIpcResponse>> {
    const payload: OtaIpcRequest = { id: this.nextId(), ...req };
    const enc = encodeOtaRequestLine(payload);
    if (!enc.ok) {
      return { ok: false, errorCode: enc.errorCode, error: getOtaError(enc.errorCode) };
    }
    let rawReply = "";
    try {
      rawReply = await this.transport.sendLine(enc.line, this.sockPath, timeoutMs);
    } catch (e: any) {
      const code = normalizeOtaErrorCode(e && e.message ? e.message : "daemon_offline");
      const finalCode: OtaErrorCode = code === "none" ? "daemon_offline" : code;
      hilog.warn(0xD150, "OtaBridge", "ota ipc transport unavailable");
      return { ok: false, errorCode: finalCode, error: getOtaError(finalCode) };
    }
    const dec = decodeOtaResponseLine(rawReply);
    if (!dec.ok || !dec.reply) {
      return { ok: false, errorCode: dec.errorCode, error: getOtaError(dec.errorCode) };
    }
    const snapshot = normalizeStatusSnapshot(dec.reply);
    if (!dec.reply.ok) {
      const errCode: OtaErrorCode = snapshot.error_code === "none" ? "io_error" : snapshot.error_code;
      return {
        ok: false,
        data: dec.reply,
        errorCode: errCode,
        error: getOtaError(errCode),
        snapshot
      };
    }
    return {
      ok: true,
      data: dec.reply,
      errorCode: "none",
      error: getOtaError("none"),
      snapshot
    };
  }

  async getStatus(): Promise<OtaBridgeResult<OtaStatusSnapshot>> {
    const r = await this.call({ cmd: "get_status" }, OTA_IPC_DEFAULT_TIMEOUT_MS);
    if (!r.ok || !r.snapshot) {
      return { ok: false, errorCode: r.errorCode, error: r.error, snapshot: r.snapshot };
    }
    return { ok: true, data: r.snapshot, errorCode: "none", error: getOtaError("none"), snapshot: r.snapshot };
  }

  async inspectPackage(pkgPath: string): Promise<OtaBridgeResult<OtaPackageInfo>> {
    const vp = validateLocalSotaPath(pkgPath);
    if (!vp.ok) {
      const code: OtaErrorCode = vp.reasonKey || "invalid_path";
      return { ok: false, errorCode: code, error: getOtaError(code) };
    }
    const r = await this.call({ cmd: "inspect_package", path: vp.normalized }, OTA_IPC_INSPECT_TIMEOUT_MS);
    if (!r.ok || !r.data) {
      return { ok: false, errorCode: r.errorCode, error: r.error, snapshot: r.snapshot };
    }
    const rawPkg: any = r.data.package && typeof r.data.package === "object"
      ? r.data.package
      : r.data;
    const info = normalizePackageInfo(rawPkg, vp.normalized, r.snapshot ? r.snapshot.mode : "none");
    if (!info) {
      return { ok: false, errorCode: "invalid_manifest", error: getOtaError("invalid_manifest"), snapshot: r.snapshot };
    }
    return { ok: true, data: info, errorCode: "none", error: getOtaError("none"), snapshot: r.snapshot };
  }

  async startUpdate(pkgPath: string, allowSameVersion: boolean = false): Promise<OtaBridgeResult<OtaStatusSnapshot>> {
    const vp = validateLocalSotaPath(pkgPath);
    if (!vp.ok) {
      const code: OtaErrorCode = vp.reasonKey || "invalid_path";
      return { ok: false, errorCode: code, error: getOtaError(code) };
    }
    const req: OtaIpcRequest = { cmd: "start_update", path: vp.normalized };
    if (allowSameVersion) {
      req.allow_same_version = true;
    }
    const r = await this.call(req, OTA_IPC_INSPECT_TIMEOUT_MS);
    if (!r.ok || !r.snapshot) {
      return { ok: false, errorCode: r.errorCode, error: r.error, snapshot: r.snapshot };
    }
    return { ok: true, data: r.snapshot, errorCode: "none", error: getOtaError("none"), snapshot: r.snapshot };
  }

  async cancelUpdate(): Promise<OtaBridgeResult<OtaStatusSnapshot>> {
    const r = await this.call({ cmd: "cancel_update" }, OTA_IPC_DEFAULT_TIMEOUT_MS);
    if (!r.ok || !r.snapshot) {
      return { ok: false, errorCode: r.errorCode, error: r.error, snapshot: r.snapshot };
    }
    return { ok: true, data: r.snapshot, errorCode: "none", error: getOtaError("none"), snapshot: r.snapshot };
  }

  async requestReboot(confirm: boolean): Promise<OtaBridgeResult<OtaStatusSnapshot>> {
    if (confirm !== true) {
      return { ok: false, errorCode: "not_ready_for_reboot", error: getOtaError("not_ready_for_reboot") };
    }
    const r = await this.call({ cmd: "request_reboot", confirm: true }, OTA_IPC_DEFAULT_TIMEOUT_MS);
    if (!r.ok || !r.snapshot) {
      return { ok: false, errorCode: r.errorCode, error: r.error, snapshot: r.snapshot };
    }
    return { ok: true, data: r.snapshot, errorCode: "none", error: getOtaError("none"), snapshot: r.snapshot };
  }
}
