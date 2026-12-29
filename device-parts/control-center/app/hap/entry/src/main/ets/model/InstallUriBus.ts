/* SPDX-License-Identifier: Apache-2.0
 * InstallUriBus.ts - Per-request isolated installation bus (P1-19).
 * Replaces the single global pendingPkgUri variable so concurrent or rapid-fire
 * package open requests NEVER overwrite an already-open confirmation sheet.
 */
export type InstallRequestStatus = "pending" | "installing" | "completed" | "failed" | "cancelled";
export type InstallExitStatus = "installed" | "cancelled" | "failed";

export interface InstallExitResult {
  resultCode: number;
  status: InstallExitStatus;
  rc: number;
  reason: string;
  requestId: string;
}

export interface InstallFailureInfo {
  reasonCode: string;
  title: string;
  userMessage: string;
  techDetail: string;
}

export interface InstallRequestInput {
  uri: string;
  uris?: string[];
  fileName?: string;
  appName?: string;
  displayName?: string;
  source?: string;
  sourceDisplayName?: string;
  trustedCaller?: boolean;
  appIconBase64?: string;
  fileSizeBytes?: number;
  totalSizeBytes?: number;
  userId?: number;
  isMultiModule?: boolean;
  orderedFiles?: string[];
  sharedHspFirst?: boolean;
  installMode?: string;
  versionName?: string;
  versionCode?: number;
  streamUriConflict?: boolean;
  urisOverflow?: boolean;
  orderedFilesOverflow?: boolean;
}

export interface InstallRequestRecord {
  requestId: string;
  uri: string;
  uris: string[];
  abilityInstanceId: string;
  fileName: string;
  appName: string;
  displayName: string;
  source: string;
  sourceDisplayName: string;
  appIconBase64: string;
  fileSizeBytes: number;
  userId: number;
  isMultiModule: boolean;
  orderedFiles: string[];
  sharedHspFirst: boolean;
  installMode: string;
  versionName: string;
  versionCode: number;
  streamUriConflict: boolean;
  urisOverflow: boolean;
  orderedFilesOverflow: boolean;
  createdAtMs: number;
  status: InstallRequestStatus;
  claimed: boolean;
  detachedForRecreate: boolean;
  handoverGen: number;
  submitted: boolean;
  exitCode: number;
  exitReason: string;
  resultDispatched: boolean;
}

export interface SanitizeListResult {
  items: string[];
  overflow: boolean;
  hasInvalidEntry: boolean;
}

export const MAX_INSTALL_STAGE_MODULES: number = 64;
const MAX_INSTALL_STAGE_PROBE: number = MAX_INSTALL_STAGE_MODULES + 1;
const MAX_INSTALL_SCAN_ITEMS: number = 256;
export const MAX_APP_NAME_LEN: number = 80;
export const MAX_SOURCE_DISPLAY_NAME_LEN: number = 48;
export const MAX_APP_ICON_DATA_URI_BYTES: number = 192 * 1024;
export const MAX_INSTALL_TECH_DETAIL_LEN: number = 360;

const APP_ICON_DATA_URI_RE = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})$/;
const UUID_ONLY_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX32_ONLY_RE = /^[0-9a-f]{32,}$/i;

const FRIENDLY_SOURCE_NAMES: Record<string, string> = {
  "org.paeoniaos.store": "Paeonia Store",
  "com.huawei.hmos.files": "文件管理",
  "com.huawei.hmos.filemanager": "文件管理",
  "com.ohos.filemanager": "文件管理",
  "com.huawei.hmos.browser": "浏览器",
  "com.ohos.browser": "浏览器",
  "com.huawei.hmos.appmarket": "应用市场",
  "com.huawei.hmsapp.appgallery": "应用市场",
  "com.huawei.hmos.settings": "系统设置",
  "com.ohos.settings": "系统设置",
  "org.paeoniaos.device.services": "系统服务",
  "external_want": "外部应用",
  "legacy_uri_bus": "外部应用",
  "unknown_source": "未知来源",
  "未知来源": "未知来源"
};

/* P1-1: Strict AMS-verified caller allowlist allowed to provide custom sourceDisplayName */
export function isTrustedSourceDisplayCaller(callerBundleName: unknown): boolean {
  if (typeof callerBundleName !== "string") return false;
  const clean = callerBundleName.trim();
  return clean === "org.paeoniaos.store" || clean === "org.paeoniaos.device.services";
}

export function resolvePositiveByteSize(...candidates: unknown[]): number {
  for (let i = 0; i < candidates.length; ++i) {
    const v = candidates[i];
    if (typeof v === "number" && Number.isFinite(v) && v > 0) {
      return Math.floor(v);
    }
  }
  return 0;
}

export interface InstallSubmissionGuardResult {
  ok: boolean;
  record?: InstallRequestRecord;
  reason: string;
}

const MAX_INSTALL_REQUESTS: number = 64;
const requestRegistry: Map<string, InstallRequestRecord> = new Map();
const abilityContextRegistry: Map<string, any> = new Map();
const requestOrder: string[] = [];
const pendingClaimQueue: string[] = [];
let nextReqSeq: number = 0;

export function registerInstallAbilityContext(owner: string, context: any): void {
  const key = String(owner || "").trim();
  if (key.length === 0) return;
  if (context && typeof context === "object") {
    abilityContextRegistry.set(key, context);
  }
}

export function getInstallAbilityContext(owner: string): any {
  const key = String(owner || "").trim();
  if (key.length === 0) return undefined;
  return abilityContextRegistry.get(key);
}

export function unregisterInstallAbilityContext(owner: string): void {
  const key = String(owner || "").trim();
  if (key.length === 0) return;
  abilityContextRegistry.delete(key);
}

function isStrippedControlCode(code: number): boolean {
  if (code < 0x20 || code === 0x7f) return true;
  if (code >= 0x80 && code <= 0x9f) return true;
  if (code >= 0x200b && code <= 0x200f) return true;
  if (code >= 0x202a && code <= 0x202e) return true;
  if (code >= 0x2066 && code <= 0x2069) return true;
  if (code === 0xfeff) return true;
  return false;
}

export function sanitizeDisplayText(raw: unknown, maxLen: number): string {
  if (typeof raw !== "string" || maxLen <= 0) return "";
  let buf = "";
  let prevSpace = false;
  for (let i = 0; i < raw.length; ++i) {
    const code = raw.charCodeAt(i);
    if (isStrippedControlCode(code)) {
      if (code === 0x09 || code === 0x0a || code === 0x0d) {
        if (!prevSpace && buf.length > 0) {
          buf += " ";
          prevSpace = true;
        }
      }
      continue;
    }
    if (code === 0x00b7 || code === 0x30fb || code === 0x20) {
      if (!prevSpace && buf.length > 0) {
        buf += " ";
        prevSpace = true;
      }
      continue;
    }
    buf += raw.charAt(i);
    prevSpace = false;
  }
  const trimmed = buf.trim();
  if (trimmed.length <= maxLen) return trimmed;
  let end = maxLen;
  const lastCode = trimmed.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    end -= 1;
  }
  return trimmed.substring(0, end).trim();
}

function stripPackageExtension(name: string): string {
  const low = name.toLowerCase();
  if (low.endsWith(".hap") || low.endsWith(".hsp") || low.endsWith(".app") || low.endsWith(".apk")) {
    return name.substring(0, name.length - 4);
  }
  return name;
}

export function deriveReadableAppNameFromFileName(fileName: string, isMultiModule: boolean = false): string {
  if (isMultiModule) return "多模块安装包";
  const raw = String(fileName || "").trim();
  if (raw.length === 0 || raw === "未选择文件") return "未选择文件";
  const slash = raw.lastIndexOf("/");
  let base = slash >= 0 && slash + 1 < raw.length ? raw.substring(slash + 1) : raw;
  try {
    base = decodeURIComponent(base);
  } catch (_e) {
  }
  const clean = sanitizeDisplayText(stripPackageExtension(base), MAX_APP_NAME_LEN);
  if (clean.length === 0) return "待安装应用";
  if (UUID_ONLY_RE.test(clean) || HEX32_ONLY_RE.test(clean)) return "待安装应用";
  return clean;
}

export function resolveSourceDisplayName(
  rawSource: unknown,
  rawSourceDisplayName?: unknown,
  allowCustomDisplayName: boolean = false
): string {
  if (allowCustomDisplayName) {
    const explicit = sanitizeDisplayText(rawSourceDisplayName, MAX_SOURCE_DISPLAY_NAME_LEN);
    if (explicit.length > 0) {
      const mappedExplicit = FRIENDLY_SOURCE_NAMES[explicit.toLowerCase()];
      return mappedExplicit ? mappedExplicit : explicit;
    }
  }
  const src = sanitizeDisplayText(rawSource, MAX_SOURCE_DISPLAY_NAME_LEN);
  if (src.length === 0) return "未知来源";
  const mapped = FRIENDLY_SOURCE_NAMES[src.toLowerCase()];
  return mapped ? mapped : src;
}

function base64CharValue(code: number): number {
  if (code >= 0x41 && code <= 0x5a) return code - 0x41;
  if (code >= 0x61 && code <= 0x7a) return code - 0x61 + 26;
  if (code >= 0x30 && code <= 0x39) return code - 0x30 + 52;
  if (code === 0x2b) return 62;
  if (code === 0x2f) return 63;
  return -1;
}

function decodeBase64Prefix(b64: string, maxBytes: number): number[] | undefined {
  const len = b64.length;
  if (len === 0 || (len & 3) !== 0) return undefined;
  let pad = 0;
  if (b64.charCodeAt(len - 1) === 0x3d) pad += 1;
  if (b64.charCodeAt(len - 2) === 0x3d) pad += 1;
  if (pad === 1) {
    const v2 = base64CharValue(b64.charCodeAt(len - 2));
    if (v2 < 0 || (v2 & 0x03) !== 0) return undefined;
  } else if (pad === 2) {
    const v1 = base64CharValue(b64.charCodeAt(len - 3));
    if (v1 < 0 || (v1 & 0x0f) !== 0) return undefined;
  }
  const totalOut = ((len >> 2) * 3) - pad;
  if (totalOut <= 0) return undefined;
  const need = Math.min(totalOut, maxBytes);
  const out: number[] = [];
  for (let i = 0; i < len && out.length < need; i += 4) {
    const c0 = base64CharValue(b64.charCodeAt(i));
    const c1 = base64CharValue(b64.charCodeAt(i + 1));
    const ch2 = b64.charCodeAt(i + 2);
    const ch3 = b64.charCodeAt(i + 3);
    const c2 = ch2 === 0x3d ? 0 : base64CharValue(ch2);
    const c3 = ch3 === 0x3d ? 0 : base64CharValue(ch3);
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) return undefined;
    out.push(((c0 << 2) | (c1 >> 4)) & 0xff);
    if (out.length < need && ch2 !== 0x3d) {
      out.push((((c1 & 0x0f) << 4) | (c2 >> 2)) & 0xff);
    }
    if (out.length < need && ch3 !== 0x3d) {
      out.push((((c2 & 0x03) << 6) | c3) & 0xff);
    }
  }
  return out;
}

export function sanitizeAppIconBase64(raw: unknown): string {
  if (typeof raw !== "string") return "";
  if (raw.length === 0 || raw.length > MAX_APP_ICON_DATA_URI_BYTES) return "";
  const m = APP_ICON_DATA_URI_RE.exec(raw);
  if (!m) return "";
  const fmt = m[1];
  const payload = m[2];
  const hdr = decodeBase64Prefix(payload, 12);
  if (!hdr) return "";
  if (fmt === "png") {
    if (hdr.length < 8) return "";
    return (hdr[0] === 0x89 && hdr[1] === 0x50 && hdr[2] === 0x4e && hdr[3] === 0x47 &&
            hdr[4] === 0x0d && hdr[5] === 0x0a && hdr[6] === 0x1a && hdr[7] === 0x0a)
      ? raw
      : "";
  }
  if (fmt === "jpeg") {
    if (hdr.length < 3) return "";
    return (hdr[0] === 0xff && hdr[1] === 0xd8 && hdr[2] === 0xff) ? raw : "";
  }
  if (fmt === "webp") {
    if (hdr.length < 12) return "";
    return (hdr[0] === 0x52 && hdr[1] === 0x49 && hdr[2] === 0x46 && hdr[3] === 0x46 &&
            hdr[8] === 0x57 && hdr[9] === 0x45 && hdr[10] === 0x42 && hdr[11] === 0x50)
      ? raw
      : "";
  }
  return "";
}

export function formatFileSizeLabel(bytes: number): string {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes <= 0) return "";
  const b = Math.floor(bytes);
  if (b < 1024) return String(b) + " B";
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
  if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + " MB";
  return (b / (1024 * 1024 * 1024)).toFixed(2) + " GB";
}

export function formatInstallMetaLine(
  versionName: string,
  fileSizeBytes: number,
  isMultiModule: boolean,
  moduleCount: number
): string {
  const parts: string[] = [];
  const cleanVer = sanitizeDisplayText(versionName, 48).replace(/^[vV]+/, "").trim();
  if (cleanVer.length > 0) {
    parts.push("v" + cleanVer);
  }
  const sizeLabel = formatFileSizeLabel(fileSizeBytes);
  if (sizeLabel.length > 0) {
    parts.push(sizeLabel);
  }
  if (isMultiModule && Number.isFinite(moduleCount) && moduleCount > 0) {
    parts.push("共 " + String(Math.floor(moduleCount)) + " 个模块");
  }
  return parts.join("  ");
}

function extractDefaultFileName(uri: string): string {
  const s = String(uri || "").trim();
  if (s.length === 0) return "未选择文件";
  const idx = s.lastIndexOf("/");
  return idx >= 0 && idx + 1 < s.length ? s.substring(idx + 1) : s;
}

export function inspectInstallUris(uris: unknown): SanitizeListResult {
  if (!Array.isArray(uris)) {
    return { items: [], overflow: false, hasInvalidEntry: false };
  }
  const out: string[] = [];
  let overflow = uris.length > MAX_INSTALL_SCAN_ITEMS;
  let hasInvalidEntry = false;
  const limit = Math.min(uris.length, MAX_INSTALL_SCAN_ITEMS);
  for (let i = 0; i < limit; ++i) {
    const raw = uris[i];
    if (typeof raw !== "string") {
      hasInvalidEntry = true;
      continue;
    }
    const item = raw.trim();
    if (item.length === 0 || item.length > 2048) {
      hasInvalidEntry = true;
      continue;
    }
    if (item.toLowerCase().indexOf("paeonia-install://") === 0) {
      hasInvalidEntry = true;
      continue;
    }
    if (item.indexOf("..") >= 0 || item.indexOf("\\") >= 0 ||
        item.indexOf("?") >= 0 || item.indexOf("#") >= 0 ||
        item.indexOf("\0") >= 0) {
      hasInvalidEntry = true;
      continue;
    }
    let bad = false;
    for (let j = 0; j < item.length; ++j) {
      const code = item.charCodeAt(j);
      if (code < 0x20 || code === 0x7f) {
        bad = true;
        break;
      }
    }
    if (bad) {
      hasInvalidEntry = true;
      continue;
    }
    if (out.length < MAX_INSTALL_STAGE_PROBE) {
      out.push(item);
    }
    if (out.length > MAX_INSTALL_STAGE_MODULES) {
      overflow = true;
    }
  }
  return { items: out, overflow, hasInvalidEntry };
}

export function sanitizeInstallUris(uris: unknown): string[] {
  return inspectInstallUris(uris).items;
}

export function inspectOrderedFiles(files: unknown): SanitizeListResult {
  if (!Array.isArray(files)) {
    return { items: [], overflow: false, hasInvalidEntry: false };
  }
  const out: string[] = [];
  let overflow = files.length > MAX_INSTALL_SCAN_ITEMS;
  let hasInvalidEntry = false;
  const limit = Math.min(files.length, MAX_INSTALL_SCAN_ITEMS);
  for (let i = 0; i < limit; ++i) {
    const raw = files[i];
    if (typeof raw !== "string") {
      hasInvalidEntry = true;
      continue;
    }
    const item = raw.trim();
    if (item.length === 0 || item.length > 255) {
      hasInvalidEntry = true;
      continue;
    }
    if (item.indexOf("/") >= 0 || item.indexOf("\\") >= 0 || item.indexOf("..") >= 0 ||
        item.indexOf("\0") >= 0 || item === ".") {
      hasInvalidEntry = true;
      continue;
    }
    let bad = false;
    for (let j = 0; j < item.length; ++j) {
      const code = item.charCodeAt(j);
      if (code < 0x20 || code === 0x7f) {
        bad = true;
        break;
      }
    }
    if (bad) {
      hasInvalidEntry = true;
      continue;
    }
    if (out.length < MAX_INSTALL_STAGE_PROBE) {
      out.push(item);
    }
    if (out.length > MAX_INSTALL_STAGE_MODULES) {
      overflow = true;
    }
  }
  return { items: out, overflow, hasInvalidEntry };
}

export function sanitizeOrderedFiles(files: unknown): string[] {
  return inspectOrderedFiles(files).items;
}

function cloneRecord(rec: InstallRequestRecord): InstallRequestRecord {
  return {
    requestId: rec.requestId,
    uri: rec.uri,
    uris: rec.uris.slice(),
    abilityInstanceId: rec.abilityInstanceId,
    fileName: rec.fileName,
    appName: rec.appName,
    displayName: rec.displayName,
    source: rec.source,
    sourceDisplayName: rec.sourceDisplayName,
    appIconBase64: rec.appIconBase64,
    fileSizeBytes: rec.fileSizeBytes,
    userId: rec.userId,
    isMultiModule: rec.isMultiModule,
    orderedFiles: rec.orderedFiles.slice(),
    sharedHspFirst: rec.sharedHspFirst,
    installMode: rec.installMode,
    versionName: rec.versionName,
    versionCode: rec.versionCode,
    streamUriConflict: rec.streamUriConflict,
    urisOverflow: rec.urisOverflow,
    orderedFilesOverflow: rec.orderedFilesOverflow,
    createdAtMs: rec.createdAtMs,
    status: rec.status,
    claimed: rec.claimed,
    detachedForRecreate: rec.detachedForRecreate,
    handoverGen: rec.handoverGen,
    submitted: rec.submitted,
    exitCode: rec.exitCode,
    exitReason: rec.exitReason,
    resultDispatched: rec.resultDispatched
  };
}

function removeFromClaimQueue(reqId: string): void {
  const idx = pendingClaimQueue.indexOf(reqId);
  if (idx >= 0) pendingClaimQueue.splice(idx, 1);
}

function evictOverflowRequests(): void {
  while (requestOrder.length > MAX_INSTALL_REQUESTS) {
    let evictIdx = -1;
    for (let i = 0; i < requestOrder.length; ++i) {
      const r = requestRegistry.get(requestOrder[i]);
      if (!r || r.status === "completed" || r.status === "failed" || r.status === "cancelled") {
        evictIdx = i;
        break;
      }
    }
    if (evictIdx < 0) evictIdx = 0;
    const removed = requestOrder.splice(evictIdx, 1)[0];
    requestRegistry.delete(removed);
    removeFromClaimQueue(removed);
  }
}

export function createInstallRequest(input: InstallRequestInput, abilityInstanceId: string = ""): InstallRequestRecord {
  const uri = String(input && input.uri ? input.uri : "").trim();
  const customName = (input && typeof input.fileName === "string") ? input.fileName.trim() : "";
  const source = (input && typeof input.source === "string" && input.source.trim().length > 0)
    ? input.source.trim()
    : "unknown_source";
  const sizeBytes = resolvePositiveByteSize(
    input ? input.fileSizeBytes : undefined,
    input ? input.totalSizeBytes : undefined
  );
  const userId = (input && typeof input.userId === "number" &&
                  Number.isFinite(input.userId) && input.userId >= 0)
    ? Math.floor(input.userId)
    : 100;
  const orderedInfo = inspectOrderedFiles(input ? input.orderedFiles : undefined);
  const urisInfo = inspectInstallUris(input ? input.uris : undefined);
  const orderedFiles = orderedInfo.items;
  const uris = urisInfo.items;
  const urisOverflow = Boolean(
    (input && input.urisOverflow === true) ||
    urisInfo.overflow ||
    uris.length > MAX_INSTALL_STAGE_MODULES
  );
  const orderedFilesOverflow = Boolean(
    (input && input.orderedFilesOverflow === true) ||
    orderedInfo.overflow ||
    orderedFiles.length > MAX_INSTALL_STAGE_MODULES
  );
  const streamUriConflict = Boolean(input && input.streamUriConflict === true);
  const isMultiModule = Boolean(
    (input && input.isMultiModule === true) || uris.length > 1 || orderedFiles.length > 1
  );
  const sharedHspFirst = Boolean(input && input.sharedHspFirst === true);
  const installMode = (input && typeof input.installMode === "string")
    ? input.installMode.trim()
    : "";
  const versionName = sanitizeDisplayText(input ? input.versionName : "", 48);
  const versionCode = (input && typeof input.versionCode === "number" &&
                       Number.isInteger(input.versionCode) && input.versionCode >= 0)
    ? input.versionCode
    : 0;
  const resolvedFileName = customName.length > 0 ? customName : extractDefaultFileName(uri);
  const cleanDisplayName = (input && typeof input.displayName === "string")
    ? sanitizeDisplayText(input.displayName, MAX_APP_NAME_LEN)
    : "";
  const cleanAppName = (input && typeof input.appName === "string")
    ? sanitizeDisplayText(input.appName, MAX_APP_NAME_LEN)
    : "";
  const explicitAppName = cleanDisplayName.length > 0 ? cleanDisplayName : cleanAppName;
  const resolvedAppName = explicitAppName.length > 0
    ? explicitAppName
    : deriveReadableAppNameFromFileName(resolvedFileName, isMultiModule);
  const allowCustomSourceName = Boolean(input && input.trustedCaller === true);
  const sourceDisplayName = resolveSourceDisplayName(
    source,
    allowCustomSourceName && input ? input.sourceDisplayName : undefined,
    allowCustomSourceName
  );
  const appIconBase64 = sanitizeAppIconBase64(input ? input.appIconBase64 : undefined);

  nextReqSeq += 1;
  const reqId = "pkg-req-" + String(nextReqSeq);
  const rec: InstallRequestRecord = {
    requestId: reqId,
    abilityInstanceId,
    uri,
    uris,
    fileName: resolvedFileName,
    appName: resolvedAppName,
    displayName: resolvedAppName,
    source,
    sourceDisplayName,
    appIconBase64,
    fileSizeBytes: sizeBytes,
    userId,
    isMultiModule,
    orderedFiles,
    sharedHspFirst,
    installMode,
    versionName,
    versionCode,
    streamUriConflict,
    urisOverflow,
    orderedFilesOverflow,
    createdAtMs: Date.now(),
    status: "pending",
    claimed: false,
    detachedForRecreate: false,
    handoverGen: 0,
    submitted: false,
    exitCode: 0,
    exitReason: "",
    resultDispatched: false
  };
  requestRegistry.set(reqId, rec);
  requestOrder.push(reqId);
  pendingClaimQueue.push(reqId);
  evictOverflowRequests();
  return cloneRecord(rec);
}

export function getInstallRequest(requestId: string): InstallRequestRecord | undefined {
  const key = String(requestId || "").trim();
  if (key.length === 0) return undefined;
  const rec = requestRegistry.get(key);
  return rec ? cloneRecord(rec) : undefined;
}

export function revokeUnclaimedRequest(id: string, owner: string): void {
  const rec = requestRegistry.get(id);
  if (rec && owner && rec.abilityInstanceId === owner && !rec.claimed && rec.status === "pending") {
    removeInstallRequest(id);
  }
}

/* P1-19: Cancel/reclaim an ability-owned request on Ability onDestroy or onNewWant.
 * Unclaimed pending requests are removed outright; detached-for-recreate requests (or any
 * uncommitted claimed request during onDestroy) are permanently marked "cancelled". */
export function cancelAbilityRequest(id: string, owner: string, cancelActiveClaimed: boolean): void {
  const rec = requestRegistry.get(id);
  if (!rec || !owner || rec.abilityInstanceId !== owner) return;
  if (rec.submitted || rec.status !== "pending") return;
  if (!rec.claimed) {
    removeInstallRequest(id);
    return;
  }
  if (cancelActiveClaimed || rec.detachedForRecreate) {
    rec.detachedForRecreate = false;
    updateInstallRequestStatus(id, "cancelled");
  }
}

/* P1-19: Detach a claimed (but uncommitted) request for same-Ability window recreation
 * WITHOUT returning it to the global zero-arg FIFO queue and WITHOUT marking cancelled. */
export function releaseClaimedForWindowRecreate(
  requestId: string,
  owner?: string,
  expectedHandoverGen?: number
): boolean {
  const key = String(requestId || "").trim();
  const rec = requestRegistry.get(key);
  if (!rec || rec.submitted || rec.status !== "pending" || !rec.claimed) return false;
  if (owner !== undefined && owner.length > 0 && rec.abilityInstanceId !== owner) return false;
  if (expectedHandoverGen !== undefined && rec.handoverGen !== expectedHandoverGen) return false;
  rec.detachedForRecreate = true;
  removeFromClaimQueue(key);
  return true;
}

/* P1-19: Authorize same-Ability window recreation to hand over a claimed uncommitted request. */
export function prepareClaimedRequestForWindowRecreate(requestId: string, owner: string): boolean {
  const key = String(requestId || "").trim();
  const rec = requestRegistry.get(key);
  if (!rec || !owner || rec.abilityInstanceId !== owner || rec.submitted || rec.status !== "pending") {
    return false;
  }
  if (rec.claimed) {
    rec.detachedForRecreate = true;
    rec.handoverGen += 1;
    removeFromClaimQueue(key);
  }
  return true;
}

/* P1-19: Atomic claim by explicit requestId OR FIFO unclaimed queue fallback.
 * Once claimed by a confirmation sheet, the request CANNOT be claimed by another Ability
 * or zero-arg sheet; only the owning Ability during window recreation may hand it over. */
export function claimPendingRequest(preferredRequestId?: string, owner?: string): InstallRequestRecord | undefined {
  const pref = typeof preferredRequestId === "string" ? preferredRequestId.trim() : "";
  if (preferredRequestId !== undefined || owner !== undefined) {
    const rec = requestRegistry.get(pref);
    if (!rec || (owner !== undefined && rec.abilityInstanceId !== owner) || rec.submitted || rec.status !== "pending") {
      return undefined;
    }
    const canHandover = Boolean(
      rec.claimed &&
      rec.detachedForRecreate &&
      owner !== undefined &&
      owner.length > 0 &&
      rec.abilityInstanceId === owner
    );
    if (rec.claimed && !canHandover) {
      return undefined;
    }
    rec.claimed = true;
    rec.detachedForRecreate = false;
    rec.handoverGen += 1;
    removeFromClaimQueue(pref);
    return cloneRecord(rec);
  }
  while (pendingClaimQueue.length > 0) {
    const nextId = pendingClaimQueue.shift() as string;
    const rec = requestRegistry.get(nextId);
    if (rec && !rec.claimed && !rec.detachedForRecreate && !rec.submitted && rec.status === "pending") {
      rec.claimed = true;
      rec.handoverGen += 1;
      return cloneRecord(rec);
    }
  }
  return undefined;
}

export function claimLatestInstallRequest(): InstallRequestRecord | undefined {
  return claimPendingRequest();
}

/* P1-19: Strict single-submission guard rejecting installing/completed/failed/cancelled duplicates. */
export function beginInstallRequestSubmission(requestId: string): InstallSubmissionGuardResult {
  const key = String(requestId || "").trim();
  if (key.length === 0) {
    return { ok: false, reason: "未检测到有效的绑定安装请求 (Fail-Closed 已拒绝)" };
  }
  const rec = requestRegistry.get(key);
  if (!rec) {
    return { ok: false, reason: "绑定安装请求 " + key + " 不存在或已过期 (Fail-Closed 已拒绝)" };
  }
  if (rec.submitted || rec.status !== "pending") {
    return {
      ok: false,
      record: cloneRecord(rec),
      reason: "请求 " + key + " 当前状态为 " + rec.status + "，禁止重复提交安装 (Fail-Closed 已拒绝)"
    };
  }
  rec.claimed = true;
  rec.detachedForRecreate = false;
  rec.submitted = true;
  rec.status = "installing";
  removeFromClaimQueue(key);
  return { ok: true, record: cloneRecord(rec), reason: "" };
}

export function sanitizeExitReasonCode(raw: unknown): string {
  const s = String(raw === undefined || raw === null ? "" : raw).trim().toUpperCase();
  if (s.length === 0) return "";
  let out = "";
  for (let i = 0; i < s.length && out.length < 48; ++i) {
    const c = s.charCodeAt(i);
    const ok = (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x5f;
    if (ok) {
      out += s.charAt(i);
    }
  }
  return out;
}

const REDACT_PLACEHOLDERS: string[] = ["[路径已隐藏]", "[URI已隐藏]"];

function truncatePreservingPlaceholders(raw: string, maxLen: number): string {
  if (maxLen <= 0) return "";
  const normalized = sanitizeDisplayText(raw, maxLen + 16);
  if (normalized.length <= maxLen) return normalized;
  let end = maxLen;
  if (end > 0) {
    const prev = normalized.charCodeAt(end - 1);
    if (prev >= 0xd800 && prev <= 0xdbff) {
      end -= 1;
    }
  }
  for (let i = 0; i < REDACT_PLACEHOLDERS.length; ++i) {
    const tok = REDACT_PLACEHOLDERS[i];
    const searchFrom = Math.max(0, end - tok.length + 1);
    const idx = normalized.indexOf(tok, searchFrom);
    if (idx >= 0 && idx < end && idx + tok.length > end) {
      end = idx;
    }
  }
  if (end > 0) {
    const prev = normalized.charCodeAt(end - 1);
    if (prev >= 0xd800 && prev <= 0xdbff) {
      end -= 1;
    }
  }
  return normalized.substring(0, end).trim();
}

export function redactInstallTechDetail(raw: unknown): string {
  const s = String(raw === undefined || raw === null ? "" : raw).trim();
  if (s.length === 0) return "";
  const redacted = s
    .replace(/(?:file|content|https?):\/\/[^\s,);"'\]<>]+/gi, "[URI已隐藏]")
    .replace(/(["])\/+[^"\r\n]+?(?=")/g, "$1[路径已隐藏]")
    .replace(/(['])\/+[^'\r\n]+?(?=')/g, "$1[路径已隐藏]")
    .replace(/(^|[\s=:,;("'\[<{])\/+(?:[^\s/,);"'\]<>}]+\/+)*[^\s/,);"'\]<>}]+\/?/g, "$1[路径已隐藏]")
    .replace(/(^|[\s=:,;("'\[<{])\/+(?=$|[,);"'\]<>}])/g, "$1[路径已隐藏]")
    .replace(/(^|[=:,;("'\[<{])\/+(?=\s)/g, "$1[路径已隐藏]")
    .replace(/(^|\s)\/{2,}(?=\s)/g, "$1[路径已隐藏]");
  return truncatePreservingPlaceholders(redacted, MAX_INSTALL_TECH_DETAIL_LEN);
}

const FRIENDLY_CN_FORBIDDEN_RE =
  /INSTALL_ERR|cleaned=|warnings=|CERT_MISSING|CONTAINER_NOT_RUNNING|Fail-Closed|NAPI|SA\s*\d+|ctrl[-_]agent|按需控制代理|按需日志代理|特权安装代理|错误码|code=|\b(?:rc|err|fd|pid|uid|gid|ret|sts)\s*=|\b(?:ENOENT|EACCES|EPERM|EINVAL|ENODEV|EBUSY|ETIMEDOUT|ELOOP|EIO|EMSGSIZE|EFBIG|EEXIST)\b|:\/\/|\//i;

function isFriendlyChineseMessage(raw: string): boolean {
  const s = raw.trim();
  if (s.length === 0 || s.length > 160) return false;
  if (!/[\u4e00-\u9fff]/.test(s)) return false;
  if (FRIENDLY_CN_FORBIDDEN_RE.test(s)) return false;
  if (/[A-Za-z_]{4,}/.test(s)) return false;
  return true;
}

export function classifyInstallFailure(rc: number, rawMsg: unknown): InstallFailureInfo {
  const rawStr = String(rawMsg === undefined || rawMsg === null ? "" : rawMsg);
  const low = rawStr.toLowerCase();
  const normRc = (typeof rc === "number" && Number.isFinite(rc) && rc !== 0)
    ? Math.trunc(rc)
    : -1;
  let reasonCode = "INSTALL_FAILED";
  let title = "安装未完成";
  let userMessage = "安装包未能完成安装，请检查安装包完整性或重试。";
  if (low.indexOf("cert_missing") >= 0) {
    reasonCode = "CERT_MISSING";
    title = "缺少本机签名证书";
    userMessage = "未配置本机应用重签证书，暂无法安装未签名安装包。请先部署本机证书或安装官方签名包。";
  } else if (low.indexOf("cannot anchor install directory walk") >= 0) {
    reasonCode = "ANCHOR_DIR_WALK";
    title = "目录校验受限";
    userMessage = "多模块安装包目录校验受限，安装已中止。";
  } else if (low.indexOf("container_not_running") >= 0 || normRc === -35) {
    reasonCode = "CONTAINER_NOT_RUNNING";
    title = "安卓容器未运行";
    userMessage = "安卓容器未运行，请先开启容器后再试。";
  } else if (isFriendlyChineseMessage(rawStr)) {
    userMessage = sanitizeDisplayText(rawStr, 160);
  }
  const cleanedRaw = redactInstallTechDetail(rawStr);
  const header = "原因: " + reasonCode + "  返回值: " + String(normRc);
  const techDetail = cleanedRaw.length > 0 ? (header + "\n" + cleanedRaw) : header;
  return { reasonCode, title, userMessage, techDetail };
}

export function buildInstallExitResult(
  status: InstallExitStatus,
  rc: number,
  reason: string,
  requestId: string
): InstallExitResult {
  if (status === "installed") {
    return { resultCode: 0, status: "installed", rc: 0, reason: "", requestId };
  }
  if (status === "failed") {
    const safeRc = (typeof rc === "number" && Number.isFinite(rc) && rc !== 0)
      ? Math.trunc(rc)
      : -1;
    const safeReason = sanitizeExitReasonCode(reason) || "INSTALL_FAILED";
    return { resultCode: 2, status: "failed", rc: safeRc, reason: safeReason, requestId };
  }
  return { resultCode: 1, status: "cancelled", rc: -1, reason: "", requestId };
}

export function buildInstallExitResultFromRecord(rec: InstallRequestRecord): InstallExitResult {
  if (rec.status === "completed") {
    return buildInstallExitResult("installed", 0, "", rec.requestId);
  }
  if (rec.status === "failed" || (rec.status === "pending" && rec.exitReason.length > 0)) {
    return buildInstallExitResult("failed", rec.exitCode, rec.exitReason, rec.requestId);
  }
  return buildInstallExitResult("cancelled", -1, "", rec.requestId);
}

export function recordInstallExitMeta(requestId: string, exitCode: number, exitReason: string): boolean {
  const key = String(requestId || "").trim();
  const rec = requestRegistry.get(key);
  if (!rec) return false;
  rec.exitCode = (typeof exitCode === "number" && Number.isFinite(exitCode))
    ? Math.trunc(exitCode)
    : -1;
  rec.exitReason = sanitizeExitReasonCode(exitReason);
  return true;
}

export function markInstallResultDispatched(requestId: string): boolean {
  const key = String(requestId || "").trim();
  const rec = requestRegistry.get(key);
  if (!rec) return true;
  if (rec.resultDispatched) return false;
  rec.resultDispatched = true;
  return true;
}

export function updateInstallRequestStatus(
  requestId: string,
  status: InstallRequestStatus,
  exitCode?: number,
  exitReason?: string
): boolean {
  const key = String(requestId || "").trim();
  const rec = requestRegistry.get(key);
  if (!rec) return false;
  if (status === "cancelled" && rec.status !== "pending") {
    return false;
  }
  rec.status = status;
  if (exitCode !== undefined && Number.isFinite(exitCode)) {
    rec.exitCode = Math.trunc(exitCode);
  }
  if (exitReason !== undefined) {
    rec.exitReason = sanitizeExitReasonCode(exitReason);
  } else if (status === "completed") {
    rec.exitCode = 0;
    rec.exitReason = "";
  }
  if (status !== "pending") {
    rec.detachedForRecreate = false;
    removeFromClaimQueue(key);
  }
  return true;
}

export function removeInstallRequest(requestId: string): void {
  const key = String(requestId || "").trim();
  if (!requestRegistry.delete(key)) return;
  const idx = requestOrder.indexOf(key);
  if (idx >= 0) requestOrder.splice(idx, 1);
  removeFromClaimQueue(key);
}

export function listActiveInstallRequests(): InstallRequestRecord[] {
  const out: InstallRequestRecord[] = [];
  for (let i = 0; i < requestOrder.length; ++i) {
    const rec = requestRegistry.get(requestOrder[i]);
    if (rec) out.push(cloneRecord(rec));
  }
  return out;
}

export function resetInstallRequestsForTest(): void {
  requestRegistry.clear();
  abilityContextRegistry.clear();
  requestOrder.length = 0;
  pendingClaimQueue.length = 0;
}

/* Legacy thin wrappers retained only for external compatibility; new pages MUST bind requestId. */
export function setPendingInstallUri(uri: string): string {
  const clean = String(uri || "").trim();
  if (clean.length === 0) {
    return "";
  }
  return createInstallRequest({ uri: clean, source: "legacy_uri_bus" }).requestId;
}

export function getPendingInstallUri(): string {
  for (let i = 0; i < pendingClaimQueue.length; ++i) {
    const rec = requestRegistry.get(pendingClaimQueue[i]);
    if (rec && !rec.claimed && rec.status === "pending") return rec.uri;
  }
  return "";
}
