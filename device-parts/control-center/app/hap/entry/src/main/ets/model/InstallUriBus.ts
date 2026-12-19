/* SPDX-License-Identifier: Apache-2.0
 * InstallUriBus.ts - Per-request isolated installation bus (P1-19).
 * Replaces the single global pendingPkgUri variable so concurrent or rapid-fire
 * package open requests NEVER overwrite an already-open confirmation sheet.
 */
export type InstallRequestStatus = "pending" | "installing" | "completed" | "failed" | "cancelled";

export interface InstallRequestInput {
  uri: string;
  fileName?: string;
  source?: string;
  fileSizeBytes?: number;
  userId?: number;
}

export interface InstallRequestRecord {
  requestId: string;
  uri: string;
  abilityInstanceId: string;
  fileName: string;
  source: string;
  fileSizeBytes: number;
  userId: number;
  createdAtMs: number;
  status: InstallRequestStatus;
  claimed: boolean;
  detachedForRecreate: boolean;
  handoverGen: number;
  submitted: boolean;
}

export interface InstallSubmissionGuardResult {
  ok: boolean;
  record?: InstallRequestRecord;
  reason: string;
}

const MAX_INSTALL_REQUESTS: number = 64;
const requestRegistry: Map<string, InstallRequestRecord> = new Map();
const requestOrder: string[] = [];
const pendingClaimQueue: string[] = [];
let nextReqSeq: number = 0;

function extractDefaultFileName(uri: string): string {
  const s = String(uri || "").trim();
  if (s.length === 0) return "未选择文件";
  const idx = s.lastIndexOf("/");
  return idx >= 0 && idx + 1 < s.length ? s.substring(idx + 1) : s;
}

function cloneRecord(rec: InstallRequestRecord): InstallRequestRecord {
  return {
    requestId: rec.requestId,
    uri: rec.uri,
    abilityInstanceId: rec.abilityInstanceId,
    fileName: rec.fileName,
    source: rec.source,
    fileSizeBytes: rec.fileSizeBytes,
    userId: rec.userId,
    createdAtMs: rec.createdAtMs,
    status: rec.status,
    claimed: rec.claimed,
    detachedForRecreate: rec.detachedForRecreate,
    handoverGen: rec.handoverGen,
    submitted: rec.submitted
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
  const sizeBytes = (input && typeof input.fileSizeBytes === "number" &&
                     Number.isFinite(input.fileSizeBytes) && input.fileSizeBytes >= 0)
    ? Math.floor(input.fileSizeBytes)
    : 0;
  const userId = (input && typeof input.userId === "number" &&
                  Number.isFinite(input.userId) && input.userId >= 0)
    ? Math.floor(input.userId)
    : 100;

  nextReqSeq += 1;
  const reqId = "pkg-req-" + String(nextReqSeq);
  const rec: InstallRequestRecord = {
    requestId: reqId,
    abilityInstanceId,
    uri,
    fileName: customName.length > 0 ? customName : extractDefaultFileName(uri),
    source,
    fileSizeBytes: sizeBytes,
    userId,
    createdAtMs: Date.now(),
    status: "pending",
    claimed: false,
    detachedForRecreate: false,
    handoverGen: 0,
    submitted: false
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

export function updateInstallRequestStatus(requestId: string, status: InstallRequestStatus): boolean {
  const key = String(requestId || "").trim();
  const rec = requestRegistry.get(key);
  if (!rec) return false;
  if (status === "cancelled" && rec.status !== "pending") {
    return false;
  }
  rec.status = status;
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
