/* SPDX-License-Identifier: Apache-2.0
 * LocalBackupController.ts - Pure business-logic controller for
 * LocalBackupUIExtension. Testable directly in Node v26 without ArkUI runtime.
 *
 * R1 P1-2 & P1-3 hardened:
 *   - All async methods wrapped in try/catch/finally with monotonic `opGen`
 *     generation isolation (zero `isBusy` deadlock, zero cancel race).
 *   - validateNasUrl rejects percent-encoding ('%') and invalid multi-colon hosts.
 */
import {
  ERROR_MESSAGES_ZH,
  HARDCODED_DENYLIST_NOTICE_ZH
} from "./LocalBackupTypes";
import type {
  BackupDomainSelection,
  BackupMedium,
  BackupTaskPhase,
  LocalBackupErrorCode,
  LocalBackupNativeAdapter,
  LocalBackupRunResult,
  LocalBackupUiState,
  PassphraseEvaluation,
  RecoveryMetaView,
  SkippedAuditSummary
} from "./LocalBackupTypes";

const EMPTY_SKIPPED: SkippedAuditSummary = {
  blacklistCount: 0,
  symlinkCount: 0,
  specialCount: 0,
  secretJsonCount: 0
};

const EMPTY_RECOVERY: RecoveryMetaView = {
  linked: false,
  format: "paeoniaos-backup-v1",
  partCount: 0,
  partMaskHex: "0x000",
  restoreSafeMaskHex: "0x000",
  totalBytes: 0,
  verified: false,
  checksumsMatched: false,
  persistReadonly: true
};

export function evaluatePassphrase(raw: string): PassphraseEvaluation {
  const pw = typeof raw === "string" ? raw : "";
  const length = pw.length;
  const hasUpper = /[A-Z]/.test(pw);
  const hasLower = /[a-z]/.test(pw);
  const hasDigit = /[0-9]/.test(pw);
  const hasSymbol = /[^A-Za-z0-9]/.test(pw);
  const classes = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);

  if (length === 0) {
    return {
      level: "empty",
      score: 0,
      length,
      hasUpper,
      hasLower,
      hasDigit,
      hasSymbol,
      acceptable: false,
      hintZh: "请输入备份口令（至少 10 位，建议包含大小写字母、数字与符号）"
    };
  }
  if (length < 8) {
    return {
      level: "too_short",
      score: 0,
      length,
      hasUpper,
      hasLower,
      hasDigit,
      hasSymbol,
      acceptable: false,
      hintZh: "口令过短：至少需要 8 位字符"
    };
  }
  if (/^(.)\1+$/.test(pw) || /^(0123456789|12345678|password|qwerty)/i.test(pw)) {
    return {
      level: "weak",
      score: 1,
      length,
      hasUpper,
      hasLower,
      hasDigit,
      hasSymbol,
      acceptable: false,
      hintZh: "口令过于简单，请勿使用连续数字或常见弱口令"
    };
  }

  let score = 1;
  if (length >= 10) score += 1;
  if (length >= 14 && classes >= 3) score += 1;
  if (classes >= 3 && length >= 10) score += 1;
  if (score > 4) score = 4;

  if (score <= 1) {
    return {
      level: "weak",
      score,
      length,
      hasUpper,
      hasLower,
      hasDigit,
      hasSymbol,
      acceptable: false,
      hintZh: "强度较弱：请增加长度至 10 位以上并混合字符类型"
    };
  }
  if (score === 2) {
    return {
      level: "fair",
      score,
      length,
      hasUpper,
      hasLower,
      hasDigit,
      hasSymbol,
      acceptable: true,
      hintZh: "强度中等：可满足加密要求，建议继续增强"
    };
  }
  return {
    level: "strong",
    score,
    length,
    hasUpper,
    hasLower,
    hasDigit,
    hasSymbol,
    acceptable: true,
    hintZh: "强度高：满足 AES-256-GCM + PBKDF2 加密保护要求"
  };
}

function isPrivateLanHost(host: string): boolean {
  const h = host.toLowerCase();
  if (h === "localhost" || h === "::1" || h.endsWith(".local") || h.endsWith(".lan")) {
    return true;
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return false;
  const o = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (o.some((v) => v < 0 || v > 255)) return false;
  if (o[0] === 127 || o[0] === 10) return true;
  if (o[0] === 192 && o[1] === 168) return true;
  if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
  if (o[0] === 169 && o[1] === 254) return true;
  return false;
}

export function validateNasUrl(raw: string): LocalBackupErrorCode {
  const url = String(raw || "").trim();
  if (url.length === 0 || url.length > 380) {
    return "LB_ERR_NAS_URL";
  }
  if (/[;&|`$<>'"\\?#%\s]/.test(url) || url.includes("..") || url.includes("://") === false) {
    return "LB_ERR_NAS_URL";
  }
  const m = /^(smb|webdav|webdavs|http|https):\/\/([^/]+)(\/.*)?$/i.exec(url);
  if (!m) {
    return "LB_ERR_NAS_URL";
  }
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  const remotePath = m[3] || "";
  if (remotePath.includes("//")) {
    return "LB_ERR_NAS_URL";
  }
  if (authority.includes("@")) {
    return "LB_ERR_NAS_CREDS_IN_URL";
  }

  let hostOnly = "";
  if (authority.startsWith("[")) {
    const rb = authority.indexOf("]");
    if (rb <= 1) return "LB_ERR_NAS_URL";
    hostOnly = authority.slice(1, rb);
    if (!hostOnly.includes(":")) return "LB_ERR_NAS_URL";
    const tail = authority.slice(rb + 1);
    if (tail.length > 0) {
      if (!/^:\d{1,5}$/.test(tail)) return "LB_ERR_NAS_URL";
      const port = Number(tail.slice(1));
      if (port <= 0 || port > 65535) return "LB_ERR_NAS_URL";
    }
  } else {
    const colons = (authority.match(/:/g) || []).length;
    if (colons > 1) return "LB_ERR_NAS_URL";
    if (colons === 1) {
      const idx = authority.indexOf(":");
      hostOnly = authority.slice(0, idx);
      const portStr = authority.slice(idx + 1);
      if (!/^\d{1,5}$/.test(portStr)) return "LB_ERR_NAS_URL";
      const port = Number(portStr);
      if (port <= 0 || port > 65535) return "LB_ERR_NAS_URL";
    } else {
      hostOnly = authority;
    }
  }

  if (hostOnly.length === 0) {
    return "LB_ERR_NAS_URL";
  }
  const isTls = scheme === "https" || scheme === "webdavs";
  if (!isTls && !isPrivateLanHost(hostOnly)) {
    return "LB_ERR_NAS_NON_LAN_HTTP";
  }
  return "LB_OK";
}

export function formatSkippedNoticeZh(skipped: SkippedAuditSummary): string {
  const total =
    skipped.blacklistCount +
    skipped.symlinkCount +
    skipped.specialCount +
    skipped.secretJsonCount;
  if (total === 0) {
    return HARDCODED_DENYLIST_NOTICE_ZH;
  }
  return (
    `已按安全红线自动拦截并跳过 ${total} 项敏感或非普通条目` +
    `（机密黑名单 ${skipped.blacklistCount}、符号链接 ${skipped.symlinkCount}、` +
    `特殊文件 ${skipped.specialCount}、含私钥字段配置 ${skipped.secretJsonCount}）。`
  );
}

export function getErrorMessageZh(code: LocalBackupErrorCode): string {
  return ERROR_MESSAGES_ZH[code] || ERROR_MESSAGES_ZH.LB_ERR_UNKNOWN;
}

export class LocalBackupController {
  private state: LocalBackupUiState;
  private adapter: LocalBackupNativeAdapter;
  private opGen = 0;
  private activeOp = false;
  private listeners: ((st: LocalBackupUiState) => void)[] = [];

  constructor(adapter: LocalBackupNativeAdapter) {
    this.adapter = adapter;
    this.state = {
      mode: "idle",
      phase: "idle",
      progressPct: 0,
      medium: "hdc",
      otgPath: "/mnt/otg/PaeoniaBackup",
      nasUrl: "smb://192.168.1.201/Data/backup",
      archivePath: "",
      restoreDir: "",
      domains: {
        appManifest: true,
        userFiles: true,
        sysConfig: true,
        linkRecoveryMeta: true
      },
      passphraseEval: evaluatePassphrase(""),
      errorCode: "LB_OK",
      errorMessageZh: "",
      statusMessageZh: "就绪：请选择备份介质并设置加密口令",
      securityNoticeZh: HARDCODED_DENYLIST_NOTICE_ZH,
      skippedSummary: Object.assign({}, EMPTY_SKIPPED),
      recoveryMeta: Object.assign({}, EMPTY_RECOVERY),
      lastResult: undefined
    };
  }

  getState(): LocalBackupUiState {
    return Object.assign({}, this.state, {
      domains: Object.assign({}, this.state.domains),
      passphraseEval: Object.assign({}, this.state.passphraseEval),
      skippedSummary: Object.assign({}, this.state.skippedSummary),
      recoveryMeta: Object.assign({}, this.state.recoveryMeta)
    });
  }

  subscribe(fn: (st: LocalBackupUiState) => void): () => void {
    this.listeners.push(fn);
    return () => {
      const idx = this.listeners.indexOf(fn);
      if (idx >= 0) this.listeners.splice(idx, 1);
    };
  }

  private emit(): void {
    const snap = this.getState();
    for (let i = 0; i < this.listeners.length; ++i) {
      this.listeners[i](snap);
    }
  }

  isBusy(): boolean {
    return this.activeOp;
  }

  private fail(code: LocalBackupErrorCode): LocalBackupRunResult {
    this.state.phase = "failed";
    this.state.errorCode = code;
    this.state.errorMessageZh = getErrorMessageZh(code);
    this.state.statusMessageZh = this.state.errorMessageZh;
    const res: LocalBackupRunResult = { ok: false, errorCode: code };
    this.state.lastResult = res;
    this.emit();
    return res;
  }

  setMedium(medium: BackupMedium): void {
    if (this.isBusy()) return;
    this.state.medium = medium;
    this.state.errorCode = "LB_OK";
    this.state.errorMessageZh = "";
    this.emit();
  }

  setOtgPath(path: string): void {
    if (this.isBusy()) return;
    this.state.otgPath = String(path || "").trim();
    this.emit();
  }

  setNasUrl(url: string): void {
    if (this.isBusy()) return;
    this.state.nasUrl = String(url || "").trim();
    this.emit();
  }

  setArchivePath(path: string): void {
    if (this.isBusy()) return;
    this.state.archivePath = String(path || "").trim();
    this.emit();
  }

  setRestoreDir(path: string): void {
    if (this.isBusy()) return;
    this.state.restoreDir = String(path || "").trim();
    this.emit();
  }

  setDomains(domains: Partial<BackupDomainSelection>): void {
    if (this.isBusy()) return;
    this.state.domains = Object.assign({}, this.state.domains, domains);
    this.emit();
  }

  updatePassphrasePreview(passphrase: string): PassphraseEvaluation {
    const ev = evaluatePassphrase(passphrase);
    this.state.passphraseEval = ev;
    this.emit();
    return ev;
  }

  requestCancel(): void {
    if (!this.activeOp) return;
    this.opGen += 1;
    this.activeOp = false;
    this.state.phase = "cancelled";
    this.state.statusMessageZh = "已取消操作（未提交的暂存文件将被清理）";
    this.emit();
  }

  resetError(): void {
    if (this.isBusy()) return;
    this.state.phase = "idle";
    this.state.mode = "idle";
    this.state.progressPct = 0;
    this.state.errorCode = "LB_OK";
    this.state.errorMessageZh = "";
    this.state.statusMessageZh = "就绪：请选择备份介质并设置加密口令";
    this.emit();
  }

  async inspectRecoveryBackup(recoveryDir: string): Promise<RecoveryMetaView> {
    if (this.isBusy()) {
      return Object.assign({}, EMPTY_RECOVERY);
    }
    const myGen = ++this.opGen;
    this.activeOp = true;
    try {
      const meta = await this.adapter.inspectRecovery(recoveryDir);
      if (myGen !== this.opGen) {
        return Object.assign({}, EMPTY_RECOVERY);
      }
      this.state.recoveryMeta = Object.assign({}, meta, { persistReadonly: true });
      this.emit();
      return this.state.recoveryMeta;
    } catch (_e) {
      if (myGen === this.opGen) {
        this.state.errorCode = "LB_ERR_RECOVERY_META";
        this.state.errorMessageZh = getErrorMessageZh("LB_ERR_RECOVERY_META");
        this.state.statusMessageZh = this.state.errorMessageZh;
        this.emit();
      }
      return Object.assign({}, EMPTY_RECOVERY);
    } finally {
      if (myGen === this.opGen) {
        this.activeOp = false;
      }
    }
  }

  async startEncryptedBackup(
    passphrase: string,
    confirmPassphrase: string
  ): Promise<LocalBackupRunResult> {
    if (this.isBusy()) {
      return { ok: false, errorCode: "LB_ERR_BUSY" };
    }
    this.state.mode = "backup";
    this.state.phase = "validating";
    this.state.progressPct = 0;
    this.state.errorCode = "LB_OK";
    this.state.errorMessageZh = "";

    const ev = evaluatePassphrase(passphrase);
    this.state.passphraseEval = ev;
    if (ev.length < 8) {
      return this.fail("LB_ERR_BAD_PASSPHRASE");
    }
    if (!ev.acceptable) {
      return this.fail("LB_ERR_WEAK_PASSPHRASE");
    }
    if (passphrase !== confirmPassphrase) {
      return this.fail("LB_ERR_PASSPHRASE_MISMATCH");
    }

    const d = this.state.domains;
    if (!d.appManifest && !d.userFiles && !d.sysConfig && !d.linkRecoveryMeta) {
      return this.fail("LB_ERR_NO_DOMAIN_SELECTED");
    }

    if (this.state.medium === "otg") {
      if (!this.state.otgPath.startsWith("/") || this.state.otgPath.includes("..")) {
        return this.fail("LB_ERR_INVALID_ARG");
      }
    } else if (this.state.medium === "nas") {
      const nasErr = validateNasUrl(this.state.nasUrl);
      if (nasErr !== "LB_OK") {
        return this.fail(nasErr);
      }
    }

    const myGen = ++this.opGen;
    this.activeOp = true;
    this.state.statusMessageZh = "正在派生加密密钥并打包...";
    this.emit();

    try {
      const res = await this.adapter.startBackup(
        {
          medium: this.state.medium,
          otgPath: this.state.otgPath,
          nasUrl: this.state.nasUrl,
          domains: Object.assign({}, d),
          passphrase
        },
        (pct, phase) => {
          if (myGen !== this.opGen || !this.activeOp) return;
          this.state.progressPct = Math.max(0, Math.min(100, pct));
          this.state.phase = phase;
          this.state.statusMessageZh =
            phase === "deriving_key"
              ? "正在执行 PBKDF2-HMAC-SHA256 密钥派生..."
              : phase === "archiving"
                ? `正在加密写入备份容器 (${this.state.progressPct}%)...`
                : phase === "committing"
                  ? "正在生成清单与 SHA-256 校验..."
                  : "正在处理...";
          this.emit();
        }
      );

      if (myGen !== this.opGen || !this.activeOp) {
        return { ok: false, errorCode: "LB_ERR_INVALID_ARG" };
      }
      if (!res || !res.ok) {
        return this.fail((res && res.errorCode) ? res.errorCode : "LB_ERR_UNKNOWN");
      }

      this.state.phase = "completed";
      this.state.progressPct = 100;
      this.state.skippedSummary = res.skipped
        ? Object.assign({}, res.skipped)
        : Object.assign({}, EMPTY_SKIPPED);
      this.state.securityNoticeZh = formatSkippedNoticeZh(this.state.skippedSummary);
      if (res.recovery) {
        this.state.recoveryMeta = Object.assign({}, res.recovery, { persistReadonly: true });
      }
      if (res.archivePath) {
        this.state.archivePath = res.archivePath;
      }
      this.state.statusMessageZh = "本地加密备份完成并已通过完整性校验";
      this.state.lastResult = res;
      this.emit();
      return res;
    } catch (_e) {
      if (myGen === this.opGen && this.activeOp) {
        return this.fail("LB_ERR_UNKNOWN");
      }
      return { ok: false, errorCode: "LB_ERR_INVALID_ARG" };
    } finally {
      if (myGen === this.opGen) {
        this.activeOp = false;
      }
    }
  }

  async startRestoreOrVerify(
    archivePath: string,
    restoreDir: string,
    passphrase: string,
    verifyOnly: boolean
  ): Promise<LocalBackupRunResult> {
    if (this.isBusy()) {
      return { ok: false, errorCode: "LB_ERR_BUSY" };
    }
    this.state.mode = verifyOnly ? "verify" : "restore";
    this.state.phase = "validating";
    this.state.progressPct = 0;
    this.state.errorCode = "LB_OK";
    this.state.errorMessageZh = "";

    const cleanArc = String(archivePath || "").trim();
    const cleanDst = String(restoreDir || "").trim();
    if (!cleanArc || cleanArc.includes("..")) {
      return this.fail("LB_ERR_INVALID_ARG");
    }
    if (!verifyOnly && (!cleanDst || cleanDst.includes(".."))) {
      return this.fail("LB_ERR_INVALID_ARG");
    }
    if (!passphrase || passphrase.length < 8) {
      return this.fail("LB_ERR_BAD_PASSPHRASE");
    }

    this.state.archivePath = cleanArc;
    this.state.restoreDir = cleanDst;
    const myGen = ++this.opGen;
    this.activeOp = true;
    this.state.statusMessageZh = verifyOnly ? "正在校验备份容器..." : "正在解密校验并准备还原...";
    this.emit();

    try {
      const res = await this.adapter.startRestore(
        {
          archivePath: cleanArc,
          restoreDir: cleanDst,
          verifyOnly,
          passphrase
        },
        (pct, phase: BackupTaskPhase) => {
          if (myGen !== this.opGen || !this.activeOp) return;
          this.state.progressPct = Math.max(0, Math.min(100, pct));
          this.state.phase = phase;
          this.emit();
        }
      );

      if (myGen !== this.opGen || !this.activeOp) {
        return { ok: false, errorCode: "LB_ERR_INVALID_ARG" };
      }
      if (!res || !res.ok) {
        return this.fail((res && res.errorCode) ? res.errorCode : "LB_ERR_UNKNOWN");
      }

      this.state.phase = "completed";
      this.state.progressPct = 100;
      if (res.skipped) {
        this.state.skippedSummary = Object.assign({}, res.skipped);
        this.state.securityNoticeZh = formatSkippedNoticeZh(this.state.skippedSummary);
      }
      this.state.statusMessageZh = verifyOnly
        ? "备份包完整性校验通过（零写入目标目录）"
        : "还原完成：全部数据块与 SHA-256 校验通过";
      this.state.lastResult = res;
      this.emit();
      return res;
    } catch (_e) {
      if (myGen === this.opGen && this.activeOp) {
        return this.fail("LB_ERR_UNKNOWN");
      }
      return { ok: false, errorCode: "LB_ERR_INVALID_ARG" };
    } finally {
      if (myGen === this.opGen) {
        this.activeOp = false;
      }
    }
  }
}
