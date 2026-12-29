/* SPDX-License-Identifier: Apache-2.0
 * LocalBackupTypes.ts - Types, error codes, and Chinese error messages for
 * LocalBackupUIExtension (System Settings -> System & Updates -> Local Backup).
 * Zero launcher icon; strictly zero plaintext backup options.
 */

export type BackupMedium = "hdc" | "otg" | "nas";

export type NasProtocol = "smb" | "webdav" | "webdavs" | "http" | "https";

export type BackupTaskMode = "idle" | "backup" | "restore" | "verify";

export type BackupTaskPhase =
  | "idle"
  | "validating"
  | "deriving_key"
  | "archiving"
  | "verifying_stream"
  | "committing"
  | "completed"
  | "failed"
  | "cancelled";

export type PassphraseLevel = "empty" | "too_short" | "weak" | "fair" | "strong";

export type LocalBackupErrorCode =
  | "LB_OK"
  | "LB_ERR_INVALID_ARG"
  | "LB_ERR_BAD_PASSPHRASE"
  | "LB_ERR_PASSPHRASE_MISMATCH"
  | "LB_ERR_WEAK_PASSPHRASE"
  | "LB_ERR_WEAK_KDF"
  | "LB_ERR_CRYPTO"
  | "LB_ERR_AUTH_FAILED"
  | "LB_ERR_HEADER_INVALID"
  | "LB_ERR_CHUNK_ORDER"
  | "LB_ERR_TRUNCATED"
  | "LB_ERR_INTEGRITY"
  | "LB_ERR_IO"
  | "LB_ERR_SPACE"
  | "LB_ERR_POLICY"
  | "LB_ERR_MANIFEST"
  | "LB_ERR_RECOVERY_META"
  | "LB_ERR_EXISTS"
  | "LB_ERR_NAS_URL"
  | "LB_ERR_NAS_CREDS_IN_URL"
  | "LB_ERR_NAS_NON_LAN_HTTP"
  | "LB_ERR_NO_DOMAIN_SELECTED"
  | "LB_ERR_BUSY"
  | "LB_ERR_UNKNOWN";

export interface PassphraseEvaluation {
  level: PassphraseLevel;
  score: number; /* 0..4 */
  length: number;
  hasUpper: boolean;
  hasLower: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
  acceptable: boolean;
  hintZh: string;
}

export interface BackupDomainSelection {
  appManifest: boolean;
  userFiles: boolean;
  sysConfig: boolean;
  linkRecoveryMeta: boolean;
}

export interface SkippedAuditSummary {
  blacklistCount: number;
  symlinkCount: number;
  specialCount: number;
  secretJsonCount: number;
}

export interface RecoveryMetaView {
  linked: boolean;
  format: string;
  partCount: number;
  partMaskHex: string;
  restoreSafeMaskHex: string;
  totalBytes: number;
  verified: boolean;
  checksumsMatched: boolean;
  persistReadonly: boolean;
}

export interface LocalBackupRunResult {
  ok: boolean;
  errorCode: LocalBackupErrorCode;
  archivePath?: string;
  manifestPath?: string;
  archiveBytes?: number;
  archiveSha256?: string;
  entriesProcessed?: number;
  skipped?: SkippedAuditSummary;
  recovery?: RecoveryMetaView;
}

export interface LocalBackupUiState {
  mode: BackupTaskMode;
  phase: BackupTaskPhase;
  progressPct: number;
  medium: BackupMedium;
  otgPath: string;
  nasUrl: string;
  archivePath: string;
  restoreDir: string;
  domains: BackupDomainSelection;
  passphraseEval: PassphraseEvaluation;
  errorCode: LocalBackupErrorCode;
  errorMessageZh: string;
  statusMessageZh: string;
  securityNoticeZh: string;
  skippedSummary: SkippedAuditSummary;
  recoveryMeta: RecoveryMetaView;
  lastResult: LocalBackupRunResult | undefined;
}

export interface LocalBackupNativeAdapter {
  startBackup(
    params: {
      medium: BackupMedium;
      otgPath: string;
      nasUrl: string;
      domains: BackupDomainSelection;
      passphrase: string;
    },
    onProgress: (pct: number, phase: BackupTaskPhase) => void
  ): Promise<LocalBackupRunResult>;
  startRestore(
    params: {
      archivePath: string;
      restoreDir: string;
      verifyOnly: boolean;
      passphrase: string;
    },
    onProgress: (pct: number, phase: BackupTaskPhase) => void
  ): Promise<LocalBackupRunResult>;
  inspectRecovery(recoveryDir: string): Promise<RecoveryMetaView>;
}

export const ERROR_MESSAGES_ZH: Record<LocalBackupErrorCode, string> = {
  LB_OK: "操作已完成",
  LB_ERR_INVALID_ARG: "参数不合法，请检查输入路径与选项",
  LB_ERR_BAD_PASSPHRASE: "口令不能为空且至少需要 8 位字符",
  LB_ERR_PASSPHRASE_MISMATCH: "两次输入的备份口令不一致",
  LB_ERR_WEAK_PASSPHRASE: "口令强度不足，建议至少 10 位并混合大小写、数字或符号",
  LB_ERR_WEAK_KDF: "密钥派生迭代次数低于安全下限，已拒绝执行",
  LB_ERR_CRYPTO: "加密组件初始化失败，请重试",
  LB_ERR_AUTH_FAILED: "校验失败：口令错误或备份文件已被篡改，未向目标目录写入任何文件",
  LB_ERR_HEADER_INVALID: "备份容器头损坏或版本不兼容",
  LB_ERR_CHUNK_ORDER: "检测到数据块乱序或缺失，已拒绝还原",
  LB_ERR_TRUNCATED: "备份文件不完整或已被截断",
  LB_ERR_INTEGRITY: "SHA-256 完整性校验失败，请重新核对备份包",
  LB_ERR_IO: "存储读写失败，请检查权限与介质连接状态",
  LB_ERR_SPACE: "目标介质可用空间不足",
  LB_ERR_POLICY: "路径触发安全策略拦截，已拒绝操作",
  LB_ERR_MANIFEST: "备份清单 backup_manifest.json 解析或生成失败",
  LB_ERR_RECOVERY_META: "Recovery 11 分区备份元数据校验失败",
  LB_ERR_EXISTS: "目标还原目录已存在，为防覆盖已拒绝写入",
  LB_ERR_NAS_URL: "NAS 地址格式无效（仅支持 smb://、webdav://、webdavs://、http://、https://）",
  LB_ERR_NAS_CREDS_IN_URL: "安全拦截：禁止在 NAS 地址中内嵌账号或密码",
  LB_ERR_NAS_NON_LAN_HTTP: "安全拦截：非加密 SMB/WebDAV/HTTP 仅限局域网私有地址使用",
  LB_ERR_NO_DOMAIN_SELECTED: "请至少选择一项需要备份的数据域",
  LB_ERR_BUSY: "当前已有任务正在执行，请等待完成或先取消",
  LB_ERR_UNKNOWN: "发生未知错误，请稍后重试"
};

export const HARDCODED_DENYLIST_NOTICE_ZH =
  "安全红线：已硬编码强制跳过 location_keys.json*、HUKS/TEE 硬件私钥、人脸与指纹生物模板、/data/vendor/dijun、/data/vendor/sec*、persist/frp 及 *.key/*.pem/*.p12/shadow/gatekeeper/locksettings 等机密数据（不可关闭）。";
