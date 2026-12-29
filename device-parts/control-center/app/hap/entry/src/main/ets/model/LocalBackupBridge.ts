/* SPDX-License-Identifier: Apache-2.0
 * LocalBackupBridge.ts - Typed NAPI adapter bridging LocalBackupController to
 * libdijuncontrolnapi.so `--pass-fd` memory pipe IPC exports:
 *   - localBackupStartAsync(paramsJson, passphrase)
 *   - localBackupRestoreAsync(paramsJson, passphrase)
 *   - localBackupInspectRecoveryAsync(recoveryDir)
 *
 * Security invariants:
 *   - Passphrase is passed strictly as the dedicated 2nd argument into the C
 *     O_CLOEXEC anonymous pipe helper (explicit_bzero wiped immediately).
 *   - Passphrase NEVER enters paramsJson, argv, logs, or SettingsData.
 */
import nativeCtrl from "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi";
import hilog from "@ohos:hilog";
import type {
  BackupDomainSelection,
  BackupMedium,
  BackupTaskPhase,
  LocalBackupErrorCode,
  LocalBackupNativeAdapter,
  LocalBackupRunResult,
  RecoveryMetaView
} from "./LocalBackupTypes";
import { ERROR_MESSAGES_ZH } from "./LocalBackupTypes";

export interface LocalBackupNapiExports {
  localBackupStartAsync?(paramsJson: string, passphrase: string): Promise<string>;
  localBackupRestoreAsync?(paramsJson: string, passphrase: string): Promise<string>;
  localBackupInspectRecoveryAsync?(recoveryDir: string): Promise<string>;
}

const VALID_ERROR_CODES = new Set<string>(Object.keys(ERROR_MESSAGES_ZH));

function normalizeErrorCode(raw: any): LocalBackupErrorCode {
  if (typeof raw === "string" && VALID_ERROR_CODES.has(raw)) {
    return raw as LocalBackupErrorCode;
  }
  return "LB_ERR_UNKNOWN";
}

function emptyRecoveryMeta(): RecoveryMetaView {
  return {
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
}

function safeParseJsonObject(raw: any): Record<string, any> | null {
  if (typeof raw !== "string" || raw.length === 0 || raw[0] !== "{") {
    return null;
  }
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, any>;
    }
    return null;
  } catch (_e) {
    return null;
  }
}

export function buildBackupParamsJson(params: {
  medium: BackupMedium;
  otgPath: string;
  nasUrl: string;
  domains: BackupDomainSelection;
  outDir?: string;
  backupName?: string;
  recoveryDir?: string;
}): string {
  const payload: Record<string, any> = {
    medium: params.medium,
    otgPath: params.otgPath || "",
    nasUrl: params.nasUrl || "",
    appManifestEnabled: Boolean(params.domains && params.domains.appManifest),
    userFilesEnabled: Boolean(params.domains && params.domains.userFiles),
    sysConfigEnabled: Boolean(params.domains && params.domains.sysConfig),
    linkRecoveryMetaEnabled: Boolean(params.domains && params.domains.linkRecoveryMeta)
  };
  if (params.outDir && params.outDir.length > 0) payload.outDir = params.outDir;
  if (params.backupName && params.backupName.length > 0) payload.backupName = params.backupName;
  if (params.recoveryDir && params.recoveryDir.length > 0) payload.recoveryDir = params.recoveryDir;
  return JSON.stringify(payload);
}

export function buildRestoreParamsJson(params: {
  archivePath: string;
  restoreDir: string;
  verifyOnly: boolean;
}): string {
  return JSON.stringify({
    archivePath: params.archivePath || "",
    restoreDir: params.restoreDir || "",
    verifyOnly: Boolean(params.verifyOnly)
  });
}

function normalizeRunResult(obj: Record<string, any> | null): LocalBackupRunResult {
  if (!obj) {
    return { ok: false, errorCode: "LB_ERR_CRYPTO" };
  }
  const ok = obj.ok === true || obj.status === "OK";
  if (!ok) {
    return { ok: false, errorCode: normalizeErrorCode(obj.errorCode) };
  }
  const skippedBlacklist = Number(obj.skipped_blacklist ?? obj.skipped?.blacklistCount ?? 0);
  const skippedSymlink = Number(obj.skipped_symlink ?? obj.skipped?.symlinkCount ?? 0);
  const skippedSpecial = Number(obj.skipped_special ?? obj.skipped?.specialCount ?? 0);
  const skippedSecretJson = Number(obj.skipped_secret_json ?? obj.skipped?.secretJsonCount ?? 0);
  const result: LocalBackupRunResult = {
    ok: true,
    errorCode: "LB_OK",
    archivePath: typeof obj.archivePath === "string"
      ? obj.archivePath
      : (typeof obj.archive_path === "string" ? obj.archive_path : undefined),
    manifestPath: typeof obj.manifestPath === "string"
      ? obj.manifestPath
      : (typeof obj.manifest_path === "string" ? obj.manifest_path : undefined),
    archiveBytes: Number(obj.archiveBytes ?? obj.archive_bytes ?? 0),
    archiveSha256: typeof obj.archiveSha256 === "string"
      ? obj.archiveSha256
      : (typeof obj.archive_sha256 === "string" ? obj.archive_sha256 : undefined),
    entriesProcessed: Number(obj.entriesProcessed ?? obj.entries ?? obj.entries_restored ?? obj.entries_verified ?? 0),
    skipped: {
      blacklistCount: Number.isFinite(skippedBlacklist) ? skippedBlacklist : 0,
      symlinkCount: Number.isFinite(skippedSymlink) ? skippedSymlink : 0,
      specialCount: Number.isFinite(skippedSpecial) ? skippedSpecial : 0,
      secretJsonCount: Number.isFinite(skippedSecretJson) ? skippedSecretJson : 0
    }
  };
  if (obj.recovery && typeof obj.recovery === "object") {
    result.recovery = normalizeRecoveryMeta(obj.recovery);
  } else if (obj.recovery_linked === true) {
    result.recovery = Object.assign(emptyRecoveryMeta(), { linked: true });
  }
  return result;
}

function normalizeRecoveryMeta(obj: Record<string, any> | null): RecoveryMetaView {
  if (!obj || obj.ok === false) {
    return emptyRecoveryMeta();
  }
  return {
    linked: obj.linked === true || Number(obj.part_count ?? obj.partCount ?? 0) > 0,
    format: typeof obj.format === "string" && obj.format.length > 0
      ? obj.format
      : "paeoniaos-backup-v1",
    partCount: Number(obj.partCount ?? obj.part_count ?? 0),
    partMaskHex: typeof obj.partMaskHex === "string"
      ? obj.partMaskHex
      : (typeof obj.part_mask === "string" ? obj.part_mask : "0x000"),
    restoreSafeMaskHex: typeof obj.restoreSafeMaskHex === "string"
      ? obj.restoreSafeMaskHex
      : (typeof obj.restore_safe_mask === "string" ? obj.restore_safe_mask : "0x000"),
    totalBytes: Number(obj.totalBytes ?? obj.total_bytes ?? 0),
    verified: obj.verified === true,
    checksumsMatched: obj.checksumsMatched === true || obj.checksums_matched === true,
    persistReadonly: true
  };
}

export function createLocalBackupNativeAdapter(
  modOverride?: LocalBackupNapiExports | null
): LocalBackupNativeAdapter {
  const api: LocalBackupNapiExports | null =
    modOverride !== undefined ? modOverride : ((nativeCtrl || null) as LocalBackupNapiExports | null);

  return {
    async startBackup(params, onProgress: (pct: number, phase: BackupTaskPhase) => void): Promise<LocalBackupRunResult> {
      if (!api || typeof api.localBackupStartAsync !== "function") {
        return { ok: false, errorCode: "LB_ERR_CRYPTO" };
      }
      try {
        onProgress(15, "deriving_key");
        const paramsJson = buildBackupParamsJson(params);
        const raw = await api.localBackupStartAsync(paramsJson, params.passphrase);
        onProgress(85, "committing");
        const obj = safeParseJsonObject(raw);
        return normalizeRunResult(obj);
      } catch (_e) {
        hilog.error(0xD149, "LocalBackup", "localBackupStartAsync failed");
        return { ok: false, errorCode: "LB_ERR_CRYPTO" };
      }
    },

    async startRestore(params, onProgress: (pct: number, phase: BackupTaskPhase) => void): Promise<LocalBackupRunResult> {
      if (!api || typeof api.localBackupRestoreAsync !== "function") {
        return { ok: false, errorCode: "LB_ERR_CRYPTO" };
      }
      try {
        onProgress(20, "verifying_stream");
        const paramsJson = buildRestoreParamsJson(params);
        const raw = await api.localBackupRestoreAsync(paramsJson, params.passphrase);
        onProgress(90, "committing");
        const obj = safeParseJsonObject(raw);
        return normalizeRunResult(obj);
      } catch (_e) {
        hilog.error(0xD149, "LocalBackup", "localBackupRestoreAsync failed");
        return { ok: false, errorCode: "LB_ERR_CRYPTO" };
      }
    },

    async inspectRecovery(recoveryDir: string): Promise<RecoveryMetaView> {
      if (!api || typeof api.localBackupInspectRecoveryAsync !== "function") {
        return emptyRecoveryMeta();
      }
      try {
        const raw = await api.localBackupInspectRecoveryAsync(String(recoveryDir || "").trim());
        const obj = safeParseJsonObject(raw);
        return normalizeRecoveryMeta(obj);
      } catch (_e) {
        hilog.error(0xD149, "LocalBackup", "localBackupInspectRecoveryAsync failed");
        return emptyRecoveryMeta();
      }
    }
  };
}
