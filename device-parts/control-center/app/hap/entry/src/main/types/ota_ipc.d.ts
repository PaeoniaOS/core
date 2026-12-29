/* SPDX-License-Identifier: Apache-2.0
 * TypeScript contract declarations for Wave O2-A (dijun_ota_daemon) IPC protocol
 * and Wave O1 (build_sota_package.py) online update manifest JSON.
 *
 * Wire transport:
 *   - Unix domain socket: /dev/unix/socket/dijun/ota.v1
 *   - Framing: single-line JSON-RPC (no CR/LF/NUL, UTF-8 byte cap <= 4096 B)
 *   - Commands (5): get_status, inspect_package, start_update, cancel_update, request_reboot
 *   - States (9): idle | checking | verifying | flashing_small | flashing_super |
 *                 staging_recovery | pending_reboot | failed | cancelled
 *   - Modes (3): none | live_ab | recovery_handoff
 *   - Error codes (24): unified catalog mapped in ets/ota/OtaErrors.ts
 */

export type OtaCommand =
  | "get_status"
  | "inspect_package"
  | "start_update"
  | "cancel_update"
  | "request_reboot";

export type OtaState =
  | "idle"
  | "checking"
  | "verifying"
  | "flashing_small"
  | "flashing_super"
  | "staging_recovery"
  | "pending_reboot"
  | "failed"
  | "cancelled";

export type OtaMode =
  | "none"
  | "live_ab"
  | "recovery_handoff";

export type OtaErrorCode =
  | "none"
  | "busy"
  | "unauthorized"
  | "invalid_request"
  | "invalid_path"
  | "pkg_not_found"
  | "sig_verify_failed"
  | "merkle_mismatch"
  | "rollback_blocked"
  | "cross_key_missing_atomic"
  | "blacklist_blocked"
  | "super_extent_overlap"
  | "super_space_insufficient"
  | "thermal_overheat"
  | "low_battery"
  | "boot_ctrl_failed"
  | "io_error"
  | "cancelled"
  | "not_ready_for_reboot"
  | "daemon_offline"
  | "timeout"
  | "checksum_mismatch"
  | "download_failed"
  | "invalid_manifest";

/**
 * Canonical v1.0 8-tuple integer version key (mirrors sota_format.h):
 * [major, minor, patch, build, service_pack, revision, channel_rank, channel_seq]
 * channel_rank: 0=alpha, 1=beta, 2=rc, 3=release (channel_seq === 0 for release).
 */
export type OtaVersionTuple = readonly [
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number
];

export type OtaPackageMode =
  | "samekey_delta"
  | "crosskey_full5"
  | "full_generic"
  | "unspecified";

export interface OtaTargetSummary {
  name: string;
  install_path: string;
  kind: number;
  logical_role: number;
  chunk_size: number;
  raw_size: number;
  target_base_offset?: number;
  num_chunks: number;
  zero_chunks?: number;
  copy_base_chunks?: number;
  zstd_chunks?: number;
  raw_chunks?: number;
  raw_sha256?: string;
  merkle_root?: string;
}

/** Matches build_sota_package.py write_online_manifest() output verbatim. */
export interface OtaOnlineManifest {
  schema: "paeoniaos-ota-manifest/v1";
  generated_at_utc?: string;
  device: string;
  donor?: string;
  dsot_version: number;
  package_mode: OtaPackageMode;
  is_cross_key: boolean;
  requires_atomic_multi: boolean;
  version: string;
  version_tuple: OtaVersionTuple;
  version_code: number;
  anti_rollback_seq: number;
  min_version?: string;
  min_version_tuple?: OtaVersionTuple;
  min_version_code?: number;
  signing_key_fp: string;
  source_key_fp?: string;
  target_slot?: string;
  default_chunk_size?: number;
  package_filename: string;
  download_url: string;
  package_size_bytes: number;
  package_sha256: string;
  total_raw_bytes?: number;
  total_comp_bytes?: number;
  targets?: OtaTargetSummary[];
  release_notes?: string;
}

export interface OtaIpcRequest {
  id?: string;
  cmd: OtaCommand;
  path?: string;
  confirm?: boolean;
  allow_same_version?: boolean;
}

export interface OtaPackageInfo {
  path: string;
  version: string;
  version_tuple: OtaVersionTuple;
  version_code: number;
  anti_rollback_seq: number;
  min_version?: string;
  min_version_tuple?: OtaVersionTuple;
  min_version_code?: number;
  package_mode: OtaPackageMode;
  is_cross_key: boolean;
  requires_atomic_multi: boolean;
  signing_key_fp: string;
  source_key_fp: string;
  target_slot: string;
  package_size_bytes: number;
  total_raw_bytes: number;
  target_count: number;
  mode: OtaMode;
  targets?: string[];
}

export interface OtaStatusSnapshot {
  ok: boolean;
  state: OtaState;
  mode: OtaMode;
  progress: number;
  error_code: OtaErrorCode;
  stage_label: string;
  current_version: string;
  current_version_tuple: OtaVersionTuple;
  current_version_code: number;
  current_key_fp: string;
  active_slot: string;
  target_slot: string;
  target_version: string;
  target_version_tuple?: OtaVersionTuple;
  target_key_fp: string;
  is_cross_key: boolean;
  requires_atomic_multi: boolean;
  package_size_bytes: number;
  bytes_written: number;
  bytes_total: number;
  battery_pct: number;
  temp_deci_c: number;
  throttled: boolean;
  can_reboot: boolean;
}

export interface OtaIpcResponse {
  ok: boolean;
  id?: string;
  cmd?: OtaCommand | string;
  state?: OtaState | string;
  mode?: OtaMode | string;
  progress?: number;
  error_code?: OtaErrorCode | string;
  stage_label?: string;
  current_version?: string;
  current_version_tuple?: number[];
  current_version_code?: number;
  current_key_fp?: string;
  active_slot?: string;
  target_slot?: string;
  target_version?: string;
  target_version_tuple?: number[];
  target_key_fp?: string;
  is_cross_key?: boolean;
  requires_atomic_multi?: boolean;
  package_size_bytes?: number;
  bytes_written?: number;
  bytes_total?: number;
  battery_pct?: number;
  temp_deci_c?: number;
  temp_c?: number;
  throttled?: boolean;
  can_reboot?: boolean;
  reboot_accepted?: boolean;
  package?: Partial<OtaPackageInfo> & Record<string, any>;
}

/** Platform-agnostic single-line JSON-RPC Unix socket transport. */
export interface OtaSocketTransport {
  sendLine(line: string, sockPath: string, timeoutMs: number): Promise<string>;
}

/** Platform-agnostic HTTP(S) transport supporting streaming, Range resume, and manual redirects. */
export interface OtaHttpRequest {
  url: string;
  headers: Record<string, string>;
  timeoutMs: number;
  maxBytes?: number;
  disableRedirects?: boolean;
  onHeaders?: (status: number, headers: Record<string, string>) => "proceed" | "abort" | "ignore_body";
  onData?: (chunk: Uint8Array) => void;
  shouldCancel?: () => boolean;
}

export interface OtaHttpResponse {
  status: number;
  headers: Record<string, string>;
  bodyText?: string;
}

export interface OtaHttpTransport {
  get(req: OtaHttpRequest): Promise<OtaHttpResponse>;
}

export interface OtaFileStore {
  getSize(filePath: string): Promise<number>;
  exists(filePath: string): Promise<boolean>;
  readText(filePath: string): Promise<string | null>;
  writeText(filePath: string, content: string): Promise<void>;
  openWrite(filePath: string, append: boolean): Promise<OtaFileWriter>;
  rename(srcPath: string, dstPath: string): Promise<void>;
  remove(filePath: string): Promise<void>;
  sha256File(filePath: string): Promise<string>;
}

export interface OtaFileWriter {
  write(chunk: Uint8Array): Promise<void>;
  close(): Promise<void>;
  abort(): Promise<void>;
}

export interface OtaFilePickerAdapter {
  pickLocalSota(context: any): Promise<{ ok: boolean; path: string; cancelled: boolean }>;
}
