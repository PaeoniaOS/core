/* SPDX-License-Identifier: Apache-2.0
 * TypeScript declarations for libeuiccnapi.so
 * Verified 1:1 against bsp/euicc-lpa/euiccnapi/euicc_napi.c,
 * bsp/euicc-lpa/euiccnapi/euicc_napi_bridge.h, bsp/euicc-lpa/euicc/euicc_ril_ext_proto.h,
 * bsp/euicc-lpa/euicc/euicc_lpa_core.h, bsp/euicc-lpa/euicc/euicc_es9plus.c,
 * and bsp/euicc-lpa/euicc/dijun_euicc_bridge.c.
 *
 * Byte bounds enforced by C bridge (dijun_euicc_bridge.c / euicc_es9plus.c):
 *   - download.ac <= 383 UTF-8 bytes (char ac[384])
 *   - download.cc <= 63 UTF-8 bytes (char cc[64])
 *   - smdp_address <= 255B (no bracketed IPv6 literals; strrchr(':')), matching_id <= 127B, smdp_oid <= 63B
 *   - set_nickname.nickname <= 63 UTF-8 bytes (euicc_es10c_set_nickname)
 *
 * Module name (.nm_modname): "euiccnapi"
 * Default IPC socket: "/dev/unix/socket/dijun/euicc.v1" (SOCK_SEQPACKET)
 * Exported JS symbols (4): rpc, parseActivationCode, hashConfirmationCode, getDualSimStatus
 */
declare module "@app:org.paeoniaos.device.services/entry/euiccnapi" {
  export interface EuiccNapiModule {
    /**
     * Execute bounded JSON-RPC against dijun_euicc_bridge (euicc_napi_rpc).
     * Request buffer cap: 2048 bytes UTF-8; response buffer cap: 16384 bytes UTF-8.
     * Timeout: 12000 ms when cmd === "download", 1200 ms otherwise.
     * Rejects requests not starting with '{' or containing CR/LF.
     */
    rpc(reqJson: string, sockPath?: string): string;

    /**
     * Parse GSMA SGP.22 activation code LPA:1$<smdp>$<matchingId>[$<oid>][$<confirmCodeReq>]
     * into JSON string (euicc_napi_parse_ac_json).
     */
    parseActivationCode(acStr: string): string;

    /**
     * Compute GSMA SGP.22 Section 5.7.16 confirmation code double SHA-256 hex digest
     * (euicc_napi_hash_cc_hex): SHA-256(SHA-256(UTF8(cc)) || transactionIdBytes).
     * Returns 64-char uppercase hex string on success, or "" on invalid input.
     */
    hashConfirmationCode(ccStr: string, txId: string): string;

    /**
     * Query honest dual-SIM eUICC slot presence & profile counters (euicc_napi_get_dual_sim_status).
     * Never fabricates signal bars or 5G NR / VoLTE states (telemetry_source === "euicc_only").
     */
    getDualSimStatus(sockPath?: string): string;
  }

  const euiccNative: EuiccNapiModule;
  export default euiccNative;
}

/* Wire-contract types matching dijun_euicc_bridge.c JSON-RPC & euicc_napi_bridge.c replies */
export interface EuiccWireSlotProbe {
  slot: number;
  present: boolean;
  is_euicc: boolean;
  eid: string;
  free_nvram: number;
  total_nvram?: number; /* 远期预留可选字段：当前 dijun_euicc_bridge.c 暂未输出该字段 */
  atr?: string;         /* 远期预留可选字段：当前 dijun_euicc_bridge.c 暂未输出该字段 */
  active_profiles: number;
  total_profiles: number;
  backend: "ril_v1" | "at" | "mock" | "none" | string;
  refresh_seq: number;
}

export interface EuiccWireProbeReply {
  ok: boolean;
  live?: boolean;
  build?: string;
  reclaimed_channels?: number;
  poll_infinite_waits?: number;
  poll_timed_waits?: number;
  unauthorized_rejects?: number;
  ril_apdu_ok?: number;
  slots?: EuiccWireSlotProbe[];
  err?: string;
}

export interface EuiccWireProfileItem {
  iccid: string;
  iccid_masked: string;
  aid: string;
  spn: string;
  name: string;
  nickname: string;
  enabled: boolean;
  pclass: number; /* 0 = test, 1 = provisioning, 2 = operational */
}

export interface EuiccWireListReply {
  ok: boolean;
  live?: boolean;
  slot?: number;
  rc?: number;
  eid?: string;
  free_nvram?: number;
  total_nvram?: number; /* 远期预留可选字段：当前 dijun_euicc_bridge.c 暂未输出该字段 */
  atr?: string;         /* 远期预留可选字段：当前 dijun_euicc_bridge.c 暂未输出该字段 */
  svn?: string;
  fw?: string;
  default_dp?: string;
  profiles?: EuiccWireProfileItem[];
  err?: string;
}

export interface EuiccWireProfileOpReply {
  ok: boolean;
  live?: boolean;
  cmd?: "enable" | "disable" | "delete" | string;
  slot?: number;
  rc?: number;
  es10_rc?: number;
  refreshed?: boolean;
  refresh_seq?: number;
  nr_reattached?: boolean;
  volte_ready?: boolean;
  err?: string;
}

export interface EuiccWireSetNicknameReply {
  ok: boolean;
  live?: boolean;
  rc?: number;
  es10_rc?: number;
  err?: string;
}

export interface EuiccWireDownloadReply {
  ok: boolean;
  live?: boolean;
  rc?: number;
  step?: number; /* 1..4 */
  pct?: number;  /* 15 | 45 | 75 | 100 */
  stage?: string;
  tx_id?: string;
  iccid?: string;
  spn?: string;
  auto_enabled?: boolean;
  notification_sent?: boolean;
  refresh_seq?: number;
  err?: string;
}

export interface EuiccWireDualSimSlot {
  slot: number;
  present: boolean;
  is_euicc: boolean;
  active_profiles: number;
  total_profiles: number;
  rat: string;
  volte: boolean;
  signal: number;
  refresh_seq: number;
}

export interface EuiccWireDualSimReply {
  ok: boolean;
  live?: boolean;
  modem?: string;
  telemetry_source?: string;
  slots?: EuiccWireDualSimSlot[];
  err?: string;
}

export interface EuiccWireParseAcReply {
  ok: boolean;
  smdp?: string;
  host?: string;
  port?: number;
  matching_id?: string;
  oid?: string;
  confirm_required?: boolean;
  err?: string;
}

export const EUICC_DEFAULT_SOCK_PATH = "/dev/unix/socket/dijun/euicc.v1";
export const EUICC_ISDR_AID_HEX = "A0000005591010FFFFFFFF8900000100";
export const EUICC_MAX_SLOTS = 2;
export const EUICC_MAX_PROFILES = 16;
export const EUICC_MAX_NICKNAME_BYTES = 63;
