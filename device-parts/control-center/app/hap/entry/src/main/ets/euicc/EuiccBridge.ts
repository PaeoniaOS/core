/* SPDX-License-Identifier: Apache-2.0
 * EuiccBridge.ts - Typed bridge wrapping libeuiccnapi.so + Download state machine +
 * ScanKit / Pasteboard graceful adapters + EuiccManagerController.
 *
 * Strictly reuses bsp/euicc-lpa/euiccnapi/euicc_napi.c 4 exported symbols:
 *   rpc / parseActivationCode / hashConfirmationCode / getDualSimStatus
 * ZERO fabricated signal bars, ZERO raw error codes exposed to UI.
 */
import euiccNative from "@app:org.paeoniaos.device.services/entry/euiccnapi";
import scanBarcode from "@hms:core.scan.scanBarcode";
import pasteboard from "@ohos:pasteboard";
import hilog from "@ohos:hilog";
import type {
  EuiccNapiModule,
  EuiccWireProbeReply,
  EuiccWireListReply,
  EuiccWireProfileOpReply,
  EuiccWireSetNicknameReply,
  EuiccWireDownloadReply,
  EuiccWireDualSimReply,
  EuiccWireParseAcReply
} from "../../types/euiccnapi";
import { getEuiccErrorByKey, mapEuiccError } from "./EuiccErrors";
import type { EuiccFriendlyError } from "./EuiccErrors";
import {
  parseLpaActivationCode,
  validateConfirmationCode,
  validateNickname,
  validateIccid,
  maskIdentifier
} from "./EuiccLpaParser";
import type { ParsedLpaCode } from "./EuiccLpaParser";
import {
  detectPhysicalEuiccCard,
  computeNvramSummary,
  formatProfileClassLabel,
  formatSlotBackendLabel,
  buildActiveProfileSummary,
  profileDisplayTitle,
  EUICC_NVRAM_CRITICAL_BYTES
} from "./EuiccCardTypes";
import type {
  EuiccCardModelHint,
  EuiccNvramSummary,
  EuiccProfileModel
} from "./EuiccCardTypes";

export type EuiccDownloadPhase =
  | "idle"
  | "parsing"
  | "awaiting_confirm_code"
  | "authenticating"
  | "downloading"
  | "writing"
  | "completed"
  | "failed";

export interface EuiccProgressEvent {
  phase: EuiccDownloadPhase;
  step: number; /* 0..4 */
  totalSteps: number;
  percent: number;
  label: string;
}

export type EuiccProgressCallback = (evt: EuiccProgressEvent) => void;

export interface EuiccSlotOverview {
  slot: number;
  present: boolean;
  isEuicc: boolean;
  backend: string;
  statusLabel: string;
  eid: string;
  freeNvramBytes: number;
  totalNvramBytes?: number;
  atrHex: string;
  activeProfiles: number;
  totalProfiles: number;
  refreshSeq: number;
  cardHint: EuiccCardModelHint;
  nvram: EuiccNvramSummary;
}

export interface EuiccSlotDetail {
  ok: boolean;
  slot: number;
  present: boolean;
  isEuicc: boolean;
  eid: string;
  svn: string;
  fw: string;
  defaultDp: string;
  atrHex: string;
  cardHint: EuiccCardModelHint;
  nvram: EuiccNvramSummary;
  profiles: EuiccProfileModel[];
  activeSummary: string;
  error?: EuiccFriendlyError;
}

export interface EuiccOpResult {
  ok: boolean;
  message: string;
  refreshed?: boolean;
  refreshSeq?: number;
  nrReattached?: boolean;
  volteReady?: boolean;
  error?: EuiccFriendlyError;
}

export interface EuiccDownloadOutcome {
  ok: boolean;
  phase: EuiccDownloadPhase;
  needConfirmCode: boolean;
  parsed?: ParsedLpaCode;
  installedIccid: string;
  installedIccidMasked: string;
  spn: string;
  txId: string;
  autoEnabled: boolean;
  notificationSent: boolean;
  failedStep: number;
  message: string;
  error?: EuiccFriendlyError;
}

export interface EuiccDualSimInfo {
  ok: boolean;
  modem: string;
  telemetrySource: string;
  honestSummary: string;
  error?: EuiccFriendlyError;
}

export interface EuiccScanAdapter {
  scanQrCode(context: any): Promise<{ ok: boolean; value: string; cancelled: boolean; error?: EuiccFriendlyError }>;
}

export interface EuiccPasteboardAdapter {
  readText(): Promise<string>;
  writeText(text: string): Promise<boolean>;
}

export interface EuiccBridgeDeps {
  native?: Partial<EuiccNapiModule> | null;
  sockPath?: string;
  scanner?: EuiccScanAdapter;
  pasteboard?: EuiccPasteboardAdapter;
}

function safeJsonParse(raw: string): any {
  try {
    if (!raw || typeof raw !== "string") return null;
    return JSON.parse(raw);
  } catch (_e) {
    return null;
  }
}

export class SystemScanAdapter implements EuiccScanAdapter {
  async scanQrCode(context: any): Promise<{ ok: boolean; value: string; cancelled: boolean; error?: EuiccFriendlyError }> {
    try {
      if (!scanBarcode || typeof scanBarcode.startScanForResult !== "function") {
        return { ok: false, value: "", cancelled: false, error: getEuiccErrorByKey("scan_unavailable") };
      }
      const res: any = await scanBarcode.startScanForResult(context, { enableAlbum: true, enableMultiMode: false });
      const val = res && typeof res.originalValue === "string" ? res.originalValue.trim() : "";
      if (val.length === 0) {
        return { ok: false, value: "", cancelled: true, error: getEuiccErrorByKey("scan_cancelled") };
      }
      return { ok: true, value: val, cancelled: false };
    } catch (e: any) {
      const code = e && typeof e.code === "number" ? e.code : undefined;
      if (code === 1000500002) {
        return { ok: false, value: "", cancelled: true, error: getEuiccErrorByKey("scan_cancelled") };
      }
      hilog.warn(0xD149, "EuiccBridge", "startScanForResult unavailable");
      return {
        ok: false,
        value: "",
        cancelled: false,
        error: code !== undefined ? mapEuiccError({ scanCode: code, op: "scan" }) : getEuiccErrorByKey("scan_unavailable")
      };
    }
  }
}

export class SystemPasteboardAdapter implements EuiccPasteboardAdapter {
  async readText(): Promise<string> {
    try {
      if (!pasteboard || typeof pasteboard.getSystemPasteboard !== "function") return "";
      const pb = pasteboard.getSystemPasteboard();
      if (!pb || typeof pb.getData !== "function") return "";
      const data: any = await pb.getData();
      if (!data) return "";
      if (typeof data.getPrimaryText === "function") {
        return String(data.getPrimaryText() || "").trim();
      }
      if (typeof data.text === "string") return data.text.trim();
      return "";
    } catch (_e) {
      return "";
    }
  }

  async writeText(text: string): Promise<boolean> {
    try {
      if (!pasteboard || typeof pasteboard.createData !== "function" || typeof pasteboard.getSystemPasteboard !== "function") {
        return false;
      }
      const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, String(text || ""));
      const pb = pasteboard.getSystemPasteboard();
      await pb.setData(data);
      return true;
    } catch (_e) {
      return false;
    }
  }
}

function defaultSlotOverview(slot: number): EuiccSlotOverview {
  return {
    slot,
    present: false,
    isEuicc: false,
    backend: "none",
    statusLabel: "未插卡",
    eid: "",
    freeNvramBytes: 0,
    atrHex: "",
    activeProfiles: 0,
    totalProfiles: 0,
    refreshSeq: 0,
    cardHint: detectPhysicalEuiccCard("", ""),
    nvram: computeNvramSummary(0, undefined, false)
  };
}

export class EuiccBridge {
  private readonly nativeMod: Partial<EuiccNapiModule> | null;
  private readonly sockPath: string | undefined;
  readonly scanner: EuiccScanAdapter;
  readonly pasteboard: EuiccPasteboardAdapter;

  constructor(deps?: EuiccBridgeDeps) {
    this.nativeMod = deps && deps.native !== undefined
      ? deps.native
      : (euiccNative as Partial<EuiccNapiModule> | null);
    this.sockPath = deps && deps.sockPath ? deps.sockPath : undefined;
    this.scanner = deps && deps.scanner ? deps.scanner : new SystemScanAdapter();
    this.pasteboard = deps && deps.pasteboard ? deps.pasteboard : new SystemPasteboardAdapter();
  }

  private callRpcRaw(payload: Record<string, any>): { parsed: any; error?: EuiccFriendlyError } {
    if (!this.nativeMod || typeof this.nativeMod.rpc !== "function") {
      return { parsed: null, error: getEuiccErrorByKey("napi_unavailable") };
    }
    let reqStr = "";
    try {
      reqStr = JSON.stringify(payload);
    } catch (_e) {
      return { parsed: null, error: getEuiccErrorByKey("invalid_request") };
    }
    let raw = "";
    try {
      raw = this.sockPath !== undefined
        ? this.nativeMod.rpc(reqStr, this.sockPath)
        : this.nativeMod.rpc(reqStr);
    } catch (_e) {
      return { parsed: null, error: getEuiccErrorByKey("bridge_offline") };
    }
    const parsed = safeJsonParse(raw);
    if (!parsed || typeof parsed !== "object") {
      return { parsed: null, error: getEuiccErrorByKey("bad_reply_json") };
    }
    return { parsed };
  }

  parseActivationCodeWithNative(rawAc: string): ParsedLpaCode {
    /* Always run strict client-side anti-injection & format validation first */
    const local = parseLpaActivationCode(rawAc);
    if (!local.ok) return local;
    if (this.nativeMod && typeof this.nativeMod.parseActivationCode === "function") {
      try {
        const raw = this.nativeMod.parseActivationCode(local.rawNormalized);
        const nr = safeJsonParse(raw) as EuiccWireParseAcReply | null;
        if (nr && nr.ok === false) {
          const err = mapEuiccError({ errText: String(nr.err || "parse_failed"), op: "parse" });
          return {
            ok: false,
            rawNormalized: "",
            smdp: "",
            host: "",
            port: 443,
            matchingId: "",
            oid: "",
            confirmCodeRequired: false,
            errorKey: err.key,
            error: err
          };
        }
        if (nr && nr.ok === true && nr.confirm_required === true) {
          local.confirmCodeRequired = true;
        }
      } catch (_e) {
        /* Fallback silently to strict local parser result */
      }
    }
    return local;
  }

  hashConfirmationCodeHex(cc: string, txId: string): string {
    if (!this.nativeMod || typeof this.nativeMod.hashConfirmationCode !== "function") return "";
    try {
      return String(this.nativeMod.hashConfirmationCode(cc, txId) || "");
    } catch (_e) {
      return "";
    }
  }

  probeSlots(): { ok: boolean; slots: EuiccSlotOverview[]; error?: EuiccFriendlyError } {
    const { parsed, error } = this.callRpcRaw({ cmd: "probe_slots" });
    if (error || !parsed) {
      return { ok: false, slots: [defaultSlotOverview(0), defaultSlotOverview(1)], error: error || getEuiccErrorByKey("unknown") };
    }
    const rep = parsed as EuiccWireProbeReply;
    if (rep.ok !== true) {
      return {
        ok: false,
        slots: [defaultSlotOverview(0), defaultSlotOverview(1)],
        error: mapEuiccError({ errText: rep.err, op: "probe" })
      };
    }
    const list: EuiccSlotOverview[] = [];
    const wireSlots = Array.isArray(rep.slots) ? rep.slots : [];
    for (let i = 0; i < wireSlots.length; ++i) {
      const ws = wireSlots[i];
      const present = Boolean(ws.present);
      const isEuicc = Boolean(ws.is_euicc);
      const eid = typeof ws.eid === "string" ? ws.eid : "";
      const atrHex = typeof ws.atr === "string" ? ws.atr : "";
      const freeBytes = Number.isFinite(ws.free_nvram) ? Math.max(0, Number(ws.free_nvram)) : 0;
      const totalBytes = (typeof ws.total_nvram === "number" && Number.isFinite(ws.total_nvram) && ws.total_nvram > 0)
        ? ws.total_nvram
        : undefined;
      list.push({
        slot: Number(ws.slot) === 1 ? 1 : 0,
        present,
        isEuicc,
        backend: String(ws.backend || "none"),
        statusLabel: formatSlotBackendLabel(String(ws.backend || "none"), isEuicc, present),
        eid,
        freeNvramBytes: freeBytes,
        totalNvramBytes: totalBytes,
        atrHex,
        activeProfiles: Number.isFinite(ws.active_profiles) ? Math.max(0, Number(ws.active_profiles)) : 0,
        totalProfiles: Number.isFinite(ws.total_profiles) ? Math.max(0, Number(ws.total_profiles)) : 0,
        refreshSeq: Number.isFinite(ws.refresh_seq) ? Math.max(0, Number(ws.refresh_seq)) : 0,
        cardHint: detectPhysicalEuiccCard(eid, atrHex),
        nvram: computeNvramSummary(freeBytes, totalBytes, present && isEuicc)
      });
    }
    if (list.length === 0) {
      list.push(defaultSlotOverview(0), defaultSlotOverview(1));
    }
    return { ok: true, slots: list };
  }

  getSlotDetail(slot: number): EuiccSlotDetail {
    const normSlot = slot === 1 ? 1 : 0;
    const { parsed, error } = this.callRpcRaw({ cmd: "list", slot: normSlot });
    if (error || !parsed) {
      return {
        ok: false,
        slot: normSlot,
        present: false,
        isEuicc: false,
        eid: "",
        svn: "",
        fw: "",
        defaultDp: "",
        atrHex: "",
        cardHint: detectPhysicalEuiccCard("", ""),
        nvram: computeNvramSummary(0, undefined, false),
        profiles: [],
        activeSummary: "暂无法读取卡槽信息",
        error: error || getEuiccErrorByKey("unknown")
      };
    }
    const rep = parsed as EuiccWireListReply;
    if (rep.ok !== true) {
      const fErr = mapEuiccError({ errText: rep.err, rc: rep.rc, op: "list" });
      return {
        ok: false,
        slot: normSlot,
        present: false,
        isEuicc: false,
        eid: "",
        svn: "",
        fw: "",
        defaultDp: "",
        atrHex: "",
        cardHint: detectPhysicalEuiccCard("", ""),
        nvram: computeNvramSummary(0, undefined, false),
        profiles: [],
        activeSummary: fErr.title,
        error: fErr
      };
    }
    const eid = typeof rep.eid === "string" ? rep.eid : "";
    const atrHex = typeof rep.atr === "string" ? rep.atr : "";
    const freeBytes = Number.isFinite(rep.free_nvram) ? Math.max(0, Number(rep.free_nvram)) : 0;
    const totalBytes = (typeof rep.total_nvram === "number" && Number.isFinite(rep.total_nvram) && rep.total_nvram > 0)
      ? rep.total_nvram
      : undefined;
    const wireProfiles = Array.isArray(rep.profiles) ? rep.profiles : [];
    const profiles: EuiccProfileModel[] = [];
    for (let i = 0; i < wireProfiles.length; ++i) {
      const wp = wireProfiles[i];
      const iccid = String(wp.iccid || "");
      const masked = String(wp.iccid_masked || "").length > 0 ? String(wp.iccid_masked) : maskIdentifier(iccid, 4, 4);
      const spn = String(wp.spn || "");
      const name = String(wp.name || "");
      const nick = String(wp.nickname || "");
      const pclass = Number.isFinite(wp.pclass) ? Number(wp.pclass) : 2;
      profiles.push({
        iccid,
        iccidMasked: masked,
        aid: String(wp.aid || ""),
        spn,
        name,
        nickname: nick,
        displayTitle: profileDisplayTitle(nick, spn, name, masked),
        enabled: Boolean(wp.enabled),
        profileClass: pclass,
        classLabel: formatProfileClassLabel(pclass)
      });
    }
    return {
      ok: true,
      slot: normSlot,
      present: true,
      isEuicc: true,
      eid,
      svn: String(rep.svn || ""),
      fw: String(rep.fw || ""),
      defaultDp: String(rep.default_dp || ""),
      atrHex,
      cardHint: detectPhysicalEuiccCard(eid, atrHex),
      nvram: computeNvramSummary(freeBytes, totalBytes, true),
      profiles,
      activeSummary: buildActiveProfileSummary(profiles)
    };
  }

  getDualSimStatus(): EuiccDualSimInfo {
    if (!this.nativeMod || typeof this.nativeMod.getDualSimStatus !== "function") {
      return {
        ok: false,
        modem: "",
        telemetrySource: "",
        honestSummary: "双卡状态服务未就绪",
        error: getEuiccErrorByKey("napi_unavailable")
      };
    }
    let raw = "";
    try {
      raw = this.sockPath !== undefined
        ? this.nativeMod.getDualSimStatus(this.sockPath)
        : this.nativeMod.getDualSimStatus();
    } catch (_e) {
      return {
        ok: false,
        modem: "",
        telemetrySource: "",
        honestSummary: "双卡服务暂未连接",
        error: getEuiccErrorByKey("bridge_offline")
      };
    }
    const rep = safeJsonParse(raw) as EuiccWireDualSimReply | null;
    if (!rep || rep.ok !== true) {
      const fErr = mapEuiccError({ errText: rep ? rep.err : "bad_reply_json", op: "dual_sim" });
      return {
        ok: false,
        modem: "",
        telemetrySource: "",
        honestSummary: fErr.title,
        error: fErr
      };
    }
    const src = String(rep.telemetry_source || "");
    const slots = Array.isArray(rep.slots) ? rep.slots : [];
    const parts: string[] = [];
    for (let i = 0; i < slots.length; ++i) {
      const s = slots[i];
      const idx = Number(s.slot) === 1 ? "卡槽 2" : "卡槽 1";
      if (!s.present) {
        parts.push(idx + "未插卡");
      } else if (!s.is_euicc) {
        parts.push(idx + "普通卡");
      } else {
        parts.push(idx + "已存 " + String(s.total_profiles || 0) + " 个号码（启用 " + String(s.active_profiles || 0) + " 个）");
      }
    }
    const suffix = src === "euicc_only" ? "（信号强度与制式请以系统状态栏为准）" : "";
    return {
      ok: true,
      modem: String(rep.modem || ""),
      telemetrySource: src,
      honestSummary: (parts.length > 0 ? parts.join("；") : "暂无卡槽状态") + suffix
    };
  }

  private runProfileOp(
    cmd: "enable" | "disable" | "delete",
    slot: number,
    iccid: string,
    refresh: boolean = true
  ): EuiccOpResult {
    const normSlot = slot === 1 ? 1 : 0;
    const vid = validateIccid(iccid);
    if (!vid.ok) {
      return { ok: false, message: vid.error ? vid.error.title : "卡号无效", error: vid.error };
    }
    const payload: Record<string, any> = {
      cmd,
      slot: normSlot,
      iccid: vid.normalized
    };
    if (cmd !== "delete") {
      payload.refresh = refresh ? 1 : 0;
    }
    const { parsed, error } = this.callRpcRaw(payload);
    if (error || !parsed) {
      const err = error || getEuiccErrorByKey("unknown");
      return { ok: false, message: err.title, error: err };
    }
    const rep = parsed as EuiccWireProfileOpReply;
    if (rep.ok !== true || (typeof rep.es10_rc === "number" && rep.es10_rc !== 0)) {
      const fErr = mapEuiccError({ errText: rep.err, rc: rep.rc, es10Rc: rep.es10_rc, op: cmd });
      return { ok: false, message: fErr.title, error: fErr };
    }
    const doneLabel = cmd === "enable"
      ? "号码已启用"
      : (cmd === "disable" ? "号码已停用" : "号码已从实体卡删除");
    return {
      ok: true,
      message: rep.refreshed ? (doneLabel + "，已通知基带刷新网络") : doneLabel,
      refreshed: Boolean(rep.refreshed),
      refreshSeq: Number.isFinite(rep.refresh_seq) ? Number(rep.refresh_seq) : 0,
      nrReattached: Boolean(rep.nr_reattached),
      volteReady: Boolean(rep.volte_ready)
    };
  }

  enableProfile(slot: number, iccid: string, refresh: boolean = true): EuiccOpResult {
    return this.runProfileOp("enable", slot, iccid, refresh);
  }

  disableProfile(slot: number, iccid: string, refresh: boolean = true): EuiccOpResult {
    return this.runProfileOp("disable", slot, iccid, refresh);
  }

  deleteProfile(slot: number, iccid: string, knownProfiles?: EuiccProfileModel[]): EuiccOpResult {
    if (Array.isArray(knownProfiles)) {
      for (let i = 0; i < knownProfiles.length; ++i) {
        if (knownProfiles[i].iccid === iccid && knownProfiles[i].enabled) {
          const err = getEuiccErrorByKey("delete_enabled_forbidden");
          return { ok: false, message: err.title, error: err };
        }
      }
    }
    return this.runProfileOp("delete", slot, iccid, false);
  }

  setNickname(slot: number, iccid: string, nickname: string): EuiccOpResult {
    const normSlot = slot === 1 ? 1 : 0;
    const vid = validateIccid(iccid);
    if (!vid.ok) {
      return { ok: false, message: vid.error ? vid.error.title : "卡号无效", error: vid.error };
    }
    const vn = validateNickname(nickname);
    if (!vn.ok) {
      return { ok: false, message: vn.error ? vn.error.title : "昵称无效", error: vn.error };
    }
    const { parsed, error } = this.callRpcRaw({
      cmd: "set_nickname",
      slot: normSlot,
      iccid: vid.normalized,
      nickname: vn.normalized
    });
    if (error || !parsed) {
      const err = error || getEuiccErrorByKey("unknown");
      return { ok: false, message: err.title, error: err };
    }
    const rep = parsed as EuiccWireSetNicknameReply;
    if (rep.ok !== true || (typeof rep.es10_rc === "number" && rep.es10_rc !== 0)) {
      const fErr = mapEuiccError({ errText: rep.err, rc: rep.rc, es10Rc: rep.es10_rc, op: "set_nickname" });
      return { ok: false, message: fErr.title, error: fErr };
    }
    return { ok: true, message: "昵称已更新为 " + vn.normalized };
  }

  downloadProfile(
    slot: number,
    rawActivationCode: string,
    confirmationCode: string,
    autoEnable: boolean,
    onProgress?: EuiccProgressCallback,
    freeNvramBytes?: number
  ): EuiccDownloadOutcome {
    const normSlot = slot === 1 ? 1 : 0;
    const emit = (phase: EuiccDownloadPhase, step: number, percent: number, label: string): void => {
      if (typeof onProgress === "function") {
        onProgress({ phase, step, totalSteps: 4, percent, label });
      }
    };

    emit("parsing", 1, 10, "正在解析激活码");
    const parsedAc = this.parseActivationCodeWithNative(rawActivationCode);
    if (!parsedAc.ok) {
      const err = parsedAc.error || getEuiccErrorByKey("parse_failed");
      emit("failed", 1, 10, err.title);
      return {
        ok: false,
        phase: "failed",
        needConfirmCode: false,
        installedIccid: "",
        installedIccidMasked: "",
        spn: "",
        txId: "",
        autoEnabled: false,
        notificationSent: false,
        failedStep: 1,
        message: err.title,
        error: err
      };
    }

    const ccCheck = validateConfirmationCode(confirmationCode, parsedAc.confirmCodeRequired);
    if (!ccCheck.ok) {
      const err = ccCheck.error || getEuiccErrorByKey("confirm_code_required");
      if (err.key === "confirm_code_required") {
        emit("awaiting_confirm_code", 1, 20, "等待填写确认码");
        return {
          ok: false,
          phase: "awaiting_confirm_code",
          needConfirmCode: true,
          parsed: parsedAc,
          installedIccid: "",
          installedIccidMasked: "",
          spn: "",
          txId: "",
          autoEnabled: false,
          notificationSent: false,
          failedStep: 1,
          message: err.title,
          error: err
        };
      }
      emit("failed", 1, 20, err.title);
      return {
        ok: false,
        phase: "failed",
        needConfirmCode: parsedAc.confirmCodeRequired || err.key === "confirm_code_invalid",
        parsed: parsedAc,
        installedIccid: "",
        installedIccidMasked: "",
        spn: "",
        txId: "",
        autoEnabled: false,
        notificationSent: false,
        failedStep: 1,
        message: err.title,
        error: err
      };
    }

    /* Client-side pre-flight NVM guard when caller knows card free space */
    if (typeof freeNvramBytes === "number" && Number.isFinite(freeNvramBytes) && freeNvramBytes < EUICC_NVRAM_CRITICAL_BYTES) {
      const err = getEuiccErrorByKey("insufficient_nvram");
      emit("failed", 1, 20, err.title);
      return {
        ok: false,
        phase: "failed",
        needConfirmCode: false,
        parsed: parsedAc,
        installedIccid: "",
        installedIccidMasked: "",
        spn: "",
        txId: "",
        autoEnabled: false,
        notificationSent: false,
        failedStep: 1,
        message: err.title,
        error: err
      };
    }

    emit("authenticating", 2, 35, "正在与运营商双向鉴权");
    const reqPayload: Record<string, any> = {
      cmd: "download",
      slot: normSlot,
      ac: parsedAc.rawNormalized,
      auto_enable: autoEnable ? 1 : 0
    };
    if (ccCheck.normalized.length > 0) {
      reqPayload.cc = ccCheck.normalized;
    }

    const { parsed, error } = this.callRpcRaw(reqPayload);
    if (error || !parsed) {
      const err = error || getEuiccErrorByKey("download_interrupted");
      emit("failed", 2, 35, err.title);
      return {
        ok: false,
        phase: "failed",
        needConfirmCode: false,
        parsed: parsedAc,
        installedIccid: "",
        installedIccidMasked: "",
        spn: "",
        txId: "",
        autoEnabled: false,
        notificationSent: false,
        failedStep: 2,
        message: err.title,
        error: err
      };
    }

    const rep = parsed as EuiccWireDownloadReply;
    const step = Number.isFinite(rep.step) ? Math.max(1, Math.min(4, Number(rep.step))) : 1;
    if (rep.ok !== true) {
      const fErr = mapEuiccError({ errText: rep.err, rc: rep.rc, step, op: "download" });
      const failPct = Number.isFinite(rep.pct) ? Math.max(10, Math.min(95, Number(rep.pct))) : (step * 22);
      emit("failed", step, failPct, fErr.title);
      return {
        ok: false,
        phase: "failed",
        needConfirmCode: fErr.key === "confirm_code_rejected",
        parsed: parsedAc,
        installedIccid: "",
        installedIccidMasked: "",
        spn: String(rep.spn || ""),
        txId: String(rep.tx_id || ""),
        autoEnabled: false,
        notificationSent: false,
        failedStep: step,
        message: fErr.title,
        error: fErr
      };
    }

    emit("downloading", 3, 65, "已获取号码配置包");
    emit("writing", 3, 85, "已写入实体 eSIM 卡");
    emit("completed", 4, 100, "写卡完成");

    const installedIccid = String(rep.iccid || "");
    const masked = maskIdentifier(installedIccid, 4, 4);
    const spn = String(rep.spn || "");
    return {
      ok: true,
      phase: "completed",
      needConfirmCode: false,
      parsed: parsedAc,
      installedIccid,
      installedIccidMasked: masked,
      spn,
      txId: String(rep.tx_id || ""),
      autoEnabled: Boolean(rep.auto_enabled),
      notificationSent: Boolean(rep.notification_sent),
      failedStep: 0,
      message: rep.auto_enabled ? "新号码已写入并启用" : "新号码已写入实体卡"
    };
  }
}
