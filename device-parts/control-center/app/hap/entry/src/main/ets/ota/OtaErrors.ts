/* SPDX-License-Identifier: Apache-2.0
 * OtaErrors.ts - Unified 24-item friendly Chinese error catalog for
 * SoftwareUpdateUIExtension (strictly aligned with Wave O2-A dijun_ota_daemon).
 *
 * STRICT RULE: Never leak raw numeric error codes, rc=, errno=, HTTP status digits,
 * socket paths, or internal engineering tokens to user-facing copy.
 */
import type { OtaErrorCode } from "../../types/ota_ipc";

export type OtaErrorCategory =
  | "none"
  | "ipc"
  | "package"
  | "security"
  | "storage"
  | "hardware"
  | "state"
  | "network";

export interface OtaFriendlyError {
  code: OtaErrorCode;
  category: OtaErrorCategory;
  title: string;
  message: string;
  suggestion: string;
}

export const OTA_ERROR_CODES: readonly OtaErrorCode[] = [
  "none",
  "busy",
  "unauthorized",
  "invalid_request",
  "invalid_path",
  "pkg_not_found",
  "sig_verify_failed",
  "merkle_mismatch",
  "rollback_blocked",
  "cross_key_missing_atomic",
  "blacklist_blocked",
  "super_extent_overlap",
  "super_space_insufficient",
  "thermal_overheat",
  "low_battery",
  "boot_ctrl_failed",
  "io_error",
  "cancelled",
  "not_ready_for_reboot",
  "daemon_offline",
  "timeout",
  "checksum_mismatch",
  "download_failed",
  "invalid_manifest"
] as const;

const OTA_ERROR_CATALOG: Record<OtaErrorCode, OtaFriendlyError> = {
  none: {
    code: "none",
    category: "none",
    title: "运行正常",
    message: "当前未检测到系统更新异常。",
    suggestion: ""
  },
  busy: {
    code: "busy",
    category: "state",
    title: "更新任务正在进行",
    message: "后台已有校验或刷写任务正在执行，暂无法同时启动新任务。",
    suggestion: "请等待当前任务完成，或先取消后再重新操作。"
  },
  unauthorized: {
    code: "unauthorized",
    category: "security",
    title: "访问权限不足",
    message: "当前页面未获得执行系统更新所需的系统授权。",
    suggestion: "请从系统设置的软件更新入口重新打开本页面。"
  },
  invalid_request: {
    code: "invalid_request",
    category: "ipc",
    title: "更新请求格式无效",
    message: "提交的更新指令或地址包含异常内容，已被安全拦截。",
    suggestion: "请检查输入的更新源地址或本地安装包路径后重试。"
  },
  invalid_path: {
    code: "invalid_path",
    category: "package",
    title: "安装包路径不合规",
    message: "仅支持选择本地绝对路径且扩展名为 .sota 的系统更新包。",
    suggestion: "请重新选择合法位置保存的完整 .sota 更新包。"
  },
  pkg_not_found: {
    code: "pkg_not_found",
    category: "package",
    title: "未找到更新包",
    message: "指定位置不存在对应的系统更新包，可能已被移动或删除。",
    suggestion: "请重新下载更新包或重新选择本地安装包。"
  },
  sig_verify_failed: {
    code: "sig_verify_failed",
    category: "security",
    title: "更新包签名校验未通过",
    message: "该更新包未能通过系统高强度数字签名验证，已被拒绝安装。",
    suggestion: "请勿安装来源不明或已篡改的更新包，建议重新从可信更新源下载。"
  },
  merkle_mismatch: {
    code: "merkle_mismatch",
    category: "security",
    title: "分块完整性校验失败",
    message: "更新包内的数据分块与完整性摘要不一致，可能已损坏。",
    suggestion: "请清理当前安装包后重新下载，切勿强制刷写。"
  },
  rollback_blocked: {
    code: "rollback_blocked",
    category: "security",
    title: "已阻止降级或旧版回放",
    message: "目标更新包版本低于当前系统或未满足最低安全基线要求，已安全拦截。",
    suggestion: "请选择高于当前系统版本且符合安全基线的最新更新包。"
  },
  cross_key_missing_atomic: {
    code: "cross_key_missing_atomic",
    category: "security",
    title: "跨密钥更新包不完整",
    message: "检测到签名密钥变更，但该安装包缺少原子切换所需的全部五个基础分区与系统镜像。",
    suggestion: "请获取完整的跨密钥全量更新包后再试。"
  },
  blacklist_blocked: {
    code: "blacklist_blocked",
    category: "security",
    title: "已拦截受保护分区写入",
    message: "更新包尝试触碰底层引导或只读校准分区，已被安全策略直接阻止。",
    suggestion: "请立即删除该异常安装包并联系发行方核实。"
  },
  super_extent_overlap: {
    code: "super_extent_overlap",
    category: "storage",
    title: "系统分区映射存在重叠风险",
    message: "检测到双槽系统分区物理区间存在交叠，继续写入可能影响当前系统。",
    suggestion: "当前设备不支持直接在线热更，请改用官方完整线刷流程处理分区布局。"
  },
  super_space_insufficient: {
    code: "super_space_insufficient",
    category: "storage",
    title: "系统分区空间不足",
    message: "备用系统槽位可用空间不足以容纳目标更新镜像。",
    suggestion: "请确认已获取体积适配的增量或完整更新包后重试。"
  },
  thermal_overheat: {
    code: "thermal_overheat",
    category: "hardware",
    title: "设备温度过高，已中止更新",
    message: "为保护电池与主板安全，系统在高温环境下已暂停或中止本次更新。",
    suggestion: "请拔掉快充并移至阴凉处待机身降温后重新尝试。"
  },
  low_battery: {
    code: "low_battery",
    category: "hardware",
    title: "电量不足，暂不能更新",
    message: "当前剩余电量过低，无法确保更新切换过程中不断电。",
    suggestion: "请连接充电器并将电量充至安全阈值后再继续安装。"
  },
  boot_ctrl_failed: {
    code: "boot_ctrl_failed",
    category: "hardware",
    title: "启动槽位切换配置失败",
    message: "系统未能正确更新下次启动槽位标记，原系统仍保持完好。",
    suggestion: "请勿手动强制断电重启，建议稍后重试并导出诊断日志排查。"
  },
  io_error: {
    code: "io_error",
    category: "storage",
    title: "存储读写出现异常",
    message: "读取更新包或写入备用分区时发生存储异常，本次更新未生效。",
    suggestion: "请检查可用存储空间是否充足，重启后重新尝试。"
  },
  cancelled: {
    code: "cancelled",
    category: "state",
    title: "已取消本次更新",
    message: "您已主动中止当前下载或更新操作，现有系统未受任何影响。",
    suggestion: "如需继续，可重新发起检查或从上次进度继续下载。"
  },
  not_ready_for_reboot: {
    code: "not_ready_for_reboot",
    category: "state",
    title: "尚未就绪，暂不能重启切换",
    message: "更新包尚未完成全部校验与写入步骤，当前不能切换至新系统。",
    suggestion: "请等待页面提示更新就绪后再点击立即重启。"
  },
  daemon_offline: {
    code: "daemon_offline",
    category: "ipc",
    title: "系统更新服务暂未连接",
    message: "当前无法连接到后台系统更新守护服务，暂无法读取设备状态或安装更新。",
    suggestion: "请稍候片刻点击右上角刷新；若持续无法连接，请重启设备后再试。"
  },
  timeout: {
    code: "timeout",
    category: "network",
    title: "操作响应超时",
    message: "等待更新源服务器或后台更新服务响应时间过长，本次操作已自动中止。",
    suggestion: "请确认网络稳定后重试；未完成下载支持断点续传。"
  },
  checksum_mismatch: {
    code: "checksum_mismatch",
    category: "security",
    title: "下载文件校验不一致",
    message: "下载完成的更新包摘要与清单记录不符，已自动丢弃并清理损坏文件。",
    suggestion: "请检查网络环境或确认更新源清单未过期后重新下载。"
  },
  download_failed: {
    code: "download_failed",
    category: "network",
    title: "更新包下载失败",
    message: "从更新源获取更新包时连接中断或服务器未正常响应。",
    suggestion: "请确认更新源地址可访问且网络畅通，点击重试可从断点继续。"
  },
  invalid_manifest: {
    code: "invalid_manifest",
    category: "package",
    title: "更新清单格式无效",
    message: "在线更新源返回的清单数据不完整或不符合版本与安全规范。",
    suggestion: "请核对更新源地址是否指向正确的清单文件并联系源维护者。"
  }
};

export function isOtaErrorCode(value: unknown): value is OtaErrorCode {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(OTA_ERROR_CATALOG, value);
}

export function normalizeOtaErrorCode(raw: unknown): OtaErrorCode {
  if (typeof raw !== "string") return "io_error";
  const key = raw.trim().toLowerCase();
  if (key.length === 0 || key === "ok" || key === "success") return "none";
  if (isOtaErrorCode(key)) return key;
  if (key === "canceled") return "cancelled";
  if (key.indexOf("offline") >= 0 || key.indexOf("connect") >= 0) return "daemon_offline";
  if (key.indexOf("timeout") >= 0 || key.indexOf("timed_out") >= 0) return "timeout";
  if (key.indexOf("sig") >= 0 || key.indexOf("rsa") >= 0) return "sig_verify_failed";
  if (key.indexOf("merkle") >= 0) return "merkle_mismatch";
  if (key.indexOf("rollback") >= 0 || key.indexOf("downgrade") >= 0) return "rollback_blocked";
  if (key.indexOf("cross_key") >= 0 || key.indexOf("atomic") >= 0) return "cross_key_missing_atomic";
  if (key.indexOf("blacklist") >= 0) return "blacklist_blocked";
  if (key.indexOf("overlap") >= 0) return "super_extent_overlap";
  if (key.indexOf("space") >= 0) return "super_space_insufficient";
  if (key.indexOf("thermal") >= 0 || key.indexOf("overheat") >= 0) return "thermal_overheat";
  if (key.indexOf("battery") >= 0) return "low_battery";
  if (key.indexOf("boot_ctrl") >= 0 || key.indexOf("slot") >= 0) return "boot_ctrl_failed";
  if (key.indexOf("checksum") >= 0 || key.indexOf("sha256") >= 0) return "checksum_mismatch";
  if (key.indexOf("manifest") >= 0) return "invalid_manifest";
  if (key.indexOf("download") >= 0) return "download_failed";
  if (key.indexOf("not_found") >= 0) return "pkg_not_found";
  if (key.indexOf("path") >= 0) return "invalid_path";
  if (key.indexOf("perm") >= 0 || key.indexOf("auth") >= 0) return "unauthorized";
  if (key.indexOf("busy") >= 0) return "busy";
  if (key.indexOf("reboot") >= 0) return "not_ready_for_reboot";
  return "io_error";
}

export function getOtaError(code: unknown): OtaFriendlyError {
  const norm = normalizeOtaErrorCode(code);
  return OTA_ERROR_CATALOG[norm];
}

export function getAllOtaErrors(): OtaFriendlyError[] {
  return OTA_ERROR_CODES.map((c) => OTA_ERROR_CATALOG[c]);
}

export function formatOtaErrorBanner(err: OtaFriendlyError): string {
  if (err.code === "none") return "";
  return err.title + "：" + err.message;
}
