/* SPDX-License-Identifier: Apache-2.0
 * TypeScript declarations for HarmonyOS NEXT 7.0 (.130 SP10) built-in NAPI module
 * "@ohos:hmos_fusion_manager_napi" (/system/lib64/module/libhmos_fusion_manager_napi.z.so).
 *
 * All enum values, interface fields, parameter counts, and Promise return shapes are
 * verified directly against .130 SP10 libhmos_fusion_manager_napi.z.so disassembly.
 */
declare module "@ohos:hmos_fusion_manager_napi" {
  export enum OsType {
    HMOS_ENV = 0,
    LINUX_ENV = 1,
    OSTYPE_COUNT = 2
  }

  export enum SourceType {
    TYPE_DROI = 0,
    TYPE_ABOARD = 1,
    TYPE_COUNT = 3
  }

  export enum AutoStartMode {
    AUTO_START_ON = 2,
    AUTO_START_OFF = 3,
    AUTO_START_NONE = 4
  }

  export enum ContainerStatus {
    STARTED = 0,
    STOPPED = 1,
    STATUS_REBOOT_DEVICE = 2,
    STATUS_UPDATE_IMAGE = 3,
    STATUS_FACTORY_RESET = 4
  }

  export enum RecoveryOperation {
    OPERATION_GO = 0,
    OPERATION_REBOOT_DEVICE = 2,
    OPERATION_UPDATE_IMAGE = 3,
    OPERATION_FACTORY_RESET = 4
  }

  export enum StopContainerReason {
    STOP_REASON_IDLE = 1,
    STOP_REASON_MANUAL_CLEAN = 2,
    STOP_REASON_HIGH_TMPER_AND_LOAD = 3,
    STOP_REASON_FREEZE_LOAD_ABNORMAL = 4,
    STOP_REASON_LOW_MEM = 5,
    STOP_REASON_FREEZE_FAIL = 6,
    STOP_REASON_BUSINESS_CONFILICT = 7,
    STOP_REASON_CLOSE_PRIVACE_AGREEMENT = 8,
    STOP_REASON_SWITCH_USER = 10,
    STOP_REASON_OTHER = 100
  }

  export enum RoidtEnvState {
    ROIDT_ENV_START = 0,
    ROIDT_ENV_END = 1
  }

  export interface PrivacyRecord {
    protocolVersion: string;
    imageVersion: string;
    protocolType: number;
    operation?: number;
    wlanAutoUpdate?: number;
  }

  export interface PrivacyStatusResult {
    protocolVersion: string;
    operation: number;
  }

  export interface PrepareEnvCallback {
    notifyFusionEnvStateChange: (state: number) => void;
  }

  export interface PrepareOption {
    envFlags: number;
    netType?: number;
    userId?: number;
    privacyProtocol?: string;
    userProtocol?: string;
  }

  /* Verified against .130 SP10 /system/lib64/module/libhmos_fusion_manager_napi.z.so:
   * exports transferApk (0x8aa7) and transferApkV2 (0x9899), marshalling FileInfo
   * { uuid, fileFd, cloudProfileFd? } into transaction 22 (BundleBrokerInfoManager::TransferInstall). */
  export interface TransferApkFileInfo {
    uuid: string;
    fileFd: number;
    cloudProfileFd?: number;
  }

  export type TransferApkCallback = (errCode: number, result?: any) => void;

  export interface HmosFusionManagerNapi {
    readonly OsType: typeof OsType;
    readonly SourceType: typeof SourceType;
    readonly AutoStartMode: typeof AutoStartMode;
    readonly ContainerStatus: typeof ContainerStatus;
    readonly RecoveryOperation: typeof RecoveryOperation;
    readonly StopContainerReason: typeof StopContainerReason;
    readonly RoidtEnvState: typeof RoidtEnvState;

    setPrivacyStatusV2(record: PrivacyRecord, sourceType: SourceType | number): Promise<number>;
    getPrivacyStatusV2(protocolType: number, sourceType: SourceType | number): Promise<PrivacyStatusResult>;
    getLastValidPrivacyStatus(protocolType: number, sourceType: SourceType | number): Promise<PrivacyStatusResult>;
    prepareEnvAsync(
      osType: OsType | number,
      callback: PrepareEnvCallback,
      option: PrepareOption
    ): Promise<number>;
    startContainer(osType: OsType | number): Promise<number>;
    stopContainer(
      osType: OsType | number,
      reason?: StopContainerReason | number,
      isForce?: boolean
    ): Promise<number>;
    getRunningStatus(osType: OsType | number): Promise<number>;
    getEnvState(osType: OsType | number): Promise<number>;
    transferApk?(fileInfo: TransferApkFileInfo, cb: TransferApkCallback): number | void;
    transferApkV2?(fileInfo: TransferApkFileInfo, extra: string, cb: TransferApkCallback): number | void;
  }

  const hmosFusionManager: HmosFusionManagerNapi;
  export default hmosFusionManager;
}
