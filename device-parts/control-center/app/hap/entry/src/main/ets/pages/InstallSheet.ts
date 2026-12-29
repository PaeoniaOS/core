/* SPDX-License-Identifier: Apache-2.0
 * InstallSheet.ts - Native HarmonyOS 7.0 package installation confirmation sheet.
 * Preserves P1-19 immutable per-page requestId / LocalStorage isolation.
 */
import fileIo from "@ohos:file.fs";
import hilog from "@ohos:hilog";
import { ControlBridge } from "../model/ControlBridge";
import type { InstallPackageResult } from "../model/ControlBridge";
import {
  MAX_INSTALL_STAGE_MODULES,
  claimPendingRequest,
  releaseClaimedForWindowRecreate,
  beginInstallRequestSubmission,
  updateInstallRequestStatus,
  cancelAbilityRequest,
  recordInstallExitMeta,
  markInstallResultDispatched,
  buildInstallExitResult,
  classifyInstallFailure,
  getInstallAbilityContext,
  formatInstallMetaLine
} from "../model/InstallUriBus";
import type { InstallExitResult, InstallRequestRecord } from "../model/InstallUriBus";
import {
  getSafeTopVp,
  getSafeBottomVp,
  getSafeLeftVp,
  getSafeRightVp,
  addSafeAreaListener,
  removeSafeAreaListener,
  getDarkMode,
  addDarkModeListener,
  removeDarkModeListener,
  getThemePalette
} from "../model/SafeAreaBus";
import {
  PAGE_PAD_H,
  CARD_RADIUS,
  TITLE_FP,
  SUBTITLE_FP,
  MAX_FONT_SCALE,
  DIVIDER_STROKE,
  SYS_SYMBOL,
  wordBreakSafe,
  sanitizeUserMessage,
  renderSymbolIcon
} from "../model/NativeUiKit";

declare const ViewPU: any;
declare const LocalStorage: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Stack: any;
declare const Column: any;
declare const Scroll: any;
declare const Image: any;
declare const ImageFit: any;
declare const Text: any;
declare const Button: any;
declare const ButtonType: any;
declare const HorizontalAlign: any;
declare const Alignment: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const TextAlign: any;
declare const TextOverflow: any;
declare const Visibility: any;
declare const BarState: any;
declare const EdgeEffect: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

function extractFileName(uri: string): string {
  if (!uri || uri.length === 0) return "未选择文件";
  const idx = uri.lastIndexOf("/");
  return idx >= 0 && idx + 1 < uri.length ? uri.substring(idx + 1) : uri;
}

function isApkPath(uri: string): boolean {
  const s = String(uri || "").trim().toLowerCase();
  return s.length > 4 && s.substring(s.length - 4) === ".apk";
}

function hasSupportedPkgSuffix(name: string, multiModule: boolean): boolean {
  const low = String(name || "").trim().toLowerCase();
  if (low.length < 5) return false;
  const ext = low.substring(low.length - 4);
  if (multiModule) {
    return ext === ".hap" || ext === ".hsp";
  }
  return ext === ".hap" || ext === ".hsp" || ext === ".app" || ext === ".apk";
}

function isSafeStagedFilename(name: string, multiModule: boolean): boolean {
  if (!name || name.length < 5 || name.length > 180 || name[0] === ".") return false;
  if (name.indexOf("..") >= 0 || name.indexOf("/") >= 0 || name.indexOf("\\") >= 0) return false;
  for (let i = 0; i < name.length; ++i) {
    const c = name.charCodeAt(i);
    const ok = (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) ||
      (c >= 0x30 && c <= 0x39) || c === 0x2e || c === 0x5f || c === 0x2d;
    if (!ok) return false;
  }
  return hasSupportedPkgSuffix(name, multiModule);
}

function decodeUriBasename(uri: string): string {
  const s = String(uri || "").trim();
  const idx = s.lastIndexOf("/");
  const raw = idx >= 0 && idx + 1 < s.length ? s.substring(idx + 1) : s;
  try {
    return decodeURIComponent(raw);
  } catch (_e) {
    return raw;
  }
}

export function isAuthorizedSandboxFileUri(uri: string): boolean {
  const s = String(uri || "").trim();
  if (s.length <= 8 || s.substring(0, 7).toLowerCase() !== "file://") return false;
  /* Explicitly exclude empty-authority file:///... (e.g. file:///storage/...) so native
   * control_bridge & AnCoFusionBridge paths continue handling local storage .hap/.apk files. */
  if (s.charCodeAt(7) === 0x2f) return false;
  const slashIdx = s.indexOf("/", 7);
  if (slashIdx <= 7 || slashIdx + 1 >= s.length) return false;
  const authority = s.substring(7, slashIdx).trim().toLowerCase();
  if (authority.length === 0 || authority === "docs" || authority === "media") return false;
  return true;
}

function shouldUseFdStagedInstall(rec: InstallRequestRecord): boolean {
  if (rec.streamUriConflict || rec.urisOverflow || rec.orderedFilesOverflow) return true;
  if (rec.isMultiModule) return true;
  if (Array.isArray(rec.uris) && (rec.uris.length > 1 || rec.uris.length > MAX_INSTALL_STAGE_MODULES)) return true;
  if (Array.isArray(rec.orderedFiles) && rec.orderedFiles.length > MAX_INSTALL_STAGE_MODULES) return true;
  if (isAuthorizedSandboxFileUri(rec.uri)) return true;
  if (Array.isArray(rec.uris)) {
    for (let i = 0; i < rec.uris.length; ++i) {
      if (isAuthorizedSandboxFileUri(rec.uris[i])) return true;
    }
  }
  return false;
}

function storageHasKey(ls: any, key: string): boolean {
  if (!ls || typeof ls !== "object") return false;
  if (typeof ls.has === "function") {
    try {
      return Boolean(ls.has(key));
    } catch (_eHas) {
    }
  }
  if (typeof ls.get === "function") {
    try {
      return ls.get(key) !== undefined;
    } catch (_eGet) {
    }
  }
  return false;
}

function storageHasInstallBindingKey(ls: any): boolean {
  return storageHasKey(ls, "boundInstallRequestId") ||
    storageHasKey(ls, "boundInstallAbilityId") ||
    storageHasKey(ls, "abilityInstanceId");
}

export class InstallSheet extends ViewPU {
  private bridge: ControlBridge;
  private obsList: any[];
  private disposed: boolean = false;
  /* P1-19: Immutable per-page request binding so concurrent opens NEVER hijack confirmation */
  private readonly boundRequestId: string;
  private readonly boundOwnerAbilityId: string;
  private readonly storageOwnerAbilityId: string;
  private readonly boundHandoverGen: number;
  private readonly boundUri: string;
  private readonly boundFileName: string;
  private readonly boundAppName: string;
  private readonly boundSourceDisplayName: string;
  private readonly boundIconUri: string;
  private readonly boundMetaLine: string;
  private readonly boundIsMulti: boolean;
  private readonly boundModuleCount: number;
  private readonly hasValidRequest: boolean;
  private explicitlyCancelled: boolean = false;
  private closing: boolean = false;
  private lastFailureCode: number = -1;
  private lastFailureReason: string = "";
  private safeAreaListener: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private darkModeListener: ((dark: boolean) => void) | undefined = undefined;
  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __darkMode: any;
  private __appName: any;
  private __metaLine: any;
  private __sourceLabel: any;
  private __iconLoadFailed: any;
  private __busy: any;
  private __completed: any;
  private __installFailed: any;
  private __isError: any;
  private __statusMsg: any;
  private __techDetail: any;
  private __showTechDetail: any;

  constructor(parent: any, params: any, localStorage: any = undefined, elmtId: number = -1, extraInfo: any = undefined) {
    super(parent, localStorage, elmtId, extraInfo);
    this.bridge = new ControlBridge();
    this.obsList = [];
    this.__safeTopVp = this.mkObs(getSafeTopVp());
    this.__safeBottomVp = this.mkObs(getSafeBottomVp());
    this.__safeLeftVp = this.mkObs(getSafeLeftVp());
    this.__safeRightVp = this.mkObs(getSafeRightVp());
    this.__darkMode = this.mkObs(getDarkMode());

    /* P1-19: Strict deterministic per-page binding priority:
     * 1) Explicit params.requestId -> atomic claim by ID
     * 2) Probe [argStorage, params?.localStorage, ctxSharedStorage, LocalStorage.getShared(), this.localStorage_]
     *    in order: skip completely empty default storages lacking install-binding keys,
     *    but STOP immediately (Fail-Closed, NEVER fall back further or to FIFO!) on the first
     *    storage that explicitly contains boundInstallRequestId / boundInstallAbilityId / abilityInstanceId.
     * 3) Only when NO candidate storage declares any install-binding key -> atomic FIFO claimPendingRequest(). */
    let ctxSharedStorage: any = undefined;
    try {
      if (typeof (this as any).getUIContext === "function") {
        const uiCtx = (this as any).getUIContext();
        if (uiCtx && typeof uiCtx.getSharedLocalStorage === "function") {
          ctxSharedStorage = uiCtx.getSharedLocalStorage();
        }
      }
    } catch (_eCtxLs) {
    }
    let globalSharedStorage: any = undefined;
    try {
      if (typeof LocalStorage !== "undefined" && typeof LocalStorage.getShared === "function") {
        globalSharedStorage = LocalStorage.getShared();
      }
    } catch (_eSharedLs) {
    }
    const candidates: Array<{ tag: string; ls: any }> = [
      { tag: "arg", ls: localStorage },
      { tag: "params", ls: params && params.localStorage },
      { tag: "ctx", ls: ctxSharedStorage },
      { tag: "shared", ls: globalSharedStorage },
      { tag: "self", ls: (this as any).localStorage_ }
    ];
    let selectedStorage: any = undefined;
    let selectedTag = "none";
    const seenStorages: any[] = [];
    for (let i = 0; i < candidates.length; ++i) {
      const cand = candidates[i].ls;
      if (!cand || typeof cand !== "object") continue;
      if (seenStorages.indexOf(cand) >= 0) continue;
      seenStorages.push(cand);
      if (storageHasInstallBindingKey(cand)) {
        selectedStorage = cand;
        selectedTag = candidates[i].tag;
        break;
      }
    }
    let boundRec: InstallRequestRecord | undefined = undefined;
    const explicit = params && typeof params.requestId === "string" ? params.requestId.trim() : undefined;
    let hasReqIdInStorage = false;
    let storageOwner = "";
    if (selectedStorage) {
      let id: any = undefined;
      let owner: any = undefined;
      try {
        id = typeof selectedStorage.get === "function" ? selectedStorage.get("boundInstallRequestId") : undefined;
      } catch (_eId) {
      }
      try {
        owner = typeof selectedStorage.get === "function"
          ? (selectedStorage.get("abilityInstanceId") ?? selectedStorage.get("boundInstallAbilityId"))
          : undefined;
      } catch (_eOwner) {
      }
      if (typeof owner === "string") {
        storageOwner = owner.trim();
      }
      hasReqIdInStorage = (typeof id === "string" && id.trim().length > 0);
      if (typeof id === "string" && (explicit === undefined || explicit === id)) {
        boundRec = claimPendingRequest(id, typeof owner === "string" ? owner : undefined);
      }
    } else {
      boundRec = claimPendingRequest(explicit);
    }
    this.boundRequestId = boundRec ? boundRec.requestId : "";
    this.boundOwnerAbilityId = boundRec ? boundRec.abilityInstanceId : "";
    this.storageOwnerAbilityId = storageOwner;
    this.boundHandoverGen = boundRec ? boundRec.handoverGen : 0;
    this.boundUri = boundRec ? boundRec.uri : "";
    this.boundFileName = boundRec ? boundRec.fileName : extractFileName(this.boundUri);
    this.boundIsMulti = Boolean(boundRec && boundRec.isMultiModule);
    const ordLen = (boundRec && Array.isArray(boundRec.orderedFiles)) ? boundRec.orderedFiles.length : 0;
    const uriLen = (boundRec && Array.isArray(boundRec.uris)) ? boundRec.uris.length : 0;
    const hasPrecheckConflict = Boolean(boundRec && boundRec.streamUriConflict);
    const hasPrecheckOverflow = Boolean(
      boundRec && (
        boundRec.urisOverflow ||
        boundRec.orderedFilesOverflow ||
        uriLen > MAX_INSTALL_STAGE_MODULES ||
        ordLen > MAX_INSTALL_STAGE_MODULES
      )
    );
    this.boundModuleCount = ordLen > 0 ? ordLen : uriLen;
    this.boundAppName = boundRec
      ? (boundRec.displayName || boundRec.appName || this.boundFileName)
      : "未接收到安装包";
    this.boundSourceDisplayName = boundRec ? (boundRec.sourceDisplayName || "未知来源") : "";
    this.boundIconUri = boundRec ? (boundRec.appIconBase64 || "") : "";
    this.boundMetaLine = boundRec
      ? formatInstallMetaLine(
          boundRec.versionName || "",
          boundRec.fileSizeBytes || 0,
          this.boundIsMulti,
          this.boundModuleCount
        )
      : "";
    this.hasValidRequest = (
      this.boundRequestId.length > 0 &&
      this.boundUri.length > 0 &&
      !hasPrecheckConflict &&
      !hasPrecheckOverflow
    );
    try {
      hilog.info(
        0xD148,
        "DeviceServices",
        "InstallSheet bind src=%{public}s hasArg=%{public}d hasCtxLs=%{public}d hasSharedLs=%{public}d hasReqId=%{public}d bound=%{public}d multi=%{public}d icon=%{public}d",
        selectedTag,
        localStorage ? 1 : 0,
        ctxSharedStorage ? 1 : 0,
        globalSharedStorage ? 1 : 0,
        hasReqIdInStorage ? 1 : 0,
        this.hasValidRequest ? 1 : 0,
        this.boundIsMulti ? 1 : 0,
        this.boundIconUri.length > 0 ? 1 : 0
      );
    } catch (_eLog) {
    }

    const initFailReason = hasPrecheckConflict
      ? "STREAM_URI_CONFLICT"
      : (hasPrecheckOverflow
        ? "MODULE_COUNT_OVERFLOW"
        : (this.hasValidRequest ? "" : "INVALID_REQUEST"));
    if (!this.hasValidRequest) {
      this.lastFailureCode = -22;
      this.lastFailureReason = initFailReason;
      if (this.boundRequestId.length > 0) {
        recordInstallExitMeta(this.boundRequestId, -22, initFailReason);
      }
    }
    this.__appName = this.mkObs(this.boundAppName);
    this.__metaLine = this.mkObs(this.boundMetaLine);
    this.__sourceLabel = this.mkObs(this.boundSourceDisplayName);
    this.__iconLoadFailed = this.mkObs(false);
    this.__busy = this.mkObs(false);
    this.__completed = this.mkObs(false);
    this.__installFailed = this.mkObs(!this.hasValidRequest);
    this.__isError = this.mkObs(!this.hasValidRequest);
    this.__showTechDetail = this.mkObs(false);
    this.__techDetail = this.mkObs(
      !this.hasValidRequest ? ("原因: " + initFailReason + "  返回值: -22") : ""
    );
    this.__statusMsg = this.mkObs(
      hasPrecheckConflict
        ? "安装包主文件与授权列表不一致，已中止"
        : (hasPrecheckOverflow
          ? "单次安装模块数量超过上限，已中止"
          : (this.hasValidRequest ? "" : "未接收到安装包，请返回重试"))
    );
    this.safeAreaListener = (topVp: number, botVp: number, leftVp: number, rightVp: number) => {
      if (!this.disposed) {
        this.__safeTopVp.set(topVp);
        this.__safeBottomVp.set(botVp);
        this.__safeLeftVp.set(leftVp);
        this.__safeRightVp.set(rightVp);
      }
    };
    addSafeAreaListener(this.safeAreaListener);
    this.darkModeListener = (dark: boolean) => {
      if (!this.disposed) {
        this.__darkMode.set(dark);
      }
    };
    addDarkModeListener(this.darkModeListener);
    this.setInitiallyProvidedValue(params);
    this.finalizeConstruction();
  }

  private mkObs(v: any): any {
    const p = new ObservedPropertySimplePU(v, this, "");
    this.obsList.push(p);
    return p;
  }

  setInitiallyProvidedValue(_params: any): void {}
  updateStateVars(_params: any): void {}

  purgeVariableDependenciesOnElmtId(rmElmtId: number): void {
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].purgeDependencyOnElmtId(rmElmtId);
    }
  }

  aboutToDisappear(): void {
    this.disposed = true;
    if (!this.explicitlyCancelled && this.boundRequestId.length > 0) {
      releaseClaimedForWindowRecreate(
        this.boundRequestId,
        this.boundOwnerAbilityId,
        this.boundHandoverGen
      );
    }
    removeSafeAreaListener(this.safeAreaListener);
    removeDarkModeListener(this.darkModeListener);
  }

  aboutToBeDeleted(): void {
    this.disposed = true;
    if (!this.explicitlyCancelled && this.boundRequestId.length > 0) {
      releaseClaimedForWindowRecreate(
        this.boundRequestId,
        this.boundOwnerAbilityId,
        this.boundHandoverGen
      );
    }
    removeSafeAreaListener(this.safeAreaListener);
    removeDarkModeListener(this.darkModeListener);
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    SubscriberManager.Get().delete(this.id__());
    this.aboutToBeDeletedInternal();
  }

  private resolveAbilityContext(): any {
    try {
      if (typeof (this as any).getUIContext === "function") {
        const uiCtx = (this as any).getUIContext();
        if (uiCtx && typeof uiCtx.getHostContext === "function") {
          const hostCtx = uiCtx.getHostContext();
          if (hostCtx && (typeof hostCtx.terminateSelfWithResult === "function" ||
                          typeof hostCtx.terminateSelf === "function")) {
            return hostCtx;
          }
        }
      }
    } catch (_eCtx) {
    }
    const owner = this.boundOwnerAbilityId.length > 0
      ? this.boundOwnerAbilityId
      : this.storageOwnerAbilityId;
    if (owner.length > 0) {
      return getInstallAbilityContext(owner);
    }
    return undefined;
  }

  private buildExitResult(): InstallExitResult {
    if (Boolean(this.__completed.get())) {
      return buildInstallExitResult("installed", 0, "", this.boundRequestId);
    }
    if (Boolean(this.__installFailed.get())) {
      return buildInstallExitResult(
        "failed",
        this.lastFailureCode,
        this.lastFailureReason,
        this.boundRequestId
      );
    }
    return buildInstallExitResult("cancelled", -1, "", this.boundRequestId);
  }

  private invokeTerminateSelfFallback(ctx: any): void {
    try {
      if (ctx && typeof ctx.terminateSelf === "function") {
        const p = ctx.terminateSelf();
        if (p && typeof p.catch === "function") {
          p.catch(() => {});
        }
      }
    } catch (_eFb) {
    }
  }

  private closeSheetWindow(): void {
    if (this.closing) return;
    const ctx = this.resolveAbilityContext();
    if (!ctx) return;
    const exitRes = this.buildExitResult();
    if (typeof ctx.terminateSelfWithResult === "function") {
      this.closing = true;
      if (this.boundRequestId.length > 0 && !markInstallResultDispatched(this.boundRequestId)) {
        return;
      }
      let started = false;
      try {
        const p = ctx.terminateSelfWithResult({
          resultCode: exitRes.resultCode,
          want: {
            parameters: {
              status: exitRes.status,
              rc: exitRes.rc,
              reason: exitRes.reason,
              requestId: exitRes.requestId
            }
          }
        });
        started = true;
        if (p && typeof p.catch === "function") {
          p.catch(() => {
            this.invokeTerminateSelfFallback(ctx);
          });
        }
      } catch (_eClose) {
        if (!started) {
          this.invokeTerminateSelfFallback(ctx);
        }
      }
      return;
    }
    if (typeof ctx.terminateSelf === "function") {
      this.closing = true;
      if (this.boundRequestId.length > 0) {
        markInstallResultDispatched(this.boundRequestId);
      }
      this.invokeTerminateSelfFallback(ctx);
    }
  }

  onBackPress(): boolean {
    if (Boolean(this.__busy.get())) {
      return true;
    }
    this.cancelInstall();
    return this.closing;
  }

  cancelInstall(): void {
    if (this.__busy.get()) return;
    if (this.boundRequestId.length > 0 &&
        !this.__completed.get() &&
        !this.__installFailed.get()) {
      this.explicitlyCancelled = true;
      if (this.boundOwnerAbilityId.length > 0) {
        cancelAbilityRequest(this.boundRequestId, this.boundOwnerAbilityId, true);
      } else {
        updateInstallRequestStatus(this.boundRequestId, "cancelled");
      }
      if (!this.disposed) {
        this.__isError.set(false);
        this.__statusMsg.set("已取消本次安装");
      }
    }
    this.closeSheetWindow();
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  getBoundRequestId(): string {
    return this.boundRequestId;
  }

  getBoundUri(): string {
    return this.boundUri;
  }

  getDisplayAppName(): string {
    return this.boundAppName;
  }

  getDisplaySourceName(): string {
    return this.boundSourceDisplayName;
  }

  getDisplayMetaLine(): string {
    return this.boundMetaLine;
  }

  isConfirmEnabled(): boolean {
    return this.hasValidRequest &&
      !Boolean(this.__busy.get()) &&
      !Boolean(this.__installFailed.get());
  }

  private async runFdStagedInstallAsync(rec: InstallRequestRecord): Promise<InstallPackageResult> {
    if (rec.streamUriConflict) {
      return { ok: false, code: -22, message: "安装包主文件与授权列表不一致，已中止" };
    }
    const orderedFiles = Array.isArray(rec.orderedFiles) ? rec.orderedFiles : [];
    const uris: string[] = (Array.isArray(rec.uris) && rec.uris.length > 0)
      ? rec.uris.slice()
      : (rec.uri && hasSupportedPkgSuffix(decodeUriBasename(rec.uri), rec.isMultiModule) ? [rec.uri] : []);
    if (rec.urisOverflow || rec.orderedFilesOverflow ||
        uris.length > MAX_INSTALL_STAGE_MODULES ||
        orderedFiles.length > MAX_INSTALL_STAGE_MODULES) {
      return { ok: false, code: -22, message: "单次安装模块数量超过上限，已中止" };
    }
    if (uris.length === 0) {
      return { ok: false, code: -22, message: "缺少逐文件读取授权，请更新来源应用后重试" };
    }
    if (orderedFiles.length > 0 && orderedFiles.length !== uris.length) {
      return { ok: false, code: -22, message: "安装包模块清单与授权文件数量不一致，已中止" };
    }
    const isMultiBatch = uris.length > 1 || rec.isMultiModule;
    const filenames: string[] = [];
    const seenLower: Set<string> = new Set();
    for (let i = 0; i < uris.length; ++i) {
      const base = decodeUriBasename(uris[i]);
      const expected = orderedFiles.length === uris.length ? orderedFiles[i] : base;
      if (!expected || !isSafeStagedFilename(expected, isMultiBatch) || (base.length > 0 && base !== expected)) {
        return { ok: false, code: -22, message: "安装包文件名校验未通过，已中止" };
      }
      const low = expected.toLowerCase();
      if (seenLower.has(low)) {
        return { ok: false, code: -17, message: "安装包列表中存在重复模块文件，已中止" };
      }
      seenLower.add(low);
      filenames.push(expected);
    }

    if (!fileIo || typeof fileIo.openSync !== "function") {
      return { ok: false, code: -38, message: "系统文件授权读取能力不可用，无法打开安装包" };
    }
    const readOnlyMode = (fileIo.OpenMode && typeof fileIo.OpenMode.READ_ONLY === "number")
      ? fileIo.OpenMode.READ_ONLY
      : 0;
    const openedFiles: any[] = [];
    const fds: number[] = [];
    try {
      for (let i = 0; i < uris.length; ++i) {
        let opened: any = undefined;
        try {
          opened = fileIo.openSync(uris[i], readOnlyMode);
        } catch (openErr: any) {
          const ec = (openErr && typeof openErr.code === "number") ? openErr.code : -13;
          try {
            hilog.error(
              0xD148,
              "DeviceServices",
              "InstallSheet openSync failed idx=%{public}d total=%{public}d code=%{public}d",
              i,
              uris.length,
              Number(ec)
            );
          } catch (_eLog) {
          }
          return {
            ok: false,
            code: ec,
            message: "无法读取已授权的安装包文件，请确认文件存在且已授予读取权限"
          };
        }
        const fdVal = (opened && typeof opened.fd === "number") ? opened.fd : -1;
        if (fdVal < 0) {
          if (opened !== undefined) {
            try {
              if (typeof fileIo.closeSync === "function") fileIo.closeSync(opened);
            } catch (_eC) {
            }
          }
          return { ok: false, code: -9, message: "打开授权安装包返回无效文件句柄，已中止" };
        }
        openedFiles.push(opened);
        fds.push(fdVal);
      }
      return await this.bridge.installStagedFdsAsync(fds, filenames);
    } finally {
      for (let i = openedFiles.length - 1; i >= 0; --i) {
        try {
          if (fileIo && typeof fileIo.closeSync === "function") {
            fileIo.closeSync(openedFiles[i]);
          }
        } catch (_eClose) {
        }
      }
    }
  }

  private confirmInstallAsync(): void {
    if (this.__busy.get()) return;
    if (this.__completed.get()) {
      this.closeSheetWindow();
      return;
    }
    /* P1-19: Atomically verify & lock single-submission state by boundRequestId. */
    const guard = beginInstallRequestSubmission(this.boundRequestId);
    if (!guard.ok || !guard.record || guard.record.uri.length === 0) {
      if (this.boundRequestId.length > 0) {
        if (guard.ok) {
          /* Submission transitioned record to installing before empty-URI rejection; mark failed. */
          updateInstallRequestStatus(this.boundRequestId, "failed", -22, "REQUEST_REJECTED");
        } else if (guard.record && guard.record.status === "pending") {
          recordInstallExitMeta(this.boundRequestId, -22, "REQUEST_REJECTED");
        }
      }
      this.lastFailureCode = -22;
      this.lastFailureReason = "REQUEST_REJECTED";
      this.__installFailed.set(true);
      this.__isError.set(true);
      this.__showTechDetail.set(false);
      this.__techDetail.set("原因: REQUEST_REJECTED  返回值: -22");
      this.__statusMsg.set(sanitizeUserMessage(guard.reason || "", "未接收到安装包，请返回重试"));
      return;
    }
    const targetUri = guard.record.uri;
    const nextName = guard.record.displayName || guard.record.appName || this.boundAppName;
    if (nextName.length > 0) {
      this.__appName.set(nextName);
    }
    this.lastFailureCode = -1;
    this.lastFailureReason = "";
    this.__busy.set(true);
    this.__completed.set(false);
    this.__installFailed.set(false);
    this.__isError.set(false);
    this.__showTechDetail.set(false);
    this.__techDetail.set("");
    this.__statusMsg.set("正在安装，请稍候...");

    const p = shouldUseFdStagedInstall(guard.record)
      ? this.runFdStagedInstallAsync(guard.record)
      : (isApkPath(targetUri)
        ? this.bridge.getAnCoFusionBridge().installApkAsync(targetUri, { requestId: this.boundRequestId })
        : this.bridge.installPackageAsync(targetUri));

    p.then((res) => {
      if (res && res.ok) {
        this.lastFailureCode = 0;
        this.lastFailureReason = "";
        if (this.boundRequestId.length > 0) {
          updateInstallRequestStatus(this.boundRequestId, "completed", 0, "");
        }
        if (this.disposed) return;
        this.__busy.set(false);
        this.__completed.set(true);
        this.__installFailed.set(false);
        this.__isError.set(false);
        this.__showTechDetail.set(false);
        this.__techDetail.set("");
        this.__statusMsg.set(sanitizeUserMessage(res.message || "", "安装完成"));
      } else {
        const resObj = res || { ok: false, code: -1, message: "" };
        const rawCode = (typeof resObj.code === "number" && Number.isFinite(resObj.code) && resObj.code !== 0)
          ? Math.trunc(resObj.code)
          : -1;
        const info = classifyInstallFailure(rawCode, resObj.message || "");
        this.lastFailureCode = rawCode;
        this.lastFailureReason = info.reasonCode;
        if (this.boundRequestId.length > 0) {
          updateInstallRequestStatus(this.boundRequestId, "failed", rawCode, info.reasonCode);
        }
        if (this.disposed) return;
        this.__busy.set(false);
        this.__completed.set(false);
        this.__installFailed.set(true);
        this.__isError.set(true);
        this.__showTechDetail.set(false);
        this.__techDetail.set(info.techDetail);
        this.__statusMsg.set(info.userMessage);
      }
    }).catch((err: any) => {
      const rawCode = (err && typeof err.code === "number" && Number.isFinite(err.code) && err.code !== 0)
        ? Math.trunc(err.code)
        : -1;
      const errMsg = typeof err === "string"
        ? err
        : (err && typeof err.message === "string" ? err.message : "");
      const info = classifyInstallFailure(rawCode, errMsg);
      this.lastFailureCode = rawCode;
      this.lastFailureReason = info.reasonCode;
      if (this.boundRequestId.length > 0) {
        updateInstallRequestStatus(this.boundRequestId, "failed", rawCode, info.reasonCode);
      }
      if (!this.disposed) {
        this.__busy.set(false);
        this.__completed.set(false);
        this.__installFailed.set(true);
        this.__isError.set(true);
        this.__showTechDetail.set(false);
        this.__techDetail.set(info.techDetail);
        this.__statusMsg.set(
          info.reasonCode !== "INSTALL_FAILED"
            ? info.userMessage
            : "安装过程出现异常，已自动中止"
        );
      }
    });
  }

  initialRender(): void {
    const getDark = (): boolean => Boolean(this.__darkMode.get());
    const visVisible = (typeof Visibility !== "undefined" && typeof Visibility.Visible === "number")
      ? Visibility.Visible
      : 0;
    const visNone = (typeof Visibility !== "undefined" && typeof Visibility.None === "number")
      ? Visibility.None
      : 2;

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor(th.pageBg);
    }, Column);

    /* Fixed Top Safe-Area Header */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create();
      Column.width("100%");
      Column.flexShrink(0);
      Column.padding({
        left: PAGE_PAD_H + this.__safeLeftVp.get(),
        right: PAGE_PAD_H + this.__safeRightVp.get(),
        top: this.__safeTopVp.get(),
        bottom: 12
      });
      Column.backgroundColor(th.pageBg);
      Column.border({ width: { bottom: DIVIDER_STROKE }, color: th.divider });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create("安装应用");
      Text.width("100%");
      Text.fontSize(20);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Column.pop();

    this.observeComponentCreation2(() => {
      Scroll.create();
      Scroll.width("100%");
      Scroll.layoutWeight(1);
      Scroll.align(Alignment.TopStart);
      Scroll.clip(true);
      Scroll.scrollBar(BarState.Auto);
      Scroll.edgeEffect(EdgeEffect.Spring);
    }, Scroll);

    this.observeComponentCreation2(() => {
      Column.create({ space: 16 });
      Column.width("100%");
      Column.padding({
        left: PAGE_PAD_H + this.__safeLeftVp.get(),
        right: PAGE_PAD_H + this.__safeRightVp.get(),
        top: 24,
        bottom: this.__safeBottomVp.get() + 24
      });
    }, Column);

    /* Centered App Summary Card */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding({ left: 20, right: 20, top: 28, bottom: 24 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.clip(true);
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    /* App Icon Slot (64x64vp, radius 14vp) with strict data-URI fallback */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const alignCenter = (typeof Alignment !== "undefined" && typeof Alignment.Center === "number")
        ? Alignment.Center
        : 4;
      Stack.create({ alignContent: alignCenter });
      Stack.width(64);
      Stack.height(64);
      Stack.borderRadius(14);
      Stack.backgroundColor(th.iconBlueBg);
      Stack.clip(true);
      Stack.margin({ bottom: 8 });
    }, Stack);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const showFallback = this.boundIconUri.length === 0 || Boolean(this.__iconLoadFailed.get());
      Column.create();
      Column.width(64);
      Column.height(64);
      Column.backgroundColor(th.iconBlueBg);
      Column.borderRadius(14);
      Column.justifyContent(FlexAlign.Center);
      Column.alignItems(HorizontalAlign.Center);
      if (typeof Column.visibility === "function") {
        Column.visibility(showFallback ? visVisible : visNone);
      }
    }, Column);
    renderSymbolIcon(this, getDark, SYS_SYMBOL.square_fill_grid_2x2, 30, (th) => th.iconBlueFg, 1.0);
    Column.pop();

    if (this.boundIconUri.length > 0) {
      /* Toggle visibility on wrapper Column so Image.create() is never re-invoked on error fallback */
      this.observeComponentCreation2(() => {
        const showImg = !Boolean(this.__iconLoadFailed.get());
        Column.create();
        Column.width(64);
        Column.height(64);
        if (typeof Column.visibility === "function") {
          Column.visibility(showImg ? visVisible : visNone);
        }
      }, Column);

      /* Leaf Image component (strictly NO Image.pop() in .130 SP10 ArkUI) */
      this.observeComponentCreation2(() => {
        const fitCover = (typeof ImageFit !== "undefined" && typeof ImageFit.Cover === "number")
          ? ImageFit.Cover
          : 1;
        Image.create(this.boundIconUri);
        Image.width(64);
        Image.height(64);
        if (typeof Image.borderRadius === "function") {
          Image.borderRadius(14);
        }
        if (typeof Image.objectFit === "function") {
          Image.objectFit(fitCover);
        }
        if (typeof Image.draggable === "function") {
          Image.draggable(false);
        }
        if (typeof Image.onError === "function") {
          Image.onError(() => {
            if (!this.disposed) {
              this.__iconLoadFailed.set(true);
            }
          });
        }
      }, Image);
      Column.pop();
    }
    Stack.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      Text.create(String(this.__appName.get()));
      Text.width("100%");
      Text.fontSize(18);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const meta = String(this.__metaLine.get() || "");
      Text.create(meta);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.wordBreak(wordBreakSafe());
      if (typeof Text.visibility === "function") {
        Text.visibility(meta.length > 0 ? visVisible : visNone);
      }
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const srcLabel = String(this.__sourceLabel.get() || "");
      Text.create(srcLabel.length > 0 ? "来自 " + srcLabel : "");
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.wordBreak(wordBreakSafe());
      if (typeof Text.visibility === "function") {
        Text.visibility(srcLabel.length > 0 ? visVisible : visNone);
      }
    }, Text);
    Text.pop();
    Column.pop();

    /* Status Strip (hidden while idle in confirmation state) */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const msg = String(this.__statusMsg.get() || "");
      const isErr = Boolean(this.__isError.get());
      const done = Boolean(this.__completed.get());
      Column.create();
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 12, bottom: 12 });
      Column.backgroundColor(isErr ? th.dangerBg : (done ? th.badgeSuccessBg : th.cardBg));
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign.Center);
      if (typeof Column.visibility === "function") {
        Column.visibility(msg.length > 0 ? visVisible : visNone);
      }
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const msg = String(this.__statusMsg.get() || "");
      const isErr = Boolean(this.__isError.get());
      const done = Boolean(this.__completed.get());
      Text.create(msg);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(isErr ? th.dangerText : (done ? th.badgeSuccessFg : th.accent));
      Text.textAlign(TextAlign.Center);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();

    /* Collapsible Technical Details (default collapsed on failure) */
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const isErr = Boolean(this.__isError.get());
      const detail = String(this.__techDetail.get() || "");
      const showToggle = isErr && detail.length > 0;
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: showToggle });
      Button.enabled(showToggle);
      Button.margin({ top: 8 });
      Button.constraintSize({ minHeight: 36 });
      Button.padding({ left: 12, right: 12, top: 6, bottom: 6 });
      Button.backgroundColor(th.dangerBg);
      Button.borderRadius(10);
      if (typeof Button.visibility === "function") {
        Button.visibility(showToggle ? visVisible : visNone);
      }
      Button.onClick(() => {
        this.__showTechDetail.set(!Boolean(this.__showTechDetail.get()));
      });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const expanded = Boolean(this.__showTechDetail.get());
      Text.create(expanded ? "收起技术详情" : "查看技术详情");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.dangerText);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const isErr = Boolean(this.__isError.get());
      const detail = String(this.__techDetail.get() || "");
      const expanded = Boolean(this.__showTechDetail.get());
      const showBox = isErr && detail.length > 0 && expanded;
      Column.create();
      Column.width("100%");
      Column.margin({ top: 8 });
      Column.padding({ left: 12, right: 12, top: 10, bottom: 10 });
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(12);
      Column.alignItems(HorizontalAlign.Start);
      if (typeof Column.visibility === "function") {
        Column.visibility(showBox ? visVisible : visNone);
      }
    }, Column);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const isErr = Boolean(this.__isError.get());
      const detail = String(this.__techDetail.get() || "");
      const expanded = Boolean(this.__showTechDetail.get());
      const textStart = (typeof TextAlign !== "undefined" && typeof TextAlign.Start === "number")
        ? TextAlign.Start
        : 0;
      Text.create(isErr && expanded ? detail : "");
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.textAlign(textStart);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
    Column.pop();
    Column.pop();

    /* Action Buttons */
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
    }, Column);

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      const done = Boolean(this.__completed.get());
      const failed = Boolean(this.__installFailed.get());
      const showPrimary = done || (this.hasValidRequest && !failed);
      const canClick = done || (this.hasValidRequest && !busy && !failed);
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: canClick });
      Button.enabled(canClick);
      Button.width("100%");
      Button.constraintSize({ minHeight: 44 });
      Button.padding({ left: 16, right: 16, top: 10, bottom: 10 });
      Button.backgroundColor(canClick ? th.accentSolidBg : th.disabledBg);
      Button.borderRadius(CARD_RADIUS);
      if (typeof Button.visibility === "function") {
        Button.visibility(showPrimary ? visVisible : visNone);
      }
      Button.onClick(() => { this.confirmInstallAsync(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      const done = Boolean(this.__completed.get());
      const failed = Boolean(this.__installFailed.get());
      const canClick = done || (this.hasValidRequest && !busy && !failed);
      Text.create(done ? "完成" : (busy ? "正在安装..." : "安装"));
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(canClick ? "#FFFFFF" : th.disabledText);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      const done = Boolean(this.__completed.get());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: !busy });
      Button.enabled(!busy);
      Button.width("100%");
      Button.constraintSize({ minHeight: 44 });
      Button.padding({ left: 16, right: 16, top: 10, bottom: 10 });
      Button.backgroundColor(busy ? th.disabledBg : th.neutralBtnBg);
      Button.borderRadius(CARD_RADIUS);
      if (typeof Button.visibility === "function") {
        Button.visibility(done ? visNone : visVisible);
      }
      Button.onClick(() => { this.cancelInstall(); });
    }, Button);
    this.observeComponentCreation2(() => {
      const th = getThemePalette(getDark());
      const busy = Boolean(this.__busy.get());
      const failed = Boolean(this.__installFailed.get());
      const showClose = failed || !this.hasValidRequest;
      Text.create(showClose ? "关闭" : "取消");
      Text.width("100%");
      Text.fontSize(TITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(busy ? th.disabledText : th.textPrimary);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();

    Column.pop();
    Column.pop();
    Scroll.pop();
    Column.pop();
  }
}

registerNamedRoute((localStorage?: any) => new InstallSheet(undefined, {}, localStorage), "", {
  bundleName: "org.paeoniaos.device.services",
  moduleName: "entry",
  pagePath: "pages/InstallSheet",
  pageFullPath: "entry/src/main/ets/pages/InstallSheet",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
