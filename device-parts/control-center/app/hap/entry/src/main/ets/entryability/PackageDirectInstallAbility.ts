/* SPDX-License-Identifier: Apache-2.0 */
import {
  createInstallRequest,
  revokeUnclaimedRequest,
  cancelAbilityRequest,
  prepareClaimedRequestForWindowRecreate,
  getInstallRequest,
  updateInstallRequestStatus,
  recordInstallExitMeta,
  buildInstallExitResultFromRecord,
  markInstallResultDispatched,
  inspectOrderedFiles,
  inspectInstallUris,
  registerInstallAbilityContext,
  unregisterInstallAbilityContext,
  isTrustedSourceDisplayCaller,
  sanitizeDisplayText,
  resolvePositiveByteSize,
  MAX_APP_NAME_LEN
} from "../model/InstallUriBus";
import type { InstallRequestRecord } from "../model/InstallUriBus";
import {
  updateSafeArea,
  readAvoidAreaMetrics,
  configureStandaloneWindow,
  applyWindowThemeColors,
  syncColorModeFromConfig,
  getDarkMode
} from "../model/SafeAreaBus";
import UIAbility from "@ohos:app.ability.UIAbility";
import hilog from "@ohos:hilog";

declare const AppStorage: any;
declare const LocalStorage: any;

interface PerWindowInstallStorage {
  get(key: string): any;
  setOrCreate(key: string, val: any): boolean;
}

function createPerAbilityLocalStorage(requestId: string): any {
  const initData: Record<string, string> = { boundInstallRequestId: requestId };
  if (typeof LocalStorage === "function") {
    try {
      return new LocalStorage(initData);
    } catch (_e) {
    }
  }
  const map: Map<string, any> = new Map();
  map.set("boundInstallRequestId", requestId);
  const fallback: PerWindowInstallStorage = {
    get: (k: string): any => map.get(k),
    setOrCreate: (k: string, v: any): boolean => {
      map.set(k, v);
      return true;
    }
  };
  return fallback;
}

export function isLoadContentError(err: any): { failed: boolean; code: number } {
  if (err === undefined || err === null || err === false) {
    return { failed: false, code: 0 };
  }
  if (err === true) {
    return { failed: true, code: -1 };
  }
  if (typeof err === "number") {
    if (err === 0) return { failed: false, code: 0 };
    return { failed: true, code: Number.isNaN(err) ? -1 : err };
  }
  if (typeof err === "string") {
    const trimmed = err.trim();
    if (trimmed === "" || trimmed === "0") {
      return { failed: false, code: 0 };
    }
    const parsed = Number(trimmed);
    return { failed: true, code: Number.isFinite(parsed) && parsed !== 0 ? parsed : -1 };
  }
  if (typeof err === "object") {
    if (typeof err.code === "number") {
      if (err.code === 0) return { failed: false, code: 0 };
      return { failed: true, code: Number.isNaN(err.code) ? -1 : err.code };
    }
    if (typeof err.code === "string") {
      const trimmed = err.code.trim();
      if (trimmed === "0") return { failed: false, code: 0 };
      if (trimmed.length > 0) {
        const parsed = Number(trimmed);
        return { failed: true, code: Number.isFinite(parsed) && parsed !== 0 ? parsed : -1 };
      }
    }
    if (typeof err.code === "boolean") {
      return err.code ? { failed: true, code: -1 } : { failed: false, code: 0 };
    }
    if (err.code !== undefined && err.code !== null && err.code !== "") {
      return { failed: true, code: -1 };
    }
    if (err instanceof Error) {
      return { failed: true, code: -1 };
    }
    const keys = Object.keys(err);
    for (let i = 0; i < keys.length; ++i) {
      if (keys[i] !== "code") {
        return { failed: true, code: -1 };
      }
    }
  }
  return { failed: false, code: 0 };
}

function isCapabilityProbeUri(uri: string): boolean {
  return uri.trim().toLowerCase().indexOf("paeonia-install://") === 0;
}

function decodeUriBasename(uri: string): string {
  const clean = String(uri || "").trim();
  const slash = clean.lastIndexOf("/");
  const raw = slash >= 0 && slash + 1 < clean.length ? clean.substring(slash + 1) : clean;
  try {
    return decodeURIComponent(raw);
  } catch (_e) {
    return raw;
  }
}

function alignUrisByOrderedFiles(uris: string[], orderedFiles: string[]): string[] {
  if (uris.length === 0 || orderedFiles.length === 0 || uris.length !== orderedFiles.length) {
    return uris.slice();
  }
  const byName: Map<string, string> = new Map();
  for (let i = 0; i < uris.length; ++i) {
    const base = decodeUriBasename(uris[i]);
    if (!base || byName.has(base)) return uris.slice();
    byName.set(base, uris[i]);
  }
  const aligned: string[] = [];
  for (let i = 0; i < orderedFiles.length; ++i) {
    const u = byName.get(orderedFiles[i]);
    if (!u) return uris.slice();
    aligned.push(u);
  }
  return aligned;
}

interface ResolvedWantInstallUris {
  uri: string;
  uris: string[];
  fromInDir: boolean;
  fromStream: boolean;
  streamConflict: boolean;
  urisOverflow: boolean;
}

function resolveWantInstallUri(
  want: any,
  params: Record<string, any>
): ResolvedWantInstallUris {
  const inDirParam = typeof params.inDir === "string" && params.inDir.trim().length > 0
    ? params.inDir.trim()
    : (typeof params["--in-dir"] === "string" && params["--in-dir"].trim().length > 0
      ? params["--in-dir"].trim()
      : "");
  const rawWantUri = (want && typeof want.uri === "string") ? want.uri.trim() : "";

  if (rawWantUri.length > 0 && isCapabilityProbeUri(rawWantUri)) {
    return {
      uri: rawWantUri,
      uris: [],
      fromInDir: false,
      fromStream: false,
      streamConflict: false,
      urisOverflow: false
    };
  }

  /* Priority 1: OHOS/HMOS 7.0 UriPermMgr batch read-permission carrier
   * want.parameters["ability.params.stream"] (string[], 1:1 with orderedFiles). */
  const rawStream = params["ability.params.stream"];
  if (Array.isArray(rawStream) && rawStream.length > 0) {
    const streamInfo = inspectInstallUris(rawStream);
    const firstStreamUri = streamInfo.items.length > 0 ? streamInfo.items[0] : "";
    const wantMismatch = Boolean(
      rawWantUri.length > 0 && (firstStreamUri.length === 0 || rawWantUri !== firstStreamUri)
    );
    const streamConflict = Boolean(
      wantMismatch || streamInfo.hasInvalidEntry || firstStreamUri.length === 0
    );
    const primary = rawWantUri.length > 0 ? rawWantUri : firstStreamUri;
    return {
      uri: primary,
      uris: streamInfo.items,
      fromInDir: Boolean(inDirParam.length > 0 && (primary === inDirParam || streamInfo.items.length > 1)),
      fromStream: true,
      streamConflict,
      urisOverflow: streamInfo.overflow
    };
  }

  /* Priority 2: Legacy/compat fallback want.uris[] */
  const rawWantUris = (want && Array.isArray(want.uris)) ? want.uris : undefined;
  if (rawWantUris && rawWantUris.length > 0) {
    const wantUrisInfo = inspectInstallUris(rawWantUris);
    if (wantUrisInfo.items.length > 0 || wantUrisInfo.overflow) {
      const primary = rawWantUri.length > 0 ? rawWantUri : wantUrisInfo.items[0];
      const wantMismatch = Boolean(
        rawWantUri.length > 0 &&
        rawWantUri !== inDirParam &&
        wantUrisInfo.items.indexOf(rawWantUri) < 0
      );
      return {
        uri: primary,
        uris: wantUrisInfo.items,
        fromInDir: Boolean(inDirParam.length > 0 && (primary === inDirParam || wantUrisInfo.items.length > 1)),
        fromStream: false,
        streamConflict: wantMismatch,
        urisOverflow: wantUrisInfo.overflow
      };
    }
  }

  /* Priority 3: Single-file want.uri */
  if (rawWantUri.length > 0) {
    const isDirOnly = Boolean(inDirParam.length > 0 && rawWantUri === inDirParam);
    return {
      uri: rawWantUri,
      uris: isDirOnly ? [] : [rawWantUri],
      fromInDir: isDirOnly,
      fromStream: false,
      streamConflict: false,
      urisOverflow: false
    };
  }
  if (inDirParam.length > 0) {
    return {
      uri: inDirParam,
      uris: [],
      fromInDir: true,
      fromStream: false,
      streamConflict: false,
      urisOverflow: false
    };
  }
  if (typeof params.uri === "string" && params.uri.trim().length > 0) {
    const pUri = params.uri.trim();
    return {
      uri: pUri,
      uris: isCapabilityProbeUri(pUri) ? [] : [pUri],
      fromInDir: false,
      fromStream: false,
      streamConflict: false,
      urisOverflow: false
    };
  }
  return {
    uri: "",
    uris: [],
    fromInDir: false,
    fromStream: false,
    streamConflict: false,
    urisOverflow: false
  };
}

let nextAbilityId = 0;

export default class PackageDirectInstallAbility extends UIAbility {
  private mainWinRef: any = undefined;
  private avoidChangeCb: (() => void) | undefined = undefined;
  private fullScreenActive: boolean = true;
  private readonly abilityInstanceId = "pkg-owner-" + String(++nextAbilityId);
  private destroyed = false;
  private windowLoadGeneration: number = 0;
  private activeRequestId: string = "";
  private abilityStorage: any = undefined;

  getBoundRequestId(): string {
    return this.activeRequestId;
  }

  getLocalStorage(): any {
    return this.abilityStorage;
  }

  private bindRequest(id: string): void {
    this.activeRequestId = id;
    if (!this.abilityStorage) this.abilityStorage = createPerAbilityLocalStorage(id);
    this.abilityStorage.setOrCreate("abilityInstanceId", this.abilityInstanceId);
    this.abilityStorage.setOrCreate("boundInstallRequestId", id);
  }

  private captureWantRequest(want: any): InstallRequestRecord | undefined {
    try {
      const params = (want && want.parameters && typeof want.parameters === "object")
        ? want.parameters
        : {};
      const resolved = resolveWantInstallUri(want, params);
      const uri = resolved.uri;
      if (this.destroyed || !uri || isCapabilityProbeUri(uri)) return undefined;

      const amsCallerBundle = typeof params["ohos.aafwk.param.callerBundleName"] === "string"
        ? params["ohos.aafwk.param.callerBundleName"].trim()
        : "";
      const fallbackSource = typeof params.source === "string" ? params.source.trim() : "";
      const effectiveSource = amsCallerBundle.length > 0
        ? amsCallerBundle
        : (fallbackSource.length > 0 ? fallbackSource : "external_want");
      /* P1-1: Only accept caller-supplied sourceDisplayName from strict AMS-verified allowlist */
      const trustedCaller = isTrustedSourceDisplayCaller(amsCallerBundle);
      const rawSourceDisplayName = (trustedCaller && typeof params.sourceDisplayName === "string")
        ? params.sourceDisplayName
        : "";
      const orderedInfo = inspectOrderedFiles(params.orderedFiles);
      const cleanOrderedFiles = orderedInfo.items;
      /* For official ability.params.stream, preserve exact sender order so InstallSheet
       * verifies strict 1:1 parity with orderedFiles (Fail-Closed on misalignment). */
      const alignedUris = resolved.fromStream
        ? resolved.uris.slice()
        : alignUrisByOrderedFiles(resolved.uris, cleanOrderedFiles);
      const isMultiModule = Boolean(
        params.isMultiModule === true ||
        resolved.fromInDir ||
        alignedUris.length > 1 ||
        cleanOrderedFiles.length > 1
      );
      const versionName = typeof params.versionName === "string" ? params.versionName : "";
      const versionCode = typeof params.versionCode === "number" ? params.versionCode : 0;
      const installMode = typeof params.installMode === "string" ? params.installMode : "";
      const sharedHspFirst = params.sharedHspFirst === true;
      const modCount = cleanOrderedFiles.length > 0 ? cleanOrderedFiles.length : alignedUris.length;
      const cleanDisplayName = typeof params.displayName === "string"
        ? sanitizeDisplayText(params.displayName, MAX_APP_NAME_LEN)
        : "";
      const cleanAppName = typeof params.appName === "string"
        ? sanitizeDisplayText(params.appName, MAX_APP_NAME_LEN)
        : "";
      const resolvedDisplayName = cleanDisplayName.length > 0 ? cleanDisplayName : cleanAppName;
      const rawFileName = typeof params.fileName === "string" ? params.fileName.trim() : "";
      const fallbackFileName = rawFileName.length > 0
        ? rawFileName
        : ((isMultiModule && modCount > 0)
          ? (versionName.length > 0
            ? "多模块安装包 v" + versionName + " (" + String(modCount) + " 个模块)"
            : "多模块安装包 (" + String(modCount) + " 个模块)")
          : resolvedDisplayName);
      const fileSize = resolvePositiveByteSize(
        params.fileSizeBytes,
        params.totalSizeBytes,
        params.fileSize
      );
      const userId = typeof params.userId === "number" ? params.userId : 100;

      /* P1-19: Allocate an isolated requestId & per-Ability LocalStorage (NEVER shared AppStorage!)
       * so concurrent Ability instances NEVER overwrite each other's target package. */
      this.windowLoadGeneration += 1;
      cancelAbilityRequest(this.activeRequestId, this.abilityInstanceId, false);
      const rec = createInstallRequest({
        uri,
        uris: alignedUris,
        fileName: fallbackFileName,
        appName: resolvedDisplayName,
        displayName: resolvedDisplayName,
        source: effectiveSource,
        sourceDisplayName: rawSourceDisplayName,
        trustedCaller,
        appIconBase64: params.appIconBase64,
        fileSizeBytes: fileSize,
        userId,
        isMultiModule,
        orderedFiles: cleanOrderedFiles,
        sharedHspFirst,
        installMode,
        versionName,
        versionCode,
        streamUriConflict: resolved.streamConflict,
        urisOverflow: resolved.urisOverflow,
        orderedFilesOverflow: orderedInfo.overflow
      }, this.abilityInstanceId);
      this.bindRequest(rec.requestId);
      if (resolved.streamConflict) {
        recordInstallExitMeta(rec.requestId, -22, "STREAM_URI_CONFLICT");
      } else if (resolved.urisOverflow || orderedInfo.overflow) {
        recordInstallExitMeta(rec.requestId, -22, "MODULE_COUNT_OVERFLOW");
      }
      return rec;
    } catch (_e) {
      return undefined;
    }
  }

  private updateAvoidArea(mainWin: any): void {
    try {
      const m = readAvoidAreaMetrics([mainWin], {
        hintTopVp: 0,
        embedded: false,
        fullScreenActive: this.fullScreenActive,
        fallbackTopVp: 48,
        fallbackBotVp: 16
      });
      if (typeof AppStorage !== "undefined" && typeof AppStorage.setOrCreate === "function") {
        AppStorage.setOrCreate("safeTopVp", m.topVp);
        AppStorage.setOrCreate("safeBottomVp", m.botVp);
      }
      updateSafeArea(m.topVp, m.botVp, m.leftVp, m.rightVp);
    } catch (_e) {
    }
  }

  private detachAvoidListener(): void {
    try {
      if (this.mainWinRef && typeof this.mainWinRef.off === "function") {
        if (this.avoidChangeCb) {
          this.mainWinRef.off("avoidAreaChange", this.avoidChangeCb);
        } else {
          this.mainWinRef.off("avoidAreaChange");
        }
      }
    } catch (_e) {
    }
    this.avoidChangeCb = undefined;
    this.mainWinRef = undefined;
  }

  onCreate(want: any, _launchParam: any): void {
    /* Never clobber active SettingsMenuExtAbility hostEmbedded / session state! */
    registerInstallAbilityContext(this.abilityInstanceId, (this as any).context);
    syncColorModeFromConfig((this as any).context ? (this as any).context.config : undefined);
    updateSafeArea(48, 16, 0, 0);
    this.captureWantRequest(want);
    hilog.info(0xD148, "DeviceServices", "PackageDirectInstallAbility onCreate");
  }

  onConfigurationUpdate(newConfig: any): void {
    const dark = syncColorModeFromConfig(newConfig);
    if (this.mainWinRef) {
      applyWindowThemeColors(this.mainWinRef, dark);
    }
  }

  onNewWant(want: any, _launchParam: any): void {
    registerInstallAbilityContext(this.abilityInstanceId, (this as any).context);
    this.captureWantRequest(want);
    if (this.mainWinRef) {
      this.updateAvoidArea(this.mainWinRef);
    }
  }

  onWindowStageCreate(windowStage: any): void {
    if (this.destroyed) return;
    registerInstallAbilityContext(this.abilityInstanceId, (this as any).context);
    const loadGen = ++this.windowLoadGeneration;
    const rec = getInstallRequest(this.activeRequestId);
    const canBind = Boolean(
      rec &&
      rec.abilityInstanceId === this.abilityInstanceId &&
      !rec.submitted &&
      rec.status === "pending" &&
      (!rec.claimed || prepareClaimedRequestForWindowRecreate(rec.requestId, this.abilityInstanceId))
    );
    const boundId = canBind && rec ? rec.requestId : "";
    this.bindRequest(boundId);
    try {
      windowStage.getMainWindow((wErr: any, mainWin: any) => {
        if (!this.destroyed && !wErr && mainWin) {
          this.detachAvoidListener();
          this.mainWinRef = mainWin;
          this.fullScreenActive = true;
          configureStandaloneWindow(mainWin, (active: boolean) => {
            if (this.mainWinRef !== mainWin) return;
            this.fullScreenActive = active;
            this.updateAvoidArea(mainWin);
          });
          this.updateAvoidArea(mainWin);
          try {
            if (typeof mainWin.on === "function") {
              this.avoidChangeCb = () => { this.updateAvoidArea(mainWin); };
              mainWin.on("avoidAreaChange", this.avoidChangeCb);
            }
          } catch (_e2) {
          }
        }
      });
    } catch (_e1) {
    }
    const capturedReqId = boundId;
    const loadCb = (err: any): void => {
      const check = isLoadContentError(err);
      if (check.failed) {
        hilog.error(0xD148, "DeviceServices", "InstallSheet load err=%{public}d", Number(check.code));
        if (loadGen === this.windowLoadGeneration &&
            capturedReqId.length > 0 &&
            capturedReqId === this.activeRequestId) {
          revokeUnclaimedRequest(capturedReqId, this.abilityInstanceId);
          this.bindRequest("");
        }
      } else if (!this.destroyed && this.mainWinRef) {
        applyWindowThemeColors(this.mainWinRef, getDarkMode());
      }
    };
    if (this.abilityStorage !== undefined && typeof windowStage.loadContent === "function") {
      try {
        windowStage.loadContent("pages/InstallSheet", this.abilityStorage, loadCb);
        return;
      } catch (_e2) {
      }
    }
    if (loadGen === this.windowLoadGeneration &&
        capturedReqId.length > 0 &&
        capturedReqId === this.activeRequestId) {
      revokeUnclaimedRequest(capturedReqId, this.abilityInstanceId);
      this.bindRequest("");
    }
  }

  onBackPressed(): boolean {
    const rec = getInstallRequest(this.activeRequestId);
    if (rec && rec.status === "installing") {
      return true;
    }
    const ctx = (this as any).context;
    if (rec && !this.destroyed && ctx && typeof ctx.terminateSelfWithResult === "function") {
      if (!markInstallResultDispatched(rec.requestId)) {
        return true;
      }
      const exitRes = buildInstallExitResultFromRecord(rec);
      if (exitRes.status === "cancelled") {
        updateInstallRequestStatus(rec.requestId, "cancelled");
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
            if (typeof ctx.terminateSelf === "function") {
              try {
                const fb = ctx.terminateSelf();
                if (fb && typeof fb.catch === "function") fb.catch(() => {});
              } catch (_eFb) {
              }
            }
          });
        }
      } catch (_eRes) {
        if (!started && typeof ctx.terminateSelf === "function") {
          try {
            const fb = ctx.terminateSelf();
            if (fb && typeof fb.catch === "function") fb.catch(() => {});
          } catch (_eFb2) {
          }
        }
      }
      return true;
    }
    return false;
  }

  onWindowStageDestroy(): void {
    this.detachAvoidListener();
  }

  onDestroy(): void {
    this.destroyed = true;
    this.windowLoadGeneration += 1;
    this.detachAvoidListener();
    cancelAbilityRequest(this.activeRequestId, this.abilityInstanceId, true);
    unregisterInstallAbilityContext(this.abilityInstanceId);
    this.bindRequest("");
  }
}
