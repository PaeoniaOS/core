/* SPDX-License-Identifier: Apache-2.0 */
import UIAbility from "@ohos:app.ability.UIAbility";
import hilog from "@ohos:hilog";

declare const AppStorage: any;

function sanitizeAndroidToken(raw: any, allowSlash: boolean): string {
  if (typeof raw !== "string") {
    return "";
  }
  const s = raw.trim();
  if (s.length === 0 || s.length > 160 || s.indexOf("..") >= 0) {
    return "";
  }
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    const okAlpha = (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
    const okNum = (ch >= 48 && ch <= 57);
    const okSym = (ch === 46 || ch === 95 || ch === 45 || (allowSlash && ch === 47));
    if (!okAlpha && !okNum && !okSym) {
      return "";
    }
  }
  return s;
}

function normalizeSharePathFromUri(rawUri: any): string {
  if (typeof rawUri !== "string") {
    return "";
  }
  const u = rawUri.trim();
  if (u.length === 0 || u.indexOf("..") >= 0 || u.indexOf("|") >= 0) {
    return "";
  }
  if (u.startsWith("file://media/") || u.startsWith("file://docs/")) {
    return "/" + u.substring(7);
  }
  if (u.startsWith("file:///")) {
    return u.substring(7);
  }
  if (u.startsWith("/data/dijun-shared/")) {
    return u;
  }
  return "";
}

export default class EntryAbility extends UIAbility {
  private applyLaunchWant(want: any): void {
    try {
      const action = String((want && want.action) || "");
      const params = (want && want.parameters) ? want.parameters : {};

      /* 1. Native HarmonyOS Banner Notification Click -> <5ms Thaw & PendingIntent Session Jump */
      if (action === "dijun.want.action.ANCO_NOTIFY_CLICK" || params["ancoNotifKey"]) {
        const slot = Number(params["ancoNotifSlot"] || 0);
        const key = sanitizeAndroidToken(params["ancoNotifKey"], false);
        const npkg = sanitizeAndroidToken(params["ancoPackage"], false);
        if (key.length > 0) {
          const prevClick = Number(AppStorage.get("ancoNotifClickSeq") || 0);
          AppStorage.setOrCreate("ancoNotifClickPayload", String(slot) + "|" + key + "|" + npkg);
          AppStorage.setOrCreate("ancoNotifClickSeq", prevClick + 1);
          hilog.info(0xD146, "DijunAncoViewport", "Banner click -> PendingIntent slot=%{public}d pkg=%{public}s", slot, npkg);
          return;
        }
      }

      /* 2. HarmonyOS System Share Sheet -> Android Zero-Copy Hardlink Staging */
      if (action === "ohos.want.action.sendData" || action === "ohos.want.action.sendMultipleData") {
        const uriStr = String((want && want.uri) || params["ability.params.stream"] || "");
        const srcPath = normalizeSharePathFromUri(uriStr);
        const mime = String((want && want.type) || "text/plain").replace(/\|/g, "");
        const shareTxt = String(params["android.intent.extra.TEXT"] || params["shareText"] || "").replace(/[\r\n|]/g, " ");
        if (srcPath.length > 0 || shareTxt.length > 0) {
          const prevShare = Number(AppStorage.get("ancoShareInSeq") || 0);
          AppStorage.setOrCreate("ancoShareInPayload", srcPath + "|" + mime + "|" + shareTxt);
          AppStorage.setOrCreate("ancoShareInSeq", prevShare + 1);
          hilog.info(0xD146, "DijunAncoViewport", "ShareSheet -> Android path=%{public}s mime=%{public}s", srcPath, mime);
          return;
        }
      }

      /* 3. Standard App Shortcut / Hald8Color Camera Launch */
      let targetPkg = "com.android.vending";
      let targetAct = "com.android.vending.AssetBrowserActivity";
      const pCand = params["ancoPackage"] || params["pkg"] || params["targetBundle"];
      const aCand = params["ancoActivity"] || params["component"] || params["targetAbility"];
      const cleanPkg = sanitizeAndroidToken(pCand, false);
      const cleanAct = sanitizeAndroidToken(aCand, true);
      if (cleanPkg.length > 0 && cleanPkg !== "com.dijun.ancoviewport") {
        targetPkg = cleanPkg;
        targetAct = cleanAct.length > 0 ? cleanAct : ".MainActivity";
      }
      const prevSeq = Number(AppStorage.get("ancoLaunchSeq") || 0);
      AppStorage.setOrCreate("ancoTargetPkg", targetPkg);
      AppStorage.setOrCreate("ancoTargetAct", targetAct);
      AppStorage.setOrCreate("ancoLaunchSeq", prevSeq + 1);
      AppStorage.setOrCreate("ancoAbilityCtx", this.context);
      hilog.info(0xD146, "DijunAncoViewport", "EntryAbility v4.9.0 target=%{public}s/%{public}s", targetPkg, targetAct);
    } catch (_err) {
    }
  }

  onCreate(want: any, _launchParam: any): void {
    AppStorage.setOrCreate("ancoAbilityCtx", this.context);
    this.applyLaunchWant(want);
  }

  onNewWant(want: any, _launchParam: any): void {
    AppStorage.setOrCreate("ancoAbilityCtx", this.context);
    this.applyLaunchWant(want);
  }

  onWindowStageCreate(windowStage: any): void {
    windowStage.loadContent("pages/Index", (err: any) => {
      if (err && err.code) {
        hilog.error(0xD146, "DijunAncoViewport", "loadContent err=%{public}s", JSON.stringify(err));
      }
    });
  }
}
