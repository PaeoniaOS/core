/* SPDX-License-Identifier: Apache-2.0 */
import { setPendingInstallUri } from "../model/InstallUriBus";
import UIAbility from "@ohos:app.ability.UIAbility";
import hilog from "@ohos:hilog";

export default class PackageDirectInstallAbility extends UIAbility {
  private captureWantUri(want: any): void {
    try {
      if (want && typeof want.uri === "string" && want.uri.length > 0) {
        setPendingInstallUri(want.uri);
      } else if (want && want.parameters && typeof want.parameters.uri === "string") {
        setPendingInstallUri(want.parameters.uri);
      }
    } catch (_e) {
    }
  }

  onCreate(want: any, _launchParam: any): void {
    this.captureWantUri(want);
    hilog.info(0xD148, "DijunControl", "PackageDirectInstallAbility onCreate");
  }

  onNewWant(want: any, _launchParam: any): void {
    this.captureWantUri(want);
  }

  onWindowStageCreate(windowStage: any): void {
    windowStage.loadContent("pages/InstallSheet", (err: any) => {
      if (err && err.code) {
        hilog.error(0xD148, "DijunControl", "InstallSheet load err=%{public}d", Number(err.code));
      }
    });
  }

  onDestroy(): void {
  }
}
