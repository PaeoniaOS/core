/* SPDX-License-Identifier: Apache-2.0 */
import UIExtensionAbility from "@ohos:app.ability.UIExtensionAbility";
import hilog from "@ohos:hilog";

export default class QuickControlTileExtAbility extends UIExtensionAbility {
  onCreate(): void {
    hilog.info(0xD148, "DijunControl", "QuickControlTileExtAbility v2.0.0 onCreate");
  }

  onSessionCreate(_want: any, session: any): void {
    try {
      if (session && typeof session.loadContent === "function") {
        session.loadContent("pages/QuickTile");
      }
    } catch (_err) {
    }
  }

  onSessionDestroy(_session: any): void {
  }

  onDestroy(): void {
  }
}
