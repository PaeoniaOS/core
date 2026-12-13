/* SPDX-License-Identifier: Apache-2.0 */
import UIExtensionAbility from "@ohos:app.ability.UIExtensionAbility";
import hilog from "@ohos:hilog";

export default class SettingsMenuExtAbility extends UIExtensionAbility {
  onCreate(): void {
    hilog.info(0xD148, "DijunControl", "SettingsMenuExtAbility v2.0.0 onCreate");
  }

  onSessionCreate(want: any, session: any): void {
    try {
      let page = "pages/Index";
      if (want && want.parameters) {
        const mkey = String(want.parameters.menuKey || want.parameters.page || "");
        if (mkey === "dijun_feedback_and_logs" || mkey === "pages/FeedbackLogPage") {
          page = "pages/FeedbackLogPage";
        }
      }
      if (session && typeof session.loadContent === "function") {
        session.loadContent(page);
      }
    } catch (_err) {
    }
  }

  onSessionDestroy(_session: any): void {
  }

  onDestroy(): void {
  }
}
