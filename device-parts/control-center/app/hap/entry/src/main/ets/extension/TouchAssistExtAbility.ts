/* SPDX-License-Identifier: Apache-2.0
 * TouchAssistExtAbility.ts - Dedicated UIExtensionAbility entry for the
 * Settings -> Accessibility -> Touch control (accessibility_text_call) slot.
 * Subclasses SettingsMenuExtAbility so BMS sees a distinct srcEntry while
 * sharing full safe-area, dark-mode, and SectionBus routing.
 */
import SettingsMenuExtAbility from "./SettingsMenuExtAbility";

export default class TouchAssistExtAbility extends SettingsMenuExtAbility {
  onSessionCreate(want: any, session: any): void {
    if (want && typeof want === "object") {
      if (typeof want.abilityName === "string" && want.abilityName.length > 0) {
        super.onSessionCreate(want, session);
        return;
      }
      const normalizedWant: Record<string, any> = Object.assign({}, want);
      if (normalizedWant.parameters === undefined && want.parameters !== undefined) {
        normalizedWant.parameters = want.parameters;
      }
      if (normalizedWant.action === undefined && want.action !== undefined) {
        normalizedWant.action = want.action;
      }
      if (normalizedWant.uri === undefined && want.uri !== undefined) {
        normalizedWant.uri = want.uri;
      }
      normalizedWant.abilityName = "SettingsUIExtAbility";
      super.onSessionCreate(normalizedWant, session);
      return;
    }
    super.onSessionCreate({ abilityName: "SettingsUIExtAbility" }, session);
  }
}
