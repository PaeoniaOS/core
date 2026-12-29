/* SPDX-License-Identifier: Apache-2.0
 * DisplayColorExtAbility.ts - Independent UIExtensionAbility for native Settings ->
 * Display & Brightness -> Xiaomi Multi-Panel Color & Display Tuning (display_color).
 */
import SettingsMenuExtAbility from "./SettingsMenuExtAbility";

export default class DisplayColorExtAbility extends SettingsMenuExtAbility {
  onSessionCreate(want: any, session: any): void {
    const norm: Record<string, any> = (want && typeof want === "object") ? Object.assign({}, want) : {};
    if (!norm.abilityName) norm.abilityName = "DisplayColorExtAbility";
    super.onSessionCreate(norm, session);
  }
}
