/* SPDX-License-Identifier: Apache-2.0
 * BatteryExtAbility.ts - Independent UIExtensionAbility for native Settings ->
 * Battery -> Fast Charging & Bypass Power (battery).
 */
import SettingsMenuExtAbility from "./SettingsMenuExtAbility";

export default class BatteryExtAbility extends SettingsMenuExtAbility {
  onSessionCreate(want: any, session: any): void {
    const norm: Record<string, any> = (want && typeof want === "object") ? Object.assign({}, want) : {};
    if (!norm.abilityName) norm.abilityName = "BatteryExtAbility";
    super.onSessionCreate(norm, session);
  }
}
