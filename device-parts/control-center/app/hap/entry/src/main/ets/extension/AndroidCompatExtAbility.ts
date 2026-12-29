/* SPDX-License-Identifier: Apache-2.0
 * AndroidCompatExtAbility.ts - Independent UIExtensionAbility for native Settings ->
 * Apps & Services -> Android Compatibility Environment (android_compat).
 */
import SettingsMenuExtAbility from "./SettingsMenuExtAbility";

export default class AndroidCompatExtAbility extends SettingsMenuExtAbility {
  onSessionCreate(want: any, session: any): void {
    const norm: Record<string, any> = (want && typeof want === "object") ? Object.assign({}, want) : {};
    if (!norm.abilityName) norm.abilityName = "AndroidCompatExtAbility";
    super.onSessionCreate(norm, session);
  }
}
