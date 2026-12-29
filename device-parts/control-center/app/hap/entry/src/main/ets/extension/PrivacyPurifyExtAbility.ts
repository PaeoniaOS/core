/* SPDX-License-Identifier: Apache-2.0
 * PrivacyPurifyExtAbility.ts - Independent UIExtensionAbility for native Settings ->
 * Privacy & Security -> Privacy Purify (privacy_purify).
 */
import SettingsMenuExtAbility from "./SettingsMenuExtAbility";

export default class PrivacyPurifyExtAbility extends SettingsMenuExtAbility {
  onSessionCreate(want: any, session: any): void {
    const norm: Record<string, any> = (want && typeof want === "object") ? Object.assign({}, want) : {};
    if (!norm.abilityName) norm.abilityName = "PrivacyPurifyExtAbility";
    super.onSessionCreate(norm, session);
  }
}
