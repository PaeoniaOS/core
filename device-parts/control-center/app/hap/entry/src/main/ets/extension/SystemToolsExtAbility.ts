/* SPDX-License-Identifier: Apache-2.0
 * SystemToolsExtAbility.ts - Independent UIExtensionAbility for native Settings ->
 * System -> System Tools & Advanced Reboot (system_tools).
 */
import SettingsMenuExtAbility from "./SettingsMenuExtAbility";

export default class SystemToolsExtAbility extends SettingsMenuExtAbility {
  onSessionCreate(want: any, session: any): void {
    const norm: Record<string, any> = (want && typeof want === "object") ? Object.assign({}, want) : {};
    if (!norm.abilityName) norm.abilityName = "SystemToolsExtAbility";
    super.onSessionCreate(norm, session);
  }
}
