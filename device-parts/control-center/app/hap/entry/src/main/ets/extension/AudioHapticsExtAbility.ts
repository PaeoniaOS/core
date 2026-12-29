/* SPDX-License-Identifier: Apache-2.0
 * AudioHapticsExtAbility.ts - Independent UIExtensionAbility for native Settings ->
 * Sounds & Vibration -> Audio & Haptics Enhancement (audio_haptics).
 */
import SettingsMenuExtAbility from "./SettingsMenuExtAbility";

export default class AudioHapticsExtAbility extends SettingsMenuExtAbility {
  onSessionCreate(want: any, session: any): void {
    const norm: Record<string, any> = (want && typeof want === "object") ? Object.assign({}, want) : {};
    if (!norm.abilityName) norm.abilityName = "AudioHapticsExtAbility";
    super.onSessionCreate(norm, session);
  }
}
