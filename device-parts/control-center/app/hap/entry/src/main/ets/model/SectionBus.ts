/* SPDX-License-Identifier: Apache-2.0
 * SectionBus.ts - Section routing bus for SettingsMenuExtAbility, per-section
 * decoupled UIExtensionAbilities, and EntryAbility.
 * Supports 7 real-consumer native Settings categories + unified hub view.
 */

export type SettingsSectionId =
  | "hub"
  | "display_color"
  | "battery"
  | "audio_haptics"
  | "touch_assist"
  | "privacy_purify"
  | "android_compat"
  | "system_tools";

export const VALID_SECTIONS: SettingsSectionId[] = [
  "hub",
  "display_color",
  "battery",
  "audio_haptics",
  "touch_assist",
  "privacy_purify",
  "android_compat",
  "system_tools"
];

const MAX_SECTION_HISTORY: number = 32;

let gActiveSection: SettingsSectionId = "hub";
let gEntryRootSection: SettingsSectionId = "hub";
const gSectionHistory: SettingsSectionId[] = [];
const gSectionListeners: ((sec: SettingsSectionId) => void)[] = [];

function notifySectionListeners(sec: SettingsSectionId): void {
  for (let i = 0; i < gSectionListeners.length; ++i) {
    try {
      gSectionListeners[i](sec);
    } catch (_e) {
    }
  }
}

export function normalizeSectionId(raw: any): SettingsSectionId {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "display_color" || s === "display_settings" || s === "forced_landscape" ||
      s === "dijun_section_display_color" || s === "paeoniaos_section_display_color" ||
      s === "displaycolorextability") {
    return "display_color";
  }
  if (s === "battery" || s === "system_ai_models" || s === "more_battery_settings" ||
      s === "dijun_section_battery" || s === "batteryextability") {
    return "battery";
  }
  if (s === "audio_haptics" || s === "volume_settings" || s === "virtual_touchpad" ||
      s === "virtual_touchpad_entry" || s === "dijun_section_audio_haptics" ||
      s === "audiohapticsextability") {
    return "audio_haptics";
  }
  if (s === "touch_assist" || s === "accessibility_feature" || s === "accessibility_text_call" ||
      s === "dijun_section_touch_assist" || s === "touchassistextability") {
    return "touch_assist";
  }
  if (s === "privacy_purify" || s === "privacy_settings" || s === "emergency_rescue_reminder_entry" ||
      s === "dijun_section_privacy_purify" || s === "privacypurifyextability") {
    return "privacy_purify";
  }
  if (s === "android_compat" || s === "application_and_service_settings" ||
      s === "eid_detail_entry" || s === "pad_app_acceleration_service_settings" ||
      s === "appaccservice" || s === "dijun_section_android_compat" ||
      s === "androidcompatextability") {
    return "android_compat";
  }
  if (s === "system_tools" || s === "system_and_updates" || s === "developer_options_settings" ||
      s === "multi_screen_collaboration_entry" || s === "system_select_words" ||
      s === "system_select_words_entry" || s === "dijun_dev_advanced_reboot" ||
      s === "paeoniaos_device_services_system_tools" || s === "systemtoolsextability") {
    return "system_tools";
  }
  return "hub";
}

function resolveKeyOrPage(rawKey: string): { page: string; section: SettingsSectionId } | undefined {
  const k = String(rawKey || "").trim();
  if (k.length === 0) return undefined;
  const low = k.toLowerCase();
  if (k === "dijun_feedback_and_logs" || k === "pages/FeedbackLogPage" ||
      low === "feedback_log" || low === "feedback_and_logs" ||
      low === "paeoniaos_feedback_and_logs") {
    return { page: "pages/FeedbackLogPage", section: "system_tools" };
  }
  if (k === "dijun_anco_planb" || k === "pages/AnCoPlanBPage") {
    return { page: "pages/AnCoPlanBPage", section: "android_compat" };
  }
  if (k === "pages/PowerDialog") {
    return { page: "pages/PowerDialog", section: "system_tools" };
  }
  if (k === "pages/QuickTile") {
    return { page: "pages/QuickTile", section: "hub" };
  }
  if (k.toLowerCase() === "hub") {
    return { page: "pages/Index", section: "hub" };
  }
  const sec = normalizeSectionId(k);
  if (sec !== "hub") {
    return { page: "pages/Index", section: sec };
  }
  return undefined;
}

function resolvePushParams(rawPush: any): { page: string; section: SettingsSectionId } | undefined {
  if (rawPush === undefined || rawPush === null) return undefined;
  if (typeof rawPush === "object") {
    const cand = String(rawPush.section || rawPush.menuKey || rawPush.page || rawPush.subUri || "").trim();
    return resolveKeyOrPage(cand);
  }
  if (typeof rawPush === "string") {
    const trimmed = rawPush.trim();
    if (trimmed.length === 0) return undefined;
    if (trimmed.charAt(0) === "{") {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === "object") {
          const cand = String(parsed.section || parsed.menuKey || parsed.page || parsed.subUri || "").trim();
          const hit = resolveKeyOrPage(cand);
          if (hit) return hit;
        }
      } catch (_e) {
      }
    }
    return resolveKeyOrPage(trimmed);
  }
  return undefined;
}

export function resolveSectionFromWant(want: any): { page: string; section: SettingsSectionId } {
  try {
    const params = want && want.parameters ? want.parameters : undefined;
    const action = want && want.action ? String(want.action) : "";
    if (action === "org.paeoniaos.device.services.OPEN_POWER_MENU") {
      return { page: "pages/PowerDialog", section: "system_tools" };
    }
    if (action === "org.paeoniaos.device.services.OPEN_TORCH_PANEL") {
      return { page: "pages/QuickTile", section: "hub" };
    }
    if (action === "org.paeoniaos.device.services.OPEN_FEEDBACK_LOGS") {
      return { page: "pages/FeedbackLogPage", section: "system_tools" };
    }
    if (params) {
      const directCands: any[] = [
        params.menuKey,
        params.page,
        params.entryKey,
        params.subUri
      ];
      for (let i = 0; i < directCands.length; ++i) {
        const hit = resolveKeyOrPage(String(directCands[i] || ""));
        if (hit && hit.page !== "pages/Index") {
          return hit;
        }
      }
      const fromPushDirect = resolvePushParams(params.pushParams);
      if (fromPushDirect && fromPushDirect.page !== "pages/Index") {
        return fromPushDirect;
      }
      if (typeof params.section === "string" && params.section.length > 0) {
        return { page: "pages/Index", section: normalizeSectionId(params.section) };
      }
      if (fromPushDirect) {
        return fromPushDirect;
      }
      if (typeof params.menuKey === "string" && params.menuKey.length > 0) {
        return { page: "pages/Index", section: normalizeSectionId(params.menuKey) };
      }
      if (typeof params.entryKey === "string" && params.entryKey.length > 0) {
        const fromEntry = normalizeSectionId(params.entryKey);
        if (fromEntry !== "hub") {
          return { page: "pages/Index", section: fromEntry };
        }
      }
      if (typeof params.parentKey === "string" && params.parentKey.length > 0) {
        return { page: "pages/Index", section: normalizeSectionId(params.parentKey) };
      }
      /* accessibility_text_call (CommonUIExtensionSettings) passes extraParams.toggleState */
      if ("toggleState" in params) {
        return { page: "pages/Index", section: "touch_assist" };
      }
    }
    const abilityName = want && want.abilityName ? String(want.abilityName) : "";
    if (abilityName === "SettingsUIExtAbility") {
      return { page: "pages/Index", section: "touch_assist" };
    }
    if (abilityName === "DisplayColorExtAbility") {
      return { page: "pages/Index", section: "display_color" };
    }
    if (abilityName === "BatteryExtAbility") {
      return { page: "pages/Index", section: "battery" };
    }
    if (abilityName === "AudioHapticsExtAbility") {
      return { page: "pages/Index", section: "audio_haptics" };
    }
    if (abilityName === "PrivacyPurifyExtAbility") {
      return { page: "pages/Index", section: "privacy_purify" };
    }
    if (abilityName === "AndroidCompatExtAbility") {
      return { page: "pages/AnCoPlanBPage", section: "android_compat" };
    }
    if (abilityName === "SystemToolsExtAbility") {
      return { page: "pages/Index", section: "system_tools" };
    }
  } catch (_e) {
  }
  return { page: "pages/Index", section: "hub" };
}

export function initSectionEntry(sec: SettingsSectionId): void {
  const clean = normalizeSectionId(sec);
  gEntryRootSection = clean;
  gSectionHistory.length = 0;
  gActiveSection = clean;
  notifySectionListeners(clean);
}

export function navigateToSection(sec: SettingsSectionId): void {
  const clean = normalizeSectionId(sec);
  if (clean === gActiveSection) return;
  if (clean === "hub" && gEntryRootSection === "hub") {
    gSectionHistory.length = 0;
  } else {
    if (gSectionHistory.length === 0 || gSectionHistory[gSectionHistory.length - 1] !== gActiveSection) {
      gSectionHistory.push(gActiveSection);
      if (gSectionHistory.length > MAX_SECTION_HISTORY) {
        gSectionHistory.shift();
      }
    }
  }
  gActiveSection = clean;
  notifySectionListeners(clean);
}

export function handleSectionBack(): boolean {
  if (gSectionHistory.length > 0) {
    const prev = gSectionHistory.pop() as SettingsSectionId;
    gActiveSection = prev;
    notifySectionListeners(prev);
    return true;
  }
  if (gActiveSection !== gEntryRootSection) {
    gActiveSection = gEntryRootSection;
    notifySectionListeners(gEntryRootSection);
    return true;
  }
  return false;
}

export function getEntryRootSection(): SettingsSectionId {
  return gEntryRootSection;
}

export function getSectionHistoryDepth(): number {
  return gSectionHistory.length;
}

export function setActiveSection(sec: SettingsSectionId): void {
  gActiveSection = sec;
  notifySectionListeners(sec);
}

export function getActiveSection(): SettingsSectionId {
  return gActiveSection;
}

export function addSectionListener(fn: (sec: SettingsSectionId) => void): void {
  if (typeof fn === "function" && gSectionListeners.indexOf(fn) < 0) {
    gSectionListeners.push(fn);
  }
}

export function removeSectionListener(fn: ((sec: SettingsSectionId) => void) | undefined): void {
  if (!fn) return;
  const idx = gSectionListeners.indexOf(fn);
  if (idx >= 0) gSectionListeners.splice(idx, 1);
}
