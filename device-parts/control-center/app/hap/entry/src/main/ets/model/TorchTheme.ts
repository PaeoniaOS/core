/* SPDX-License-Identifier: Apache-2.0
 * TorchTheme.ts - Dedicated adaptive frosted-glass and liquid light pillar palette
 * tokens for QuickTile.ts, decoupled from core HarmonyOS native Settings tokens
 * in SafeAreaBus.ts.
 */
export interface TorchThemePalette {
  glassCardBg: string;
  glassTileBg: string;
  glassTileSelectedBg: string;
  glassBtnBg: string;
  glassTrackBg: string;
  glassSliderTrack: string;
  torchAccent: string;
  torchAccentText: string;
  torchGlassTrackBg: string;
  torchGlassBorder: string;
  torchTickColor: string;
  torchTickLitColor: string;
  torchFillBottom: string;
  torchFillMid: string;
  torchFillTop: string;
  torchMeniscusHighlight: string;
  torchGlowShadow: string;
  torchBadgeOnBg: string;
  torchBadgeOnFg: string;
  torchBadgeOnBorder: string;
  torchBadgeOffBg: string;
  torchBadgeOffFg: string;
  torchBadgeOffBorder: string;
  torchStatusDangerPillBg: string;
  torchStatusDangerPillFg: string;
  torchStatusWarnPillBg: string;
  torchStatusWarnPillFg: string;
  torchStatusPillBorder: string;
  coolTint: string;
  warmTint: string;
}

const TORCH_LIGHT_THEME: TorchThemePalette = {
  glassCardBg: "#F0F5F7FA",
  glassTileBg: "#FFFFFF",
  glassTileSelectedBg: "#E6F0FF",
  glassBtnBg: "#E4E8F0",
  glassTrackBg: "#DCE2EA",
  glassSliderTrack: "#C5CEDB",
  torchAccent: "#C97D00",
  torchAccentText: "#FFFFFF",
  torchGlassTrackBg: "#2E1E2430",
  torchGlassBorder: "#66FFFFFF",
  torchTickColor: "#40FFFFFF",
  torchTickLitColor: "#2E8C6200",
  torchFillBottom: "#FFFDF7",
  torchFillMid: "#FFF0BE",
  torchFillTop: "#FFE08A",
  torchMeniscusHighlight: "#CCFFFFFF",
  torchGlowShadow: "#66FFD86B",
  torchBadgeOnBg: "#EBFFFDF4",
  torchBadgeOnFg: "#C48300",
  torchBadgeOnBorder: "#73FFE08A",
  torchBadgeOffBg: "#1A182431",
  torchBadgeOffFg: "#2D3644",
  torchBadgeOffBorder: "#33FFFFFF",
  torchStatusDangerPillBg: "#C72A1216",
  torchStatusDangerPillFg: "#FFE6E4",
  torchStatusWarnPillBg: "#C72E210C",
  torchStatusWarnPillFg: "#FFEAC0",
  torchStatusPillBorder: "#38FFFFFF",
  coolTint: "#4C84F5",
  warmTint: "#E88B2E"
};

const TORCH_DARK_THEME: TorchThemePalette = {
  glassCardBg: "#CC1E2024",
  glassTileBg: "#262A32",
  glassTileSelectedBg: "#343E52",
  glassBtnBg: "#343944",
  glassTrackBg: "#2C313B",
  glassSliderTrack: "#404654",
  torchAccent: "#FFD86B",
  torchAccentText: "#182431",
  torchGlassTrackBg: "#4D202530",
  torchGlassBorder: "#3DFFFFFF",
  torchTickColor: "#33FFFFFF",
  torchTickLitColor: "#267A5400",
  torchFillBottom: "#FFFDF7",
  torchFillMid: "#FFEFB8",
  torchFillTop: "#FFE08A",
  torchMeniscusHighlight: "#B8FFFFFF",
  torchGlowShadow: "#73FFE08A",
  torchBadgeOnBg: "#EBFFFDF2",
  torchBadgeOnFg: "#B87A00",
  torchBadgeOnBorder: "#66FFE08A",
  torchBadgeOffBg: "#26FFFFFF",
  torchBadgeOffFg: "#E8EDF4",
  torchBadgeOffBorder: "#24FFFFFF",
  torchStatusDangerPillBg: "#D12E1418",
  torchStatusDangerPillFg: "#FFA39E",
  torchStatusWarnPillBg: "#D133240C",
  torchStatusWarnPillFg: "#FFD884",
  torchStatusPillBorder: "#33FFFFFF",
  coolTint: "#9CC2FF",
  warmTint: "#FFB86C"
};

export function getTorchThemePalette(dark: boolean): TorchThemePalette {
  return dark ? TORCH_DARK_THEME : TORCH_LIGHT_THEME;
}
