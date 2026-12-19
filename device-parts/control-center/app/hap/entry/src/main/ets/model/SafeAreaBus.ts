/* SPDX-License-Identifier: Apache-2.0 */
/* Plain TypeScript safe-area & host-mode bus (zero functions stored in AppStorage) */
declare const px2vp: any;
declare const LocalStorage: any;

let currentTopVp: number = 48;
let currentBottomVp: number = 16;
let currentLeftVp: number = 0;
let currentRightVp: number = 0;
let currentHostEmbedded: boolean = false;
let currentDarkMode: boolean = false;
let activeExtSession: any = undefined;
const extSessionStack: any[] = [];

const listeners: Array<(topVp: number, botVp: number, leftVp: number, rightVp: number) => void> = [];
const hostListeners: Array<(embedded: boolean) => void> = [];
const darkListeners: Array<(dark: boolean) => void> = [];

/* Plain hex tokens are preserved in getThemePalette() for direct runtime color-mode
 * sync (and offline es2abc compilation without ets-loader $r() macro lowering).
 * Each token aligns with a verified .130 SP10 SystemResources.hap sys.color.* ID
 * (type 10001) recorded in SYS_COLOR_TOKEN_MAP inside NativeUiKit.ts. */
export interface ThemePalette {
  pageBg: string;
  cardBg: string;
  surfaceBg: string;
  pressedBg: string;
  pillInactiveBg: string;
  pillSoftBg: string;
  bannerBg: string;
  backBtnBg: string;
  divider: string;
  rowDivider: string;
  cardBorder: string;
  textPrimary: string;
  textSecondary: string;
  textMuted: string;
  groupHeaderText: string;
  chevronColor: string;
  accent: string;
  accentGreen: string;
  accentOrange: string;
  toggleOffBg: string;
  toggleSelected: string;
  toggleSwitchPoint: string;
  sliderTrack: string;
  sliderSelected: string;
  sliderBlock: string;
  disabledBg: string;
  disabledText: string;
  warningText: string;
  warningBg: string;
  dangerText: string;
  dangerBg: string;
  successText: string;
  neutralBtnBg: string;
  sysBarContent: string;
  overlayScrim: string;
  glassCardBg: string;
  glassTileBg: string;
  glassTileSelectedBg: string;
  glassBtnBg: string;
  glassTrackBg: string;
  glassSliderTrack: string;
  iconBlueBg: string;
  iconBlueFg: string;
  iconPurpleBg: string;
  iconPurpleFg: string;
  iconTealBg: string;
  iconTealFg: string;
  iconGreenBg: string;
  iconGreenFg: string;
  iconIndigoBg: string;
  iconIndigoFg: string;
  iconOrangeBg: string;
  iconOrangeFg: string;
  iconRedBg: string;
  iconRedFg: string;
  torchAccent: string;
  torchAccentText: string;
  coolTint: string;
  warmTint: string;
}

const LIGHT_THEME: ThemePalette = {
  pageBg: "#F1F3F5",            /* sys.color.background_secondary (125831062) */
  cardBg: "#FFFFFF",            /* sys.color.comp_background_list_card (125831127) */
  surfaceBg: "#F5F7FA",         /* sys.color.comp_background_tertiary (125831008) */
  pressedBg: "#E6EAF0",
  pillInactiveBg: "#EFF2F6",    /* sys.color.comp_background_tertiary (125831008) */
  pillSoftBg: "#E6F0FF",
  bannerBg: "#EAF2FF",
  backBtnBg: "#E4E8F0",         /* sys.color.comp_background_tertiary (125831008) */
  divider: "#DCE0E6",           /* sys.color.comp_divider (125831013) */
  rowDivider: "#E5E8EE",        /* sys.color.comp_divider (125831013) */
  cardBorder: "#D8DDE6",
  textPrimary: "#182431",       /* sys.color.font_primary (125830982) */
  textSecondary: "#5A6577",     /* sys.color.font_secondary (125830983) */
  textMuted: "#687382",         /* sys.color.font_tertiary (125830984) */
  groupHeaderText: "#5A6577",   /* sys.color.font_secondary (125830983) */
  chevronColor: "#8B95A5",      /* sys.color.icon_fourth (125830994) */
  accent: "#D62846",            /* sys.color.brand (125830976) */
  accentGreen: "#00A870",       /* sys.color.confirm (125830981) */
  accentOrange: "#D96B16",      /* sys.color.alert (125830980) */
  toggleOffBg: "#8B95A5",
  toggleSelected: "#D62846",    /* sys.color.comp_background_emphasize (125831009) */
  toggleSwitchPoint: "#FFFFFF",
  sliderTrack: "#DCE2EA",
  sliderSelected: "#D62846",    /* sys.color.comp_background_emphasize (125831009) */
  sliderBlock: "#FFFFFF",
  disabledBg: "#E5E9F0",
  disabledText: "#8B95A5",
  warningText: "#B85600",       /* sys.color.alert (125830980) */
  warningBg: "#FFF3E0",
  dangerText: "#D93025",        /* sys.color.warning (125830979) */
  dangerBg: "#FDECEC",
  successText: "#237A3B",       /* sys.color.confirm (125830981) */
  neutralBtnBg: "#E8ECF2",
  sysBarContent: "#182431",
  overlayScrim: "#66000000",
  glassCardBg: "#F0F5F7FA",
  glassTileBg: "#FFFFFF",
  glassTileSelectedBg: "#E6F0FF",
  glassBtnBg: "#E4E8F0",
  glassTrackBg: "#DCE2EA",
  glassSliderTrack: "#C5CEDB",
  iconBlueBg: "#E6F0FF",
  iconBlueFg: "#D62846",
  iconPurpleBg: "#F0E8FF",
  iconPurpleFg: "#6B4EFF",
  iconTealBg: "#E0F5F2",
  iconTealFg: "#00897B",
  iconGreenBg: "#E3F7ED",
  iconGreenFg: "#00A870",
  iconIndigoBg: "#E8ECFF",
  iconIndigoFg: "#3D5AFE",
  iconOrangeBg: "#FFF0E0",
  iconOrangeFg: "#D96B16",
  iconRedBg: "#FDECEC",
  iconRedFg: "#D93025",
  torchAccent: "#C97D00",
  torchAccentText: "#FFFFFF",
  coolTint: "#4C84F5",
  warmTint: "#E88B2E"
};

const DARK_THEME: ThemePalette = {
  pageBg: "#000000",            /* sys.color.background_primary dark (125831061) */
  cardBg: "#1C1C1E",            /* sys.color.comp_background_list_card dark (125831127) */
  surfaceBg: "#262629",         /* sys.color.comp_background_tertiary dark (125831008) */
  pressedBg: "#2E2E32",
  pillInactiveBg: "#2A2A2E",    /* sys.color.comp_background_tertiary dark (125831008) */
  pillSoftBg: "#1E2D47",
  bannerBg: "#18253A",
  backBtnBg: "#2C2C2E",         /* sys.color.comp_background_tertiary dark (125831008) */
  divider: "#303238",           /* sys.color.comp_divider dark (125831013) */
  rowDivider: "#2E3036",        /* sys.color.comp_divider dark (125831013) */
  cardBorder: "#3A3A3F",
  textPrimary: "#F2F4F7",       /* sys.color.font_primary dark (125830982) */
  textSecondary: "#A3ACB9",     /* sys.color.font_secondary dark (125830983) */
  textMuted: "#8E96A4",         /* sys.color.font_tertiary dark (125830984) */
  groupHeaderText: "#98A0AD",   /* sys.color.font_secondary dark (125830983) */
  chevronColor: "#757D8A",      /* sys.color.icon_fourth dark (125830994) */
  accent: "#317AF7",            /* sys.color.brand dark (125830976) */
  accentGreen: "#19B37D",       /* sys.color.confirm dark (125830981) */
  accentOrange: "#E8822E",      /* sys.color.alert dark (125830980) */
  toggleOffBg: "#525866",
  toggleSelected: "#317AF7",    /* sys.color.comp_background_emphasize dark (125831009) */
  toggleSwitchPoint: "#FFFFFF",
  sliderTrack: "#3A3E48",
  sliderSelected: "#317AF7",    /* sys.color.comp_background_emphasize dark (125831009) */
  sliderBlock: "#FFFFFF",
  disabledBg: "#2B2D33",
  disabledText: "#6E7582",
  warningText: "#F59E42",       /* sys.color.alert dark (125830980) */
  warningBg: "#382914",
  dangerText: "#FF6B6B",        /* sys.color.warning dark (125830979) */
  dangerBg: "#3A1E1E",
  successText: "#5CD679",       /* sys.color.confirm dark (125830981) */
  neutralBtnBg: "#2E3138",
  sysBarContent: "#F2F4F7",
  overlayScrim: "#990B0D12",
  glassCardBg: "#CC1E2024",
  glassTileBg: "#262A32",
  glassTileSelectedBg: "#343E52",
  glassBtnBg: "#343944",
  glassTrackBg: "#2C313B",
  glassSliderTrack: "#404654",
  iconBlueBg: "#1A2E4C",
  iconBlueFg: "#5C9BFF",
  iconPurpleBg: "#2E2048",
  iconPurpleFg: "#A68CFF",
  iconTealBg: "#163834",
  iconTealFg: "#3EC9B8",
  iconGreenBg: "#163628",
  iconGreenFg: "#2CD196",
  iconIndigoBg: "#1F274D",
  iconIndigoFg: "#7C94FF",
  iconOrangeBg: "#3D2814",
  iconOrangeFg: "#F59A45",
  iconRedBg: "#3D1D1D",
  iconRedFg: "#FF6B6B",
  torchAccent: "#FFD86B",
  torchAccentText: "#182431",
  coolTint: "#9CC2FF",
  warmTint: "#FFB86C"
};

export function getThemePalette(dark: boolean): ThemePalette {
  return dark ? DARK_THEME : LIGHT_THEME;
}

export function getDarkMode(): boolean {
  return currentDarkMode;
}

export function setDarkMode(dark: boolean): void {
  const next = Boolean(dark);
  currentDarkMode = next;
  for (let i = 0; i < darkListeners.length; ++i) {
    try {
      darkListeners[i](next);
    } catch (_e) {
    }
  }
}

export function addDarkModeListener(fn: (dark: boolean) => void): void {
  if (typeof fn !== "function") return;
  if (darkListeners.indexOf(fn) < 0) {
    darkListeners.push(fn);
  }
}

export function removeDarkModeListener(fn: ((dark: boolean) => void) | undefined): void {
  if (typeof fn !== "function") return;
  const idx = darkListeners.indexOf(fn);
  if (idx >= 0) {
    darkListeners.splice(idx, 1);
  }
}

export function syncColorModeFromConfig(cfg: any): boolean {
  try {
    if (cfg && typeof cfg.colorMode === "number") {
      /* HarmonyOS ConfigurationConstant.ColorMode: COLOR_MODE_DARK=0, COLOR_MODE_LIGHT=1, NOT_SET=-1 */
      if (cfg.colorMode === 0) {
        setDarkMode(true);
        return true;
      }
      if (cfg.colorMode === 1) {
        setDarkMode(false);
        return false;
      }
    }
  } catch (_e) {
  }
  return currentDarkMode;
}

export interface AvoidAreaMetrics {
  topVp: number;
  botVp: number;
  leftVp: number;
  rightVp: number;
  hasAvoidApi: boolean;
}

export interface AvoidAreaOptions {
  hintTopVp: number;
  embedded: boolean;
  fullscreenHostHint?: boolean;
  fullScreenActive?: boolean;
  fallbackTopVp: number;
  fallbackBotVp: number;
}

export function pxToVpCeil(pxVal: number): number {
  if (!pxVal || !Number.isFinite(pxVal) || pxVal <= 0) return 0;
  let vp = 0;
  try {
    vp = (typeof px2vp === "function") ? Number(px2vp(pxVal)) : (pxVal / 4.0);
  } catch (_e) {
    vp = pxVal / 4.0;
  }
  if (!Number.isFinite(vp) || vp <= 0) {
    vp = pxVal / 4.0;
  }
  return Math.ceil(vp);
}

export function computeSafeVp(pxVal: number, minVp: number, extraVp: number): number {
  if (!pxVal || !Number.isFinite(pxVal) || pxVal <= 0) return minVp;
  const res = pxToVpCeil(pxVal) + extraVp;
  return res > minVp ? res : minVp;
}

export function parseStatusBarHintVp(rawVal: any): number {
  if (rawVal === undefined || rawVal === null) return 0;
  let num = NaN;
  let forcePx = false;
  if (typeof rawVal === "number") {
    num = rawVal;
  } else if (typeof rawVal === "string") {
    const trimmed = rawVal.trim().toLowerCase();
    if (trimmed.length === 0) return 0;
    forcePx = trimmed.endsWith("px") && !trimmed.endsWith("vp");
    num = parseFloat(trimmed);
  }
  if (!Number.isFinite(num) || num <= 0) return 0;
  const vp = (forcePx || num > 100) ? pxToVpCeil(num) : Math.ceil(num);
  if (vp <= 0) return 0;
  return vp > 120 ? 120 : vp;
}

function clampVp(v: number, lo: number, hi: number): number {
  if (!Number.isFinite(v) || v < lo) return lo;
  return v > hi ? hi : v;
}

export function readAvoidAreaMetrics(proxies: any[], opts: AvoidAreaOptions): AvoidAreaMetrics {
  let topPx = 0;
  let botPx = 0;
  let leftPx = 0;
  let rightPx = 0;
  let hasAvoidApi = false;

  for (let i = 0; i < proxies.length; ++i) {
    const p = proxies[i];
    if (!p || typeof p.getWindowAvoidArea !== "function") continue;
    try {
      const sysArea = p.getWindowAvoidArea(0);
      hasAvoidApi = true;
      if (sysArea && sysArea.visible !== false) {
        if (sysArea.topRect) {
          const t = Number(sysArea.topRect.height || 0);
          if (Number.isFinite(t) && t > topPx) topPx = t;
        }
        if (sysArea.bottomRect) {
          const b = Number(sysArea.bottomRect.height || 0);
          if (Number.isFinite(b) && b > botPx) botPx = b;
        }
        if (sysArea.leftRect) {
          const l = Number(sysArea.leftRect.width || 0);
          if (Number.isFinite(l) && l > leftPx) leftPx = l;
        }
        if (sysArea.rightRect) {
          const r = Number(sysArea.rightRect.width || 0);
          if (Number.isFinite(r) && r > rightPx) rightPx = r;
        }
      }
    } catch (_e0) {
    }
    try {
      const cutArea = p.getWindowAvoidArea(1);
      hasAvoidApi = true;
      if (cutArea && cutArea.visible !== false) {
        if (cutArea.topRect) {
          const cutH = Number(cutArea.topRect.height || 0);
          const cutTop = Number(cutArea.topRect.top || 0);
          if (Number.isFinite(cutH) && cutH > 0) {
            const cutEnd = (Number.isFinite(cutTop) && cutTop > 0 ? cutTop : 0) + cutH;
            if (cutEnd > topPx) topPx = cutEnd;
          }
        }
        if (cutArea.bottomRect) {
          const cb = Number(cutArea.bottomRect.height || 0);
          if (Number.isFinite(cb) && cb > botPx) botPx = cb;
        }
        if (cutArea.leftRect) {
          const clW = Number(cutArea.leftRect.width || 0);
          const clL = Number(cutArea.leftRect.left || 0);
          if (Number.isFinite(clW) && clW > 0) {
            const clEnd = (Number.isFinite(clL) && clL > 0 ? clL : 0) + clW;
            if (clEnd > leftPx) leftPx = clEnd;
          }
        }
        if (cutArea.rightRect) {
          const crW = Number(cutArea.rightRect.width || 0);
          if (Number.isFinite(crW) && crW > rightPx) rightPx = crW;
        }
      }
    } catch (_e1) {
    }
    try {
      const navArea = p.getWindowAvoidArea(4);
      hasAvoidApi = true;
      if (navArea && navArea.visible !== false && navArea.bottomRect) {
        const nb = Number(navArea.bottomRect.height || 0);
        if (Number.isFinite(nb) && nb > botPx) botPx = nb;
      }
    } catch (_e4) {
    }
  }

  let topVp: number;
  let botVp: number;
  if (opts.embedded) {
    const hintVp = opts.hintTopVp > 0 ? opts.hintTopVp : 0;
    if (topPx > 0 || hintVp > 0) {
      const fromPx = topPx > 0 ? (pxToVpCeil(topPx) + 6) : 0;
      const fromHint = hintVp > 0 ? (hintVp + 6) : 0;
      topVp = Math.max(fromPx, fromHint, 44);
      botVp = botPx > 0 ? Math.max(pxToVpCeil(botPx) + 4, 16) : 16;
    } else if (opts.fullscreenHostHint) {
      /* Settings full-screen UIExtension host (expandSafeArea): guard against transient 0 avoidArea before attach. */
      topVp = opts.fallbackTopVp;
      botVp = botPx > 0 ? Math.max(pxToVpCeil(botPx) + 4, opts.fallbackBotVp) : opts.fallbackBotVp;
    } else if (hasAvoidApi) {
      /* Host UIExtensionComponent already inset content below host header (0 avoid area). */
      topVp = 8;
      botVp = botPx > 0 ? Math.max(pxToVpCeil(botPx) + 4, 12) : 12;
    } else {
      topVp = opts.fallbackTopVp;
      botVp = opts.fallbackBotVp;
    }
  } else if (opts.fullScreenActive === false && hasAvoidApi && topPx <= 0) {
    /* Non-fullscreen standalone window already inset by WindowManager: avoid doubled top gap. */
    topVp = 8;
    botVp = botPx > 0 ? Math.max(pxToVpCeil(botPx) + 4, 12) : 12;
  } else {
    topVp = computeSafeVp(topPx, opts.fallbackTopVp, 8);
    botVp = computeSafeVp(botPx, opts.fallbackBotVp, 4);
  }

  const leftVp = leftPx > 0 ? (pxToVpCeil(leftPx) + 4) : 0;
  const rightVp = rightPx > 0 ? (pxToVpCeil(rightPx) + 4) : 0;

  return {
    topVp: clampVp(topVp, 0, 120),
    botVp: clampVp(botVp, 0, 80),
    leftVp: clampVp(leftVp, 0, 80),
    rightVp: clampVp(rightVp, 0, 80),
    hasAvoidApi
  };
}

export function applyWindowThemeColors(winOrSession: any, dark: boolean): void {
  if (!winOrSession) return;
  const th = getThemePalette(dark);
  try {
    if (typeof winOrSession.setWindowBackgroundColor === "function") {
      winOrSession.setWindowBackgroundColor(th.pageBg);
    }
  } catch (_eBg) {
  }
  try {
    if (typeof winOrSession.setWindowSystemBarProperties === "function") {
      const p = winOrSession.setWindowSystemBarProperties({
        statusBarColor: "#00000000",
        navigationBarColor: "#00000000",
        statusBarContentColor: th.sysBarContent,
        navigationBarContentColor: th.sysBarContent
      });
      if (p && typeof p.catch === "function") {
        p.catch(() => {});
      }
    }
  } catch (_eBar) {
  }
}

export function configureStandaloneWindow(
  mainWin: any,
  onFullScreenResult?: (active: boolean) => void
): void {
  if (!mainWin) return;
  applyWindowThemeColors(mainWin, currentDarkMode);
  try {
    if (typeof mainWin.setWindowLayoutFullScreen === "function") {
      const res = mainWin.setWindowLayoutFullScreen(true);
      if (res && typeof res.then === "function") {
        res.then(() => {
          if (typeof onFullScreenResult === "function") onFullScreenResult(true);
        }).catch(() => {
          if (typeof onFullScreenResult === "function") onFullScreenResult(false);
        });
      } else if (typeof onFullScreenResult === "function") {
        onFullScreenResult(true);
      }
    }
  } catch (_eFs) {
    if (typeof onFullScreenResult === "function") onFullScreenResult(false);
  }
}

export function getSafeTopVp(): number {
  return currentTopVp;
}

export function getSafeBottomVp(): number {
  return currentBottomVp;
}

export function getSafeLeftVp(): number {
  return currentLeftVp;
}

export function getSafeRightVp(): number {
  return currentRightVp;
}

export function updateSafeArea(
  topVp: number,
  botVp: number,
  leftVp: number = 0,
  rightVp: number = 0
): void {
  const cleanTop = clampVp(topVp, 0, 120);
  const cleanBot = clampVp(botVp, 0, 80);
  const cleanLeft = clampVp(leftVp, 0, 80);
  const cleanRight = clampVp(rightVp, 0, 80);
  currentTopVp = cleanTop;
  currentBottomVp = cleanBot;
  currentLeftVp = cleanLeft;
  currentRightVp = cleanRight;
  for (let i = 0; i < listeners.length; ++i) {
    try {
      listeners[i](cleanTop, cleanBot, cleanLeft, cleanRight);
    } catch (_e) {
    }
  }
}

export function addSafeAreaListener(
  fn: (topVp: number, botVp: number, leftVp: number, rightVp: number) => void
): void {
  if (typeof fn !== "function") return;
  if (listeners.indexOf(fn) < 0) {
    listeners.push(fn);
  }
}

export function removeSafeAreaListener(
  fn: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined
): void {
  if (typeof fn !== "function") return;
  const idx = listeners.indexOf(fn);
  if (idx >= 0) {
    listeners.splice(idx, 1);
  }
}

export function setSafeAreaListener(
  fn: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined
): void {
  listeners.length = 0;
  if (typeof fn === "function") {
    listeners.push(fn);
  }
}

export function getHostEmbedded(): boolean {
  return currentHostEmbedded;
}

export function setHostEmbedded(embedded: boolean): void {
  const next = Boolean(embedded);
  currentHostEmbedded = next;
  for (let i = 0; i < hostListeners.length; ++i) {
    try {
      hostListeners[i](next);
    } catch (_e) {
    }
  }
}

export function addHostEmbeddedListener(fn: (embedded: boolean) => void): void {
  if (typeof fn !== "function") return;
  if (hostListeners.indexOf(fn) < 0) {
    hostListeners.push(fn);
  }
}

export function removeHostEmbeddedListener(fn: ((embedded: boolean) => void) | undefined): void {
  if (typeof fn !== "function") return;
  const idx = hostListeners.indexOf(fn);
  if (idx >= 0) {
    hostListeners.splice(idx, 1);
  }
}

export function setExtensionSession(session: any): void {
  if (session === undefined || session === null) {
    extSessionStack.length = 0;
    activeExtSession = undefined;
    return;
  }
  for (let i = extSessionStack.length - 1; i >= 0; --i) {
    if (extSessionStack[i] === session) {
      extSessionStack.splice(i, 1);
    }
  }
  extSessionStack.push(session);
  activeExtSession = session;
}

export function getActiveExtensionSession(): any {
  return activeExtSession;
}

export function clearExtensionSession(session?: any): boolean {
  if (session === undefined || session === null) {
    extSessionStack.length = 0;
    activeExtSession = undefined;
    return true;
  }
  let removed = false;
  for (let i = extSessionStack.length - 1; i >= 0; --i) {
    if (extSessionStack[i] === session) {
      extSessionStack.splice(i, 1);
      removed = true;
    }
  }
  if (!removed && activeExtSession === session) {
    removed = true;
  }
  activeExtSession = extSessionStack.length > 0 ? extSessionStack[extSessionStack.length - 1] : undefined;
  return removed;
}

export function requestHostBack(sessionOverride?: any): boolean {
  const target = sessionOverride !== undefined ? sessionOverride : activeExtSession;
  try {
    if (target && typeof target.sendData === "function") {
      target.sendData({ action: "pop" });
      return true;
    }
  } catch (_e) {
  }
  return false;
}

/* Per-session host registry (isolated from Settings extSessionStack/hostEmbedded) so
 * QuickControlTileExtAbility / PowerDialogExtAbility NEVER send {action:"pop"} to a
 * background SettingsMenuExtAbility / TouchAssistExtAbility session. */
export const HOST_SESSION_TOKEN_KEY: string = "uniohosHostSessionToken";

export type HostSessionKind = "settings" | "panel";

export interface HostSessionRecord {
  token: string;
  kind: HostSessionKind;
  abilityName: string;
  page: string;
  session: any;
  context: any;
}

let nextHostSessionSeq: number = 0;
const hostSessionByToken: Map<string, HostSessionRecord> = new Map();
const pendingHostTokensByPage: Map<string, string[]> = new Map();
const retiredHostSessionMeta: Map<string, string> = new Map();
const MAX_RETIRED_HOST_SESSION_META: number = 64;

function recordRetiredHostSession(rec: HostSessionRecord): void {
  if (rec.abilityName.length === 0) return;
  if (retiredHostSessionMeta.has(rec.token)) {
    retiredHostSessionMeta.delete(rec.token);
  }
  retiredHostSessionMeta.set(rec.token, rec.abilityName);
  while (retiredHostSessionMeta.size > MAX_RETIRED_HOST_SESSION_META) {
    const firstKey = retiredHostSessionMeta.keys().next().value;
    if (firstKey === undefined) break;
    retiredHostSessionMeta.delete(firstKey);
  }
}

function isTokenAbilityMismatch(
  recAbilityName: string,
  hasHostCtx: boolean,
  extName: string,
  abName: string
): boolean {
  if (!hasHostCtx) return false;
  if (abName.length > 0 && extName.length === 0) return true;
  if (extName.length > 0 && recAbilityName.length > 0 && recAbilityName !== extName) return true;
  return false;
}

function removePendingHostToken(page: string, token: string): void {
  const q = pendingHostTokensByPage.get(page);
  if (!q) return;
  for (let i = q.length - 1; i >= 0; --i) {
    if (q[i] === token) q.splice(i, 1);
  }
  if (q.length === 0) {
    pendingHostTokensByPage.delete(page);
  }
}

export function createHostSessionLocalStorage(token: string): any {
  if (!token || typeof LocalStorage !== "function") return undefined;
  try {
    const initData: Record<string, string> = {};
    initData[HOST_SESSION_TOKEN_KEY] = token;
    return new LocalStorage(initData);
  } catch (_e) {
    return undefined;
  }
}

export function readSharedHostLocalStorage(): any {
  try {
    if (typeof LocalStorage !== "undefined" && typeof LocalStorage.getShared === "function") {
      return LocalStorage.getShared();
    }
  } catch (_e) {
  }
  return undefined;
}

function readTokenFromStorage(storage: any): string {
  try {
    if (storage && typeof storage.get === "function") {
      const v = storage.get(HOST_SESSION_TOKEN_KEY);
      if (typeof v === "string" && v.length > 0) return v;
    }
  } catch (_e) {
  }
  return "";
}

function readHostContextFromView(view: any): any {
  try {
    if (view && typeof view.getUIContext === "function") {
      const uiCtx = view.getUIContext();
      if (uiCtx && typeof uiCtx.getHostContext === "function") {
        return uiCtx.getHostContext();
      }
    }
  } catch (_e) {
  }
  return undefined;
}

function readTokenFromView(view: any): string {
  if (!view || typeof view !== "object") return "";
  const fromLocal = readTokenFromStorage(view.localStorage_);
  if (fromLocal.length > 0) return fromLocal;
  try {
    if (typeof view.getUIContext === "function") {
      const uiCtx = view.getUIContext();
      if (uiCtx && typeof uiCtx.getSharedLocalStorage === "function") {
        const fromUi = readTokenFromStorage(uiCtx.getSharedLocalStorage());
        if (fromUi.length > 0) return fromUi;
      }
    }
  } catch (_e) {
  }
  return "";
}

export function registerHostSession(
  kind: HostSessionKind,
  abilityName: string,
  page: string,
  session: any,
  context?: any
): string {
  if (session !== undefined && session !== null) {
    unregisterHostSession(session);
  }
  const token = kind + "-sess-" + String(++nextHostSessionSeq);
  const rec: HostSessionRecord = {
    token,
    kind,
    abilityName: String(abilityName || ""),
    page: String(page || ""),
    session,
    context
  };
  hostSessionByToken.set(token, rec);
  if (rec.page.length > 0) {
    let q = pendingHostTokensByPage.get(rec.page);
    if (!q) {
      q = [];
      pendingHostTokensByPage.set(rec.page, q);
    }
    q.push(token);
    if (q.length > 16) {
      q.shift();
    }
  }
  return token;
}

export function unregisterHostSession(sessionOrToken: any): boolean {
  if (sessionOrToken === undefined || sessionOrToken === null) return false;
  if (typeof sessionOrToken === "string") {
    const rec = hostSessionByToken.get(sessionOrToken);
    if (!rec) return false;
    hostSessionByToken.delete(sessionOrToken);
    removePendingHostToken(rec.page, rec.token);
    recordRetiredHostSession(rec);
    return true;
  }
  const toDelete: HostSessionRecord[] = [];
  hostSessionByToken.forEach((rec) => {
    if (rec.session === sessionOrToken) {
      toDelete.push(rec);
    }
  });
  for (let i = 0; i < toDelete.length; ++i) {
    hostSessionByToken.delete(toDelete[i].token);
    removePendingHostToken(toDelete[i].page, toDelete[i].token);
    recordRetiredHostSession(toDelete[i]);
  }
  return toDelete.length > 0;
}

export function resolvePageHostSessionToken(
  page: string,
  explicitStorage?: any,
  params?: any,
  view?: any,
  allowPendingClaim: boolean = true
): string {
  const fromExplicit = readTokenFromStorage(explicitStorage);
  if (fromExplicit.length > 0) {
    removePendingHostToken(page, fromExplicit);
    return fromExplicit;
  }
  if (params && typeof params === "object") {
    const fromParam = typeof params[HOST_SESSION_TOKEN_KEY] === "string"
      ? params[HOST_SESSION_TOKEN_KEY].trim()
      : "";
    if (fromParam.length > 0) {
      removePendingHostToken(page, fromParam);
      return fromParam;
    }
    const fromParamStorage = readTokenFromStorage(params.localStorage);
    if (fromParamStorage.length > 0) {
      removePendingHostToken(page, fromParamStorage);
      return fromParamStorage;
    }
  }
  const fromView = readTokenFromView(view);
  if (fromView.length > 0) {
    removePendingHostToken(page, fromView);
    return fromView;
  }
  const fromShared = readTokenFromStorage(readSharedHostLocalStorage());
  if (fromShared.length > 0) {
    removePendingHostToken(page, fromShared);
    return fromShared;
  }
  /* When UIContext already exposes an explicit host ability context (real API 12+
   * runtime), only claim a pending token if its abilityName matches; never steal
   * another ability's unclaimed token. */
  const hostCtx = readHostContextFromView(view);
  const extName = (hostCtx && hostCtx.extensionAbilityInfo && typeof hostCtx.extensionAbilityInfo.name === "string")
    ? hostCtx.extensionAbilityInfo.name
    : "";
  const abName = (hostCtx && hostCtx.abilityInfo && typeof hostCtx.abilityInfo.name === "string")
    ? hostCtx.abilityInfo.name
    : "";
  if (abName.length > 0 && extName.length === 0) {
    return "";
  }
  if (!allowPendingClaim) {
    return "";
  }
  const q = pendingHostTokensByPage.get(page);
  if (q && q.length > 0) {
    for (let i = 0; i < q.length; ++i) {
      const cand = q[i];
      const rec = hostSessionByToken.get(cand);
      if (!rec) continue;
      if (extName.length > 0 && rec.abilityName !== extName) continue;
      q.splice(i, 1);
      if (q.length === 0) pendingHostTokensByPage.delete(page);
      return cand;
    }
  }
  return "";
}

function invokeOwnSendDataPop(session: any): boolean {
  try {
    if (session && typeof session.sendData === "function") {
      session.sendData({ action: "pop" });
      return true;
    }
  } catch (_e) {
  }
  return false;
}

function isHostSessionActive(rec: HostSessionRecord): boolean {
  return hostSessionByToken.get(rec.token) === rec;
}

function hasOtherActiveSessionForContext(ctx: any, excludeToken: string): boolean {
  if (ctx === undefined || ctx === null) return false;
  let found = false;
  hostSessionByToken.forEach((other) => {
    if (!found && other.token !== excludeToken && other.context === ctx) {
      found = true;
    }
  });
  return found;
}

function dismissContextOrOwnSendData(rec: HostSessionRecord): boolean {
  if (!isHostSessionActive(rec)) {
    return false;
  }
  const ctx = rec.context;
  const session = rec.session;
  if (!hasOtherActiveSessionForContext(ctx, rec.token)) {
    try {
      if (ctx && typeof ctx.terminateSelf === "function") {
        const p = ctx.terminateSelf();
        if (p && typeof p.catch === "function") {
          p.catch(() => {
            if (isHostSessionActive(rec)) {
              invokeOwnSendDataPop(session);
            }
          });
        }
        return true;
      }
    } catch (_e) {
    }
  }
  return invokeOwnSendDataPop(session);
}

function dismissPanelRecord(rec: HostSessionRecord): boolean {
  if (!isHostSessionActive(rec)) {
    return false;
  }
  try {
    if (rec.session && typeof rec.session.terminateSelf === "function") {
      const p = rec.session.terminateSelf();
      if (p && typeof p.catch === "function") {
        p.catch(() => {
          if (isHostSessionActive(rec)) {
            dismissContextOrOwnSendData(rec);
          }
        });
      }
      return true;
    }
  } catch (_e) {
  }
  return dismissContextOrOwnSendData(rec);
}

type TokenCloseOutcome = "closed" | "stale_same_owner" | "skip";

export function requestPanelClose(
  view: any,
  boundToken: string = "",
  startedEmbedded: boolean = false
): boolean {
  const hostCtx = readHostContextFromView(view);
  const hasHostCtx = Boolean(hostCtx);
  const extName = (hostCtx && hostCtx.extensionAbilityInfo && typeof hostCtx.extensionAbilityInfo.name === "string")
    ? hostCtx.extensionAbilityInfo.name
    : "";
  const abName = (hostCtx && hostCtx.abilityInfo && typeof hostCtx.abilityInfo.name === "string")
    ? hostCtx.abilityInfo.name
    : "";
  const tryCloseByToken = (candToken: string): TokenCloseOutcome => {
    if (candToken.length === 0) return "skip";
    const rec = hostSessionByToken.get(candToken);
    if (!rec) {
      const retiredAb = retiredHostSessionMeta.get(candToken) || "";
      if (retiredAb.length > 0 && isTokenAbilityMismatch(retiredAb, hasHostCtx, extName, abName)) {
        return "skip";
      }
      /* Stale or already-destroyed bound session of the same/unknown owner: fail closed. */
      return "stale_same_owner";
    }
    if (isTokenAbilityMismatch(rec.abilityName, hasHostCtx, extName, abName)) {
      return "skip";
    }
    const okClose = rec.kind === "panel" ? dismissPanelRecord(rec) : requestHostBack(rec.session);
    return okClose ? "closed" : "stale_same_owner";
  };

  const initialToken = typeof boundToken === "string" ? boundToken.trim() : "";
  if (initialToken.length > 0) {
    const first = tryCloseByToken(initialToken);
    if (first === "closed") return true;
    if (first === "stale_same_owner") return false;
  }
  const viewToken = (readTokenFromView(view) || readTokenFromStorage(readSharedHostLocalStorage())).trim();
  if (viewToken.length > 0 && viewToken !== initialToken) {
    const second = tryCloseByToken(viewToken);
    if (second === "closed") return true;
    if (second === "stale_same_owner") return false;
  }

  if (hostCtx) {
    if (extName === "QuickControlTileExtAbility" || extName === "PowerDialogExtAbility") {
      let matched: HostSessionRecord | undefined = undefined;
      let matchCount = 0;
      hostSessionByToken.forEach((rec) => {
        if (rec.kind === "panel" && rec.context === hostCtx) {
          matched = rec;
          matchCount += 1;
        }
      });
      if (matchCount === 1 && matched !== undefined) {
        return dismissPanelRecord(matched);
      }
      if (matchCount > 1) {
        /* Multiple active panel sessions share this context without a distinguishing token. */
        return false;
      }
      try {
        if (typeof hostCtx.terminateSelf === "function") {
          const p = hostCtx.terminateSelf();
          if (p && typeof p.catch === "function") p.catch(() => {});
          return true;
        }
      } catch (_e) {
      }
      return false;
    }
    if (extName === "SettingsMenuExtAbility" || extName === "SettingsUIExtAbility") {
      let matchedSettings: HostSessionRecord | undefined = undefined;
      hostSessionByToken.forEach((rec) => {
        if (rec.kind === "settings" && rec.context === hostCtx) {
          matchedSettings = rec;
        }
      });
      if (matchedSettings !== undefined) {
        return requestHostBack(matchedSettings.session);
      }
      return requestHostBack();
    }
    if (abName.length > 0 || extName.length > 0) {
      try {
        if (typeof hostCtx.terminateSelf === "function") {
          const p = hostCtx.terminateSelf();
          if (p && typeof p.catch === "function") p.catch(() => {});
          return true;
        }
      } catch (_e) {
      }
      return false;
    }
  }

  /* Legacy/Settings-hosted direct fallback when neither LocalStorage nor UIContext is available. */
  if (startedEmbedded && currentHostEmbedded) {
    return requestHostBack();
  }
  return false;
}
