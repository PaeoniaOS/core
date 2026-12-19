/* SPDX-License-Identifier: Apache-2.0
 * NativeUiKit.ts - Shared HarmonyOS 7.0 native ArkUI component helpers for
 * org.uniohos.device.services (hand-lowered ViewPU compiled by es2abc API 12).
 *
 * Verified against .130 SP10 Settings.hap ets/modules.abc & SystemResources.hap:
 *   - Container components (MUST call .pop()): Column, Row, Scroll, Text, Button, Toggle
 *   - Leaf components (MUST NOT call .pop()): Divider, Radio, Slider, SymbolGlyph, TextInput
 *   - SymbolGlyph.fontColor accepts a ResourceColor array: [color]
 *   - Every SYS_SYMBOL numeric ID (0x07800000 + order, type 40000) is verified present
 *     in .130 SP10 SystemResources.hap RestoolV2 DATA table.
 */
import { getThemePalette } from "./SafeAreaBus";
import type { ThemePalette } from "./SafeAreaBus";

declare const Column: any;
declare const Row: any;
declare const Text: any;
declare const Button: any;
declare const ButtonType: any;
declare const Toggle: any;
declare const ToggleType: any;
declare const Radio: any;
declare const Slider: any;
declare const SliderStyle: any;
declare const Divider: any;
declare const SymbolGlyph: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const TextAlign: any;
declare const TextOverflow: any;
declare const WordBreak: any;
declare const Visibility: any;

export const PAGE_PAD_H: number = 16;
export const CARD_RADIUS: number = 20;
export const INNER_RADIUS: number = 14;
export const DIVIDER_STROKE: number = 0.5;
export const TITLE_FP: number = 16;
export const SUBTITLE_FP: number = 14;
export const GROUP_HEADER_FP: number = 14;
export const MAX_FONT_SCALE: number = 1.75;
export const HEADER_BACK_SIZE: number = 34;
export const HEADER_ICON_SIZE: number = 20;
export const ROW_ICON_BOX: number = 36;
export const ROW_ICON_SIZE: number = 20;
export const CHEVRON_SIZE: number = 16;
export const CARD_PAD_H: number = 16;

export const SYS_SYMBOL = {
  chevron_backward: 125833534,
  chevron_left: 125832663,
  chevron_right: 125832664,
  chevron_up: 125832665,
  chevron_down: 125832666,
  arrow_left: 125832679,
  battery: 125831561,
  bolt_fill: 125833602,
  speaker_wave_3_fill: 125831511,
  hand_point_up_tap_fill: 125832151,
  hand_tap: 125832152,
  lock_shield_fill: 125834947,
  shield_checkered: 125832274,
  square_grid_2x2: 125831558,
  gearshape_fill: 125831494,
  wrench_and_screwdriver: 125832927,
  power: 125831580,
  flashlight_on_fill: 125831529,
  doc_text: 125831910,
  info_circle: 125832646,
  exclamationmark_triangle_fill: 125832995,
  checkmark: 125831490,
  xmark: 125831487,
  arrow_clockwise: 125831551,
  arrow_down_circle: 125833443,
  sun_max_fill: 125831497
} as const;

/* Verified .130 SP10 sys.color.* IDs (type 10001) mapped from SafeAreaBus ThemePalette. */
export const SYS_COLOR_TOKEN_MAP: Record<string, { sysName: string; id: number; type: number }> = {
  pageBg: { sysName: "sys.color.background_secondary", id: 125831062, type: 10001 },
  pageBgDark: { sysName: "sys.color.background_primary", id: 125831061, type: 10001 },
  cardBg: { sysName: "sys.color.comp_background_list_card", id: 125831127, type: 10001 },
  surfaceBg: { sysName: "sys.color.comp_background_tertiary", id: 125831008, type: 10001 },
  divider: { sysName: "sys.color.comp_divider", id: 125831013, type: 10001 },
  textPrimary: { sysName: "sys.color.font_primary", id: 125830982, type: 10001 },
  textSecondary: { sysName: "sys.color.font_secondary", id: 125830983, type: 10001 },
  textMuted: { sysName: "sys.color.font_tertiary", id: 125830984, type: 10001 },
  chevronColor: { sysName: "sys.color.icon_fourth", id: 125830994, type: 10001 },
  accent: { sysName: "sys.color.brand", id: 125830976, type: 10001 },
  toggleSelected: { sysName: "sys.color.comp_background_emphasize", id: 125831009, type: 10001 },
  dangerText: { sysName: "sys.color.warning", id: 125830979, type: 10001 },
  accentOrange: { sysName: "sys.color.alert", id: 125830980, type: 10001 },
  accentGreen: { sysName: "sys.color.confirm", id: 125830981, type: 10001 }
};

export interface SysResourceRef {
  id: number;
  type: number;
  params: any[];
  bundleName: string;
  moduleName: string;
}

export function sysSymbol(id: number): SysResourceRef {
  return {
    id,
    type: 40000,
    params: [],
    bundleName: "org.uniohos.device.services",
    moduleName: "entry"
  };
}

export function wordBreakSafe(): number {
  if (typeof WordBreak !== "undefined" && typeof WordBreak.BREAK_WORD === "number") {
    return WordBreak.BREAK_WORD;
  }
  return 2;
}

export function sanitizeUserMessage(raw: any, fallback: string): string {
  const s = String(raw === undefined || raw === null ? "" : raw)
    .split(String.fromCharCode(183)).join(" ")
    .split(String.fromCharCode(12539)).join(" ")
    .replace(/Option\s*1\s+controller\s+missing\s+structured\s+JSON\s+receipt(?:\s*\([^)]*\))?/gi, "安装包安装服务未返回有效回执")
    .replace(/Option\s*1\s+controller\s+receipt\s+did\s+not\s+confirm\s+pmsInstalled=true(?:\s*\([^)]*\))?/gi, "安装包安装服务未确认安装成功")
    .replace(/\s*[(（]Fail-Closed\s*已拒绝[)）]/gi, "（已安全拒绝）")
    .replace(/\s*[(（]Fail-Closed[)）]/gi, "")
    .replace(/\s*[(（]Fail-Closed\s*[,，:：]\s*([^)）]+)[)）]/gi, "（$1）")
    .replace(/已按\s*Fail-Closed\s*/gi, "已按安全策略")
    .replace(/Fail-Closed/gi, "安全拦截")
    .replace(/\s*\(@ohos:hmos_fusion_manager_napi\)/g, "")
    .replace(/官方融合\s*NAPI\s*(?=[\u4e00-\u9fff])/gi, "官方融合服务")
    .replace(/官方融合\s*NAPI/gi, "官方融合服务")
    .replace(/\bNAPI\b/gi, "系统接口")
    .replace(/\s*\(pending_bms_sync\)/gi, "")
    .replace(/pending_bms_sync/gi, "待同步")
    .replace(/按需控制代理套接字/g, "系统设置服务连接")
    .replace(/按需日志代理套接字/g, "日志服务连接")
    .replace(/按需控制代理/g, "系统设置服务")
    .replace(/按需日志代理/g, "日志服务")
    .replace(/只读日志代理/g, "只读日志服务")
    .replace(/特权安装代理/g, "系统安装服务")
    .replace(/套接字/g, "连接通道")
    .replace(/ctrl[-_]agent/gi, "系统设置服务")
    .replace(/空间音效\s*DAX3/g, "空间音效全景声")
    .replace(/\bDAX3\b/g, "全景声")
    .replace(/\bBLOCKED:\s*/g, "")
    .replace(/\s*\bDJBC\b\s*/g, "启动引导标记")
    .replace(/persist\.dijun\.anco_native\.enable/g, "容器启动开关")
    .replace(/persist\.dijun\.anco_gms_overlay\.mode/g, "覆层模式配置")
    .replace(/persist\.dijun\.anco_mitee_pay\.enable/g, "指纹支付开关")
    .replace(/anco_native_status\.json/g, "容器状态文件")
    .replace(/anco_gms_overlay_status\.json/g, "覆层状态文件")
    .replace(/anco_freezer_status\.json/g, "冻结状态文件")
    .replace(/list_apks_dir_read_failed/g, "无法读取应用清单")
    .replace(/^\s*erofs\s*$/gi, "")
    .replace(/ZIP\/APK\s*魔数/gi, "安装包格式校验")
    .replace(/Shell\s*元字符/gi, "特殊符号")
    .replace(/\s*\((?:ENOENT|ECONNREFUSED|EBUSY|ETIMEDOUT|EACCES|EPERM|EINVAL|ENODEV)\)/g, "")
    .replace(/\s*\(installDetail\)/g, "")
    .replace(/\s*\(pmsInstalled=false\)/g, "")
    .replace(/[ \t]{2,}/g, " ")
    .trim();
  return s.length > 0 ? s : fallback;
}

export function renderSymbolIcon(
  view: any,
  getDark: () => boolean,
  symbolId: number | (() => number),
  sizeVp: number,
  getColor: (th: ThemePalette) => string,
  maxScale: number = 1.0
): void {
  view.observeComponentCreation2(() => {
    const th = getThemePalette(getDark());
    const id = typeof symbolId === "function" ? symbolId() : symbolId;
    SymbolGlyph.create(sysSymbol(id));
    SymbolGlyph.fontSize(sizeVp);
    SymbolGlyph.fontColor([getColor(th)]);
    if (typeof SymbolGlyph.draggable === "function") {
      SymbolGlyph.draggable(false);
    }
    if (typeof SymbolGlyph.maxFontScale === "function") {
      SymbolGlyph.maxFontScale(maxScale);
    }
    if (typeof SymbolGlyph.flexShrink === "function") {
      SymbolGlyph.flexShrink(0);
    }
  }, SymbolGlyph);
  /* Leaf component in .130 SP10 ArkUI: intentionally NO SymbolGlyph.pop() */
}

export function renderDivider(
  view: any,
  getDark: () => boolean,
  indentLeft: number = CARD_PAD_H,
  indentRight: number = CARD_PAD_H
): void {
  view.observeComponentCreation2(() => {
    const th = getThemePalette(getDark());
    Divider.create();
    if (typeof Divider.vertical === "function") {
      Divider.vertical(false);
    }
    Divider.strokeWidth(DIVIDER_STROKE);
    Divider.color(th.divider);
    Divider.margin({ left: indentLeft, right: indentRight });
  }, Divider);
  /* Leaf component in .130 SP10 ArkUI: intentionally NO Divider.pop() */
}

export function renderGroupHeader(
  view: any,
  getDark: () => boolean,
  text: string | (() => string),
  topMargin: number = 8
): void {
  view.observeComponentCreation2(() => {
    const th = getThemePalette(getDark());
    Text.create(typeof text === "function" ? text() : text);
    Text.width("100%");
    Text.fontSize(GROUP_HEADER_FP);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Medium);
    Text.fontColor(th.groupHeaderText);
    Text.padding({ left: 12, right: 12 });
    Text.margin({ top: topMargin, bottom: 2 });
    Text.wordBreak(wordBreakSafe());
  }, Text);
  Text.pop();
}

export interface TopBarOptions {
  getDark: () => boolean;
  getSafeTop: () => number;
  getSafeLeft: () => number;
  getSafeRight: () => number;
  getTitle: () => string;
  getTitleSize?: () => number;
  getShowBack: () => boolean;
  onBack: () => void;
  rightAction?: {
    getLabel: () => string;
    getVisible?: () => boolean;
    onClick: () => void;
  };
}

export function renderTopBar(view: any, opts: TopBarOptions): void {
  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const safeTop = Number(opts.getSafeTop() || 0);
    Column.create();
    Column.width("100%");
    Column.flexShrink(0);
    Column.padding({
      left: PAGE_PAD_H + Number(opts.getSafeLeft() || 0),
      right: PAGE_PAD_H + Number(opts.getSafeRight() || 0),
      top: safeTop,
      bottom: 8
    });
    Column.backgroundColor(th.pageBg);
    Column.border({ width: { bottom: DIVIDER_STROKE }, color: th.divider });
    Column.alignItems(HorizontalAlign.Start);
  }, Column);

  view.observeComponentCreation2(() => {
    Row.create({ space: 10 });
    Row.width("100%");
    Row.alignItems(VerticalAlign.Center);
  }, Row);

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
    Button.flexShrink(0);
    Button.width(HEADER_BACK_SIZE);
    Button.height(HEADER_BACK_SIZE);
    Button.padding(0);
    Button.backgroundColor(th.backBtnBg);
    Button.borderRadius(Math.floor(HEADER_BACK_SIZE / 2));
    Button.visibility(opts.getShowBack() ? Visibility.Visible : Visibility.None);
    if (typeof Button.accessibilityText === "function") {
      Button.accessibilityText("返回");
    }
    Button.onClick(() => { opts.onBack(); });
  }, Button);
  renderSymbolIcon(view, opts.getDark, SYS_SYMBOL.chevron_backward, HEADER_ICON_SIZE, (th) => th.textPrimary, 1.0);
  Button.pop();

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const fs = typeof opts.getTitleSize === "function" ? opts.getTitleSize() : 20;
    Text.create(opts.getTitle());
    Text.layoutWeight(1);
    Text.flexShrink(1);
    Text.fontSize(fs);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Bold);
    Text.fontColor(th.textPrimary);
    Text.maxLines(1);
    Text.textOverflow({ overflow: TextOverflow.Ellipsis });
  }, Text);
  Text.pop();

  if (opts.rightAction) {
    const ra = opts.rightAction;
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      const vis = typeof ra.getVisible === "function" ? ra.getVisible() : true;
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.flexShrink(0);
      Button.constraintSize({ minWidth: 56, minHeight: 32 });
      Button.padding({ left: 12, right: 12, top: 4, bottom: 4 });
      Button.backgroundColor(th.cardBg);
      Button.borderRadius(16);
      Button.visibility(vis ? Visibility.Visible : Visibility.None);
      Button.onClick(() => { ra.onClick(); });
    }, Button);
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      Text.create(ra.getLabel());
      Text.fontSize(13);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(th.accent);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Button.pop();
  }

  Row.pop();
  Column.pop();
}

export interface ToggleRowOptions {
  getDark: () => boolean;
  title: string | (() => string);
  subtitle?: string | (() => string);
  getIsOn: () => boolean;
  getEnabled?: () => boolean;
  getSyncRev?: () => number;
  onToggle: (nextOn: boolean) => void;
  padH?: number;
  padV?: number;
}

export function renderToggleRow(view: any, opts: ToggleRowOptions): void {
  const padH = opts.padH !== undefined ? opts.padH : CARD_PAD_H;
  const padV = opts.padV !== undefined ? opts.padV : 12;

  view.observeComponentCreation2(() => {
    Row.create({ space: 12 });
    Row.width("100%");
    Row.constraintSize({ minHeight: 52 });
    Row.padding({ left: padH, right: padH, top: padV, bottom: padV });
    Row.justifyContent(FlexAlign.SpaceBetween);
    Row.alignItems(VerticalAlign.Center);
  }, Row);

  view.observeComponentCreation2(() => {
    Column.create({ space: 3 });
    Column.layoutWeight(1);
    Column.flexShrink(1);
    Column.alignItems(HorizontalAlign.Start);
  }, Column);

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
    Text.create(typeof opts.title === "function" ? opts.title() : opts.title);
    Text.width("100%");
    Text.fontSize(TITLE_FP);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Medium);
    Text.fontColor(enabled ? th.textPrimary : th.disabledText);
    Text.maxLines(3);
    Text.wordBreak(wordBreakSafe());
  }, Text);
  Text.pop();

  if (opts.subtitle !== undefined) {
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
      const sub = typeof opts.subtitle === "function" ? opts.subtitle() : String(opts.subtitle || "");
      Text.create(sub);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(enabled ? th.textSecondary : th.disabledText);
      Text.maxLines(4);
      Text.wordBreak(wordBreakSafe());
      Text.visibility(sub.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
  }

  Column.pop();

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    if (typeof opts.getSyncRev === "function") {
      opts.getSyncRev();
    }
    const curOn = Boolean(opts.getIsOn());
    const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
    const tType = (typeof ToggleType !== "undefined" && typeof ToggleType.Switch === "number")
      ? ToggleType.Switch
      : 1;
    Toggle.create({ type: tType, isOn: curOn });
    Toggle.flexShrink(0);
    Toggle.selectedColor(th.toggleSelected);
    Toggle.switchPointColor(th.toggleSwitchPoint);
    if (typeof Toggle.margin === "function") {
      Toggle.margin(0);
    }
    if (typeof Toggle.enabled === "function") {
      Toggle.enabled(enabled);
    }
    Toggle.onChange((next: boolean) => {
      const isEnabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
      if (!isEnabled) return;
      const desired = Boolean(next);
      /* Re-entrancy guard: ignore programmatic state-sync echoes that already match truth. */
      if (desired === Boolean(opts.getIsOn())) return;
      opts.onToggle(desired);
    });
  }, Toggle);
  Toggle.pop();

  Row.pop();
}

export interface NavRowOptions {
  getDark: () => boolean;
  symbolId?: number;
  getIconBg?: (th: ThemePalette) => string;
  getIconFg?: (th: ThemePalette) => string;
  title: string | (() => string);
  subtitle?: string | (() => string);
  trailingText?: string | (() => string);
  trailingSymbolId?: number | (() => number);
  onClick: () => void;
  padH?: number;
  padV?: number;
}

export function renderNavRow(view: any, opts: NavRowOptions): void {
  const padH = opts.padH !== undefined ? opts.padH : CARD_PAD_H;
  const padV = opts.padV !== undefined ? opts.padV : 12;

  view.observeComponentCreation2(() => {
    Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
    Button.width("100%");
    Button.padding(0);
    Button.backgroundColor("#00000000");
    Button.borderRadius(0);
    Button.onClick(() => { opts.onClick(); });
  }, Button);

  view.observeComponentCreation2(() => {
    Row.create({ space: 12 });
    Row.width("100%");
    Row.constraintSize({ minHeight: 56 });
    Row.padding({ left: padH, right: padH, top: padV, bottom: padV });
    Row.alignItems(VerticalAlign.Center);
  }, Row);

  if (opts.symbolId !== undefined) {
    const sid = opts.symbolId;
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      const bg = opts.getIconBg ? opts.getIconBg(th) : th.iconBlueBg;
      Column.create();
      Column.flexShrink(0);
      Column.width(ROW_ICON_BOX);
      Column.height(ROW_ICON_BOX);
      Column.backgroundColor(bg);
      Column.borderRadius(10);
      Column.justifyContent(FlexAlign.Center);
      Column.alignItems(HorizontalAlign.Center);
    }, Column);
    renderSymbolIcon(
      view,
      opts.getDark,
      sid,
      ROW_ICON_SIZE,
      (th) => (opts.getIconFg ? opts.getIconFg(th) : th.iconBlueFg),
      1.0
    );
    Column.pop();
  }

  view.observeComponentCreation2(() => {
    Column.create({ space: 3 });
    Column.layoutWeight(1);
    Column.flexShrink(1);
    Column.alignItems(HorizontalAlign.Start);
  }, Column);

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    Text.create(typeof opts.title === "function" ? opts.title() : opts.title);
    Text.width("100%");
    Text.fontSize(TITLE_FP);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Medium);
    Text.fontColor(th.textPrimary);
    Text.maxLines(2);
    Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    Text.wordBreak(wordBreakSafe());
  }, Text);
  Text.pop();

  if (opts.subtitle !== undefined) {
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      const sub = typeof opts.subtitle === "function" ? opts.subtitle() : String(opts.subtitle || "");
      Text.create(sub);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.maxLines(3);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.wordBreak(wordBreakSafe());
      Text.visibility(sub.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
  }

  Column.pop();

  if (opts.trailingText !== undefined) {
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      const tv = typeof opts.trailingText === "function" ? opts.trailingText() : String(opts.trailingText || "");
      Text.create(tv);
      Text.flexShrink(0);
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.maxLines(1);
      Text.visibility(tv.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
  }

  renderSymbolIcon(
    view,
    opts.getDark,
    opts.trailingSymbolId !== undefined ? opts.trailingSymbolId : SYS_SYMBOL.chevron_right,
    CHEVRON_SIZE,
    (th) => th.chevronColor,
    1.0
  );

  Row.pop();
  Button.pop();
}

export function snapClampSliderValue(rawVal: number, min: number, max: number, step: number): number | undefined {
  const num = Number(rawVal);
  if (!Number.isFinite(num)) return undefined;
  const safeStep = step > 0 ? step : 1;
  const snapped = Math.round((num - min) / safeStep) * safeStep + min;
  const rounded = Math.round(snapped * 1000) / 1000;
  if (rounded < min) return min;
  if (rounded > max) return max;
  return rounded;
}

export interface SliderRowOptions {
  getDark: () => boolean;
  label: string;
  subtitle?: string;
  min: number;
  max: number;
  step: number;
  getValue: () => number;
  getDisplayValue?: () => number;
  getSyncRev?: () => number;
  formatValue: (v: number) => string;
  showSteps?: boolean;
  getSelectedColor?: (th: ThemePalette) => string;
  getTrackColor?: (th: ThemePalette) => string;
  onPreview?: (v: number) => void;
  onClearPreview?: () => void;
  onCommit: (v: number) => void;
  padH?: number;
  padV?: number;
}

export function renderSliderRow(view: any, opts: SliderRowOptions): void {
  const padH = opts.padH !== undefined ? opts.padH : CARD_PAD_H;
  const padV = opts.padV !== undefined ? opts.padV : 12;

  view.observeComponentCreation2(() => {
    Column.create({ space: 6 });
    Column.width("100%");
    Column.padding({ left: padH, right: padH, top: padV, bottom: padV });
    Column.alignItems(HorizontalAlign.Start);
  }, Column);

  view.observeComponentCreation2(() => {
    Row.create({ space: 8 });
    Row.width("100%");
    Row.justifyContent(FlexAlign.SpaceBetween);
    Row.alignItems(VerticalAlign.Center);
  }, Row);

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    Text.create(opts.label);
    Text.layoutWeight(1);
    Text.flexShrink(1);
    Text.fontSize(TITLE_FP);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Medium);
    Text.fontColor(th.textPrimary);
    Text.maxLines(2);
    Text.wordBreak(wordBreakSafe());
  }, Text);
  Text.pop();

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const dv = typeof opts.getDisplayValue === "function" ? opts.getDisplayValue() : opts.getValue();
    Text.create(opts.formatValue(dv));
    Text.flexShrink(0);
    Text.fontSize(SUBTITLE_FP);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Medium);
    Text.fontColor(opts.getSelectedColor ? opts.getSelectedColor(th) : th.accent);
    Text.maxLines(1);
  }, Text);
  Text.pop();
  Row.pop();

  if (opts.subtitle) {
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      Text.create(opts.subtitle as string);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
  }

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    if (typeof opts.getSyncRev === "function") {
      opts.getSyncRev();
    }
    const curVal = opts.getValue();
    const sStyle = (typeof SliderStyle !== "undefined" && typeof SliderStyle.InSet === "number")
      ? SliderStyle.InSet
      : 1;
    Slider.create({
      value: curVal,
      min: opts.min,
      max: opts.max,
      step: opts.step,
      style: sStyle
    });
    Slider.width("100%");
    Slider.trackColor(opts.getTrackColor ? opts.getTrackColor(th) : th.sliderTrack);
    Slider.selectedColor(opts.getSelectedColor ? opts.getSelectedColor(th) : th.sliderSelected);
    if (typeof Slider.blockColor === "function") {
      Slider.blockColor(th.sliderBlock);
    }
    if (typeof Slider.trackThickness === "function") {
      /* .130 SP10 Settings.hap SliderStyle.InSet uses 20vp (0x14) so the inset knob is not crushed. */
      Slider.trackThickness(20);
    }
    if (typeof Slider.showSteps === "function") {
      Slider.showSteps(Boolean(opts.showSteps));
    }
    Slider.onChange((val: number, mode?: number) => {
      const snapped = snapClampSliderValue(val, opts.min, opts.max, opts.step);
      if (snapped === undefined) return;
      /* SliderChangeMode: Begin=0, Moving=1, End=2, Click=3 */
      if (mode === 0 || mode === 1) {
        if (typeof opts.onPreview === "function") {
          opts.onPreview(snapped);
        }
        return;
      }
      if (typeof opts.onClearPreview === "function") {
        opts.onClearPreview();
      }
      if (snapped === opts.getValue()) return;
      opts.onCommit(snapped);
    });
  }, Slider);
  /* Leaf component in .130 SP10 ArkUI: intentionally NO Slider.pop() */

  Column.pop();
}

export interface RadioRowOptions {
  getDark: () => boolean;
  value: string;
  group: string;
  title: string;
  subtitle?: string;
  isSelected: () => boolean;
  onSelect: () => void;
  padH?: number;
  padV?: number;
}

export function renderRadioRow(view: any, opts: RadioRowOptions): void {
  const padH = opts.padH !== undefined ? opts.padH : CARD_PAD_H;
  const padV = opts.padV !== undefined ? opts.padV : 12;

  view.observeComponentCreation2(() => {
    Row.create({ space: 12 });
    Row.width("100%");
    Row.constraintSize({ minHeight: 52 });
    Row.padding({ left: padH, right: padH, top: padV, bottom: padV });
    Row.alignItems(VerticalAlign.Center);
    Row.onClick(() => {
      if (!opts.isSelected()) {
        opts.onSelect();
      }
    });
  }, Row);

  view.observeComponentCreation2(() => {
    Column.create({ space: 3 });
    Column.layoutWeight(1);
    Column.flexShrink(1);
    Column.alignItems(HorizontalAlign.Start);
  }, Column);

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const sel = opts.isSelected();
    Text.create(opts.title);
    Text.width("100%");
    Text.fontSize(TITLE_FP);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Medium);
    Text.fontColor(sel ? th.accent : th.textPrimary);
    Text.wordBreak(wordBreakSafe());
  }, Text);
  Text.pop();

  if (opts.subtitle) {
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      Text.create(opts.subtitle as string);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(th.textSecondary);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
  }

  Column.pop();

  view.observeComponentCreation2(() => {
    const sel = opts.isSelected();
    Radio.create({ value: opts.value, group: opts.group });
    Radio.checked(sel);
    Radio.width(20);
    Radio.height(20);
    Radio.flexShrink(0);
    if (typeof Radio.margin === "function") {
      Radio.margin(0);
    }
    Radio.onChange((checked: boolean) => {
      if (Boolean(checked) && !opts.isSelected()) {
        opts.onSelect();
      }
    });
  }, Radio);
  /* Leaf component in .130 SP10 ArkUI: intentionally NO Radio.pop() */

  Row.pop();
}
