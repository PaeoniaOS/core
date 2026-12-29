/* SPDX-License-Identifier: Apache-2.0
 * NativeUiKit.ts - Shared HarmonyOS 7.0 native ArkUI component helpers for
 * org.paeoniaos.device.services (hand-lowered ViewPU compiled by es2abc API 12).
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
declare const GradientDirection: any;
declare const HitTestMode: any;
declare const FontWeight: any;
declare const TextAlign: any;
declare const TextOverflow: any;
declare const WordBreak: any;
declare const Visibility: any;
declare const BlurStyle: any;

export const PAGE_PAD_H: number = 16;
export const CARD_RADIUS: number = 20;
export const INNER_RADIUS: number = 14;
export const DIVIDER_STROKE: number = 0.5;
export const TITLE_FP: number = 16;
export const SUBTITLE_FP: number = 13;
export const GROUP_HEADER_FP: number = 13;
export const MAX_FONT_SCALE: number = 1.75;
export const HEADER_BACK_SIZE: number = 40;
export const HEADER_ICON_SIZE: number = 20;
export const ROW_ICON_BOX: number = 32;
export const ROW_ICON_SIZE: number = 18;
export const CHEVRON_WIDTH: number = 12;
export const CHEVRON_HEIGHT: number = 20;
export const CHEVRON_SIZE: number = 20;
export const TOP_BAR_CONTENT_H: number = 64;
export const TOP_BAR_FEATHER_H: number = 12;
export const SLIDER_TRACK_THICKNESS: number = 5;
export const CARD_PAD_H: number = 16;
export const NAV_ICON_DIVIDER_INDENT: number = 60;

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
  square_fill_grid_2x2: 125831559,
  gearshape_fill: 125831494,
  wrench_and_screwdriver: 125832927,
  wrench_and_screwdriver_fill: 125835465,
  power: 125831580,
  flashlight_on_fill: 125831529,
  doc_text: 125831910,
  doc_text_fill: 125831911,
  info_circle: 125832646,
  exclamationmark_triangle_fill: 125832995,
  checkmark: 125831490,
  xmark: 125831487,
  arrow_clockwise: 125831551,
  arrow_counterclockwise: 125832702,
  arrow_down_circle: 125833443,
  sun_max_fill: 125831497,
  moon_fill: 125831541,
  paintpalette_fill: 125831711,
  checkmark_circle_fill: 125831492,
  exclamationmark_circle_fill: 125832651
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
    bundleName: "org.paeoniaos.device.services",
    moduleName: "entry"
  };
}

export function rawfileResource(relPath: string): SysResourceRef {
  return {
    id: 0,
    type: 30000,
    params: [relPath],
    bundleName: "org.paeoniaos.device.services",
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
    .replace(/SA\s*66854\s*鉴权被拒\s*\(1003\)[^。\n]*/gi, "系统服务授权校验未通过，请确认在主用户系统设置权限下运行")
    .replace(/SA\s*66854\s*拦截\s*\(1013\)[^。\n]*/gi, "需要重启设备完成安卓兼容环境初始化后方可开启")
    .replace(/SA\s*66854\s*拦截\s*\(1020\)[^。\n]*/gi, "请先同意安卓兼容环境隐私协议后再开启")
    .replace(/SA\s*66854\s*拦截\s*\(1027\)[^。\n]*/gi, "设备可用存储空间不足 500 MB，请清理空间后再试")
    .replace(/需确认\s*support_hmos\s*=\s*true\s*且\s*restart_device\s*=\s*false/gi, "请先重启设备完成初始化")
    .replace(/SA\s*66854/gi, "系统融合服务")
    .replace(/persist\.hmos_fusion_mgr\.ctl\.support_hmos/gi, "融合兼容配置")
    .replace(/hmos_fusion_mgr\.ctl\.restart_device/gi, "设备待重启状态")
    .replace(/\bsupport_hmos(?:=[^\s，。；,)]*)?/gi, "兼容环境配置")
    .replace(/\brestart_device(?:=[^\s，。；,)]*)?/gi, "重启初始化状态")
    .replace(/\s*\((?:STARTED=0|STOPPED=1|STATUS_REBOOT_DEVICE=2|STATUS_UPDATE_IMAGE=3|STATUS_FACTORY_RESET=4)\)/g, "")
    .replace(/\s*\(code=\s*-?\d+\)/gi, "")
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
    .replace(/准备屏障核验失败[:：]?\s*getEnvState[^，。；\n]*/gi, "安卓运行环境尚未准备就绪，请稍后重试")
    .replace(/getEnvState\s*返回[^，。；\n]*/gi, "融合服务尚未就绪")
    .replace(/getEnvState\s*\([^)]*\)/gi, "融合服务环境未就绪")
    .replace(/\bgetEnvState\b/gi, "融合服务状态检查")
    .replace(/\benvState=\S+/gi, "环境状态")
    .replace(/\bSA\s*668\d*/gi, "系统服务")
    .replace(/\brmdir_[a-z_]+/gi, "临时目录清理未完成")
    .replace(/\s*\((?:ENOENT|ECONNREFUSED|EBUSY|ETIMEDOUT|EACCES|EPERM|EINVAL|ENODEV|ENOTEMPTY|EROFS)\)/g, "")
    .replace(/\b(?:ENOENT|ECONNREFUSED|EBUSY|ETIMEDOUT|EACCES|EPERM|EINVAL|ENODEV|ENOTEMPTY|EROFS)\b/g, "系统资源忙或无权限")
    .replace(/\s*\(installDetail\)/g, "")
    .replace(/\s*\(pmsInstalled=false\)/g, "")
    .replace(/\s*[(（]stale_enable_epoch[)）]/gi, "")
    .replace(/\bstale_enable_epoch\b/gi, "请求已过期")
    .replace(/\b(?:ok!=true|ok=false|status_present=false)\b/gi, "状态回执异常")
    .replace(/\brunning=(?:true|false)\b/gi, "运行状态")
    .replace(/\bfusion_ctl_ret=\S+/gi, "控制返回异常")
    .replace(/\bcode=\s*-?\d+/gi, "")
    .replace(/\s*[(（]错误码\s*-?\d+[)）]/g, "")
    .replace(/错误码\s*-?\d+/g, "")
    .replace(/\bPID\s*\d+/gi, "实例")
    .replace(/\bcontainer_id\b/gi, "容器实例")
    .replace(/,?\s*sha256=[0-9a-f]+/gi, "")
    .replace(/\b(?:transferApkV2|TransferApk|fileFd|cloudProfileFd|uuid)\b/gi, "安装包传输参数")
    .replace(/\b(?:config_cache_synced|isulad_running|s3_sync_prepared|s4_mitee_sock_ready)\b/gi, "环境就绪状态")
    .replace(/\b(?:setPrivacyStatusV2|prepareEnvAsync|startContainer|stopContainer|getRunningStatus|ancoGetStatusAsync)\b/gi, "系统融合接口")
    .replace(/\bcom\.google\.android\.gms\b/gi, "扩展服务组件")
    .replace(/\bandroid_compat\.conf\b/gi, "旧版兼容配置")
    .replace(/\s*[(（]P[01]-\d+[)）]/g, "")
    .replace(/\bJSON\b/g, "数据格式")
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
  maxScale: number = 1.0,
  widthVp?: number,
  heightVp?: number
): void {
  view.observeComponentCreation2(() => {
    const th = getThemePalette(getDark());
    const id = typeof symbolId === "function" ? symbolId() : symbolId;
    SymbolGlyph.create(sysSymbol(id));
    SymbolGlyph.fontSize(sizeVp);
    if (widthVp !== undefined && typeof SymbolGlyph.width === "function") {
      SymbolGlyph.width(widthVp);
    }
    if (heightVp !== undefined && typeof SymbolGlyph.height === "function") {
      SymbolGlyph.height(heightVp);
    }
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
  getCollapsed?: () => boolean;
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
    Column.create();
    Column.width("100%");
    Column.flexShrink(0);
    Column.alignItems(HorizontalAlign.Start);
  }, Column);

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const safeTop = Number(opts.getSafeTop() || 0);
    const collapsed = typeof opts.getCollapsed === "function" ? Boolean(opts.getCollapsed()) : false;
    Column.create();
    Column.width("100%");
    Column.flexShrink(0);
    Column.padding({
      left: PAGE_PAD_H + Number(opts.getSafeLeft() || 0),
      right: PAGE_PAD_H + Number(opts.getSafeRight() || 0),
      top: safeTop,
      bottom: collapsed ? 6 : 8
    });
    Column.backgroundColor(collapsed ? th.headerGlassBg : "#00000000");
    if (typeof Column.backgroundBlurStyle === "function") {
      /* At rest (scroll top): BlurStyle.NONE (7) seamlessly matches pageBg (#F1F3F5/#000000);
       * once scrolled: BlurStyle.COMPONENT_THICK (11) paired with 12vp bottom feather layer. */
      const compThick = (typeof BlurStyle !== "undefined" && typeof BlurStyle.COMPONENT_THICK === "number")
        ? BlurStyle.COMPONENT_THICK
        : 11;
      const blurNone = (typeof BlurStyle !== "undefined" && typeof BlurStyle.NONE === "number")
        ? BlurStyle.NONE
        : 7;
      Column.backgroundBlurStyle(collapsed ? compThick : blurNone);
    }
    Column.alignItems(HorizontalAlign.Start);
  }, Column);

  view.observeComponentCreation2(() => {
    const collapsed = typeof opts.getCollapsed === "function" ? Boolean(opts.getCollapsed()) : false;
    Row.create({ space: 12 });
    Row.width("100%");
    Row.constraintSize({ minHeight: collapsed ? 48 : 56 });
    Row.alignItems(VerticalAlign.Center);
  }, Row);

  view.observeComponentCreation2(() => {
    const dark = opts.getDark();
    const th = getThemePalette(dark);
    Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
    Button.flexShrink(0);
    Button.width(HEADER_BACK_SIZE);
    Button.height(HEADER_BACK_SIZE);
    Button.padding(0);
    Button.backgroundColor(th.backBtnBg);
    Button.borderRadius(Math.floor(HEADER_BACK_SIZE / 2));
    if (typeof Button.shadow === "function") {
      Button.shadow(dark
        ? { radius: 4, color: "#33000000", offsetX: 0, offsetY: 1 }
        : { radius: 8, color: "#14000000", offsetX: 0, offsetY: 2 });
    }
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
    const collapsed = typeof opts.getCollapsed === "function" ? Boolean(opts.getCollapsed()) : false;
    const baseFs = typeof opts.getTitleSize === "function" ? opts.getTitleSize() : 20;
    const fs = collapsed ? Math.min(baseFs, 18) : baseFs;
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
      const vis = typeof ra.getVisible === "function" ? ra.getVisible() : true;
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: true });
      Button.flexShrink(0);
      Button.constraintSize({ minWidth: 48, minHeight: 32 });
      Button.padding({ left: 8, right: 8, top: 4, bottom: 4 });
      Button.backgroundColor("#00000000");
      Button.borderRadius(12);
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

  /* 12vp progressive bottom feather strip eliminates hard-line clipping over scrolled controls */
  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const collapsed = typeof opts.getCollapsed === "function" ? Boolean(opts.getCollapsed()) : false;
    const dirBot = (typeof GradientDirection !== "undefined" && typeof GradientDirection.Bottom === "number")
      ? GradientDirection.Bottom
      : 3;
    Column.create();
    Column.width("100%");
    Column.height(TOP_BAR_FEATHER_H);
    if (typeof Column.linearGradient === "function") {
      Column.linearGradient({
        direction: dirBot,
        colors: [
          [th.headerGlassBg, 0.0],
          ["#00000000", 1.0]
        ]
      });
    }
    if (typeof Column.hitTestBehavior === "function" && typeof HitTestMode !== "undefined") {
      Column.hitTestBehavior(HitTestMode.None);
    }
    Column.visibility(collapsed ? Visibility.Visible : Visibility.None);
  }, Column);
  Column.pop();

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
    if (typeof Toggle.switchStyle === "function") {
      Toggle.switchStyle({
        pointColor: th.toggleSwitchPoint,
        unselectedColor: th.toggleOffBg
      });
    }
    if (typeof Toggle.opacity === "function") {
      Toggle.opacity(enabled ? 1.0 : 0.45);
    }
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

export type BadgeTone = "info" | "success" | "warn" | "neutral";

export interface NavRowOptions {
  getDark: () => boolean;
  symbolId?: number;
  getIconBg?: (th: ThemePalette) => string;
  getIconFg?: (th: ThemePalette) => string;
  title: string | (() => string);
  subtitle?: string | (() => string);
  titleMaxLines?: number;
  subtitleMaxLines?: number;
  trailingText?: string | (() => string);
  trailingBadgeText?: string | (() => string);
  trailingBadgeTone?: BadgeTone | (() => BadgeTone);
  trailingSymbolId?: number | (() => number);
  onClick: () => void;
  padH?: number;
  padV?: number;
}

function resolveBadgeColors(th: ThemePalette, tone: BadgeTone): { bg: string; fg: string } {
  if (tone === "success") return { bg: th.badgeSuccessBg, fg: th.badgeSuccessFg };
  if (tone === "warn") return { bg: th.badgeWarnBg, fg: th.badgeWarnFg };
  if (tone === "neutral") return { bg: th.badgeNeutralBg, fg: th.badgeNeutralFg };
  return { bg: th.badgeInfoBg, fg: th.badgeInfoFg };
}

export function renderNavRow(view: any, opts: NavRowOptions): void {
  const padLeft = opts.padH !== undefined ? opts.padH : CARD_PAD_H;
  const padRight = opts.padH !== undefined ? opts.padH : CARD_PAD_H;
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
    Row.padding({ left: padLeft, right: padRight, top: padV, bottom: padV });
    Row.alignItems(VerticalAlign.Center);
  }, Row);

  if (opts.symbolId !== undefined) {
    const sid = opts.symbolId;
    if (typeof opts.getIconBg === "function") {
      const getBg = opts.getIconBg;
      const getFg = typeof opts.getIconFg === "function" ? opts.getIconFg : ((th: ThemePalette) => th.iconBlueFg);
      view.observeComponentCreation2(() => {
        const th = getThemePalette(opts.getDark());
        Column.create();
        Column.flexShrink(0);
        Column.width(ROW_ICON_BOX);
        Column.height(ROW_ICON_BOX);
        Column.borderRadius(Math.floor(ROW_ICON_BOX / 2));
        Column.backgroundColor(getBg(th));
        Column.justifyContent(FlexAlign.Center);
        Column.alignItems(HorizontalAlign.Center);
      }, Column);
      renderSymbolIcon(
        view,
        opts.getDark,
        sid,
        ROW_ICON_SIZE,
        getFg,
        1.0
      );
      Column.pop();
    } else {
      renderSymbolIcon(
        view,
        opts.getDark,
        sid,
        22,
        (th) => th.iconMonoFg,
        1.0,
        24,
        24
      );
    }
  }

  view.observeComponentCreation2(() => {
    Column.create({ space: 4 });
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
    Text.maxLines(opts.titleMaxLines !== undefined ? opts.titleMaxLines : 2);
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
      Text.fontWeight(FontWeight.Normal);
      Text.fontColor(th.textSecondary);
      Text.maxLines(opts.subtitleMaxLines !== undefined ? opts.subtitleMaxLines : 2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.wordBreak(wordBreakSafe());
      Text.visibility(sub.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();
  }

  Column.pop();

  if (opts.trailingBadgeText !== undefined) {
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      const bt = typeof opts.trailingBadgeText === "function"
        ? opts.trailingBadgeText()
        : String(opts.trailingBadgeText || "");
      const tone: BadgeTone = typeof opts.trailingBadgeTone === "function"
        ? opts.trailingBadgeTone()
        : (opts.trailingBadgeTone || "info");
      const bc = resolveBadgeColors(th, tone);
      Row.create();
      Row.flexShrink(0);
      Row.padding({ left: 8, right: 8, top: 3, bottom: 3 });
      Row.backgroundColor(bc.bg);
      Row.borderRadius(10);
      Row.visibility(bt.length > 0 ? Visibility.Visible : Visibility.None);
    }, Row);
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      const bt = typeof opts.trailingBadgeText === "function"
        ? opts.trailingBadgeText()
        : String(opts.trailingBadgeText || "");
      const tone: BadgeTone = typeof opts.trailingBadgeTone === "function"
        ? opts.trailingBadgeTone()
        : (opts.trailingBadgeTone || "info");
      const bc = resolveBadgeColors(th, tone);
      Text.create(bt);
      Text.fontSize(11);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(bc.fg);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Row.pop();
  }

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
    CHEVRON_HEIGHT,
    (th) => th.chevronColor,
    1.0,
    CHEVRON_WIDTH,
    CHEVRON_HEIGHT
  );

  Row.pop();
  Button.pop();
}

export interface SegmentedItem {
  label: string;
  isSelected: () => boolean;
  onSelect: () => void;
}

export interface SegmentedControlOptions {
  getDark: () => boolean;
  items: SegmentedItem[];
  getEnabled?: () => boolean;
  compact?: boolean;
}

export function renderSegmentedControl(view: any, opts: SegmentedControlOptions): void {
  const minH = opts.compact ? 32 : 34;

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
    Row.create({ space: 3 });
    Row.width("100%");
    Row.padding(3);
    Row.backgroundColor(enabled ? th.segmentTrackBg : th.disabledBg);
    Row.borderRadius(INNER_RADIUS);
    Row.alignItems(VerticalAlign.Center);
  }, Row);

  for (let i = 0; i < opts.items.length; ++i) {
    const item = opts.items[i];
    view.observeComponentCreation2(() => {
      const dark = opts.getDark();
      const th = getThemePalette(dark);
      const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
      const active = enabled && Boolean(item.isSelected());
      Button.createWithChild({ type: ButtonType.Normal, stateEffect: enabled });
      Button.layoutWeight(1);
      Button.flexShrink(1);
      Button.constraintSize({ minWidth: 0, minHeight: minH });
      Button.padding({ left: 4, right: 4, top: 4, bottom: 4 });
      Button.backgroundColor(active ? th.segmentThumbBg : "#00000000");
      Button.borderRadius(11);
      if (typeof Button.shadow === "function") {
        Button.shadow(active
          ? (dark
            ? { radius: 4, color: "#40000000", offsetX: 0, offsetY: 1 }
            : { radius: 6, color: "#14000000", offsetX: 0, offsetY: 1 })
          : { radius: 0, color: "#00000000", offsetX: 0, offsetY: 0 });
      }
      if (typeof Button.enabled === "function") {
        Button.enabled(enabled);
      }
      Button.onClick(() => {
        if (typeof opts.getEnabled === "function" && !Boolean(opts.getEnabled())) return;
        item.onSelect();
      });
    }, Button);
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
      const active = enabled && Boolean(item.isSelected());
      Text.create(item.label);
      Text.width("100%");
      Text.fontSize(12);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(active ? FontWeight.Medium : FontWeight.Normal);
      Text.fontColor(enabled ? (active ? th.segmentActiveText : th.segmentInactiveText) : th.disabledText);
      Text.textAlign(TextAlign.Center);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();
    Button.pop();
  }

  Row.pop();
}

export interface FloatingToastOptions {
  getDark: () => boolean;
  getSafeBottom: () => number;
  getMessage: () => string;
  getIsError?: () => boolean;
}

/* Bottom-centered floating capsule Toast (zero layout push, strictly ZERO BlurStyle conflict). */
export function renderFloatingToast(view: any, opts: FloatingToastOptions): void {
  view.observeComponentCreation2(() => {
    const msg = String(opts.getMessage() || "");
    const safeBot = Number(opts.getSafeBottom() || 0);
    Column.create();
    Column.width("100%");
    Column.height("100%");
    Column.justifyContent(FlexAlign.End);
    Column.alignItems(HorizontalAlign.Center);
    Column.padding({ left: 24, right: 24, bottom: Math.max(safeBot, 16) + 20 });
    if (typeof Column.hitTestBehavior === "function" && typeof HitTestMode !== "undefined") {
      Column.hitTestBehavior(HitTestMode.None);
    }
    Column.visibility(msg.length > 0 ? Visibility.Visible : Visibility.None);
  }, Column);

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const isErr = typeof opts.getIsError === "function" ? Boolean(opts.getIsError()) : false;
    Row.create();
    Row.constraintSize({ minHeight: 40 });
    Row.padding({ left: 18, right: 18, top: 10, bottom: 10 });
    Row.backgroundColor(isErr ? th.toastErrorBg : th.toastBg);
    Row.borderRadius(20);
    if (typeof Row.shadow === "function") {
      Row.shadow({ radius: 14, color: "#2E000000", offsetX: 0, offsetY: 4 });
    }
    Row.alignItems(VerticalAlign.Center);
    if (typeof Row.hitTestBehavior === "function" && typeof HitTestMode !== "undefined") {
      Row.hitTestBehavior(HitTestMode.None);
    }
    /* Intentionally NO backgroundBlurStyle: preserves WCAG >= 5.8:1 / 12.6:1 contrast on light & dark. */
  }, Row);

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    Text.create(String(opts.getMessage() || ""));
    Text.fontSize(13);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Medium);
    Text.fontColor(th.toastFg);
    Text.textAlign(TextAlign.Center);
    Text.maxLines(3);
    Text.wordBreak(wordBreakSafe());
    if (typeof Text.hitTestBehavior === "function" && typeof HitTestMode !== "undefined") {
      Text.hitTestBehavior(HitTestMode.None);
    }
  }, Text);
  Text.pop();

  Row.pop();
  Column.pop();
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
  getEnabled?: () => boolean;
  formatValue: (v: number) => string;
  showSteps?: boolean;
  tickLabels?: string[];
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
    const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
    Text.create(opts.label);
    Text.layoutWeight(1);
    Text.flexShrink(1);
    Text.fontSize(TITLE_FP);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Medium);
    Text.fontColor(enabled ? th.textPrimary : th.disabledText);
    Text.maxLines(2);
    Text.wordBreak(wordBreakSafe());
  }, Text);
  Text.pop();

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
    const dv = typeof opts.getDisplayValue === "function" ? opts.getDisplayValue() : opts.getValue();
    Text.create(opts.formatValue(dv));
    Text.flexShrink(0);
    Text.fontSize(SUBTITLE_FP);
    Text.maxFontScale(MAX_FONT_SCALE);
    Text.fontWeight(FontWeight.Medium);
    Text.fontColor(enabled ? (opts.getSelectedColor ? opts.getSelectedColor(th) : th.accent) : th.disabledText);
    Text.maxLines(1);
  }, Text);
  Text.pop();
  Row.pop();

  if (opts.subtitle) {
    view.observeComponentCreation2(() => {
      const th = getThemePalette(opts.getDark());
      const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
      Text.create(opts.subtitle as string);
      Text.width("100%");
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontColor(enabled ? th.textSecondary : th.disabledText);
      Text.wordBreak(wordBreakSafe());
    }, Text);
    Text.pop();
  }

  view.observeComponentCreation2(() => {
    const th = getThemePalette(opts.getDark());
    if (typeof opts.getSyncRev === "function") {
      opts.getSyncRev();
    }
    const enabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
    const curVal = opts.getValue();
    const sStyle = (typeof SliderStyle !== "undefined" && typeof SliderStyle.OutSet === "number")
      ? SliderStyle.OutSet
      : 0;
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
      /* HarmonyOS 7.0 sleek slim track (5vp) paired with soft white round thumb. */
      Slider.trackThickness(SLIDER_TRACK_THICKNESS);
    }
    if (typeof Slider.showSteps === "function") {
      Slider.showSteps(Boolean(opts.showSteps));
    }
    if (typeof Slider.enabled === "function") {
      Slider.enabled(enabled);
    }
    Slider.onChange((val: number, mode?: number) => {
      const isEnabled = typeof opts.getEnabled === "function" ? Boolean(opts.getEnabled()) : true;
      if (!isEnabled) return;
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

  if (opts.tickLabels && opts.tickLabels.length >= 2) {
    const ticks = opts.tickLabels;
    const alignStart = (typeof TextAlign !== "undefined" && typeof TextAlign.Start === "number") ? TextAlign.Start : 0;
    const alignCenter = (typeof TextAlign !== "undefined" && typeof TextAlign.Center === "number") ? TextAlign.Center : 1;
    const alignEnd = (typeof TextAlign !== "undefined" && typeof TextAlign.End === "number") ? TextAlign.End : 2;
    view.observeComponentCreation2(() => {
      Row.create({ space: 4 });
      Row.width("100%");
      Row.padding({ left: 2, right: 2 });
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    for (let ti = 0; ti < ticks.length; ++ti) {
      const lbl = ticks[ti];
      const ta = ti === 0 ? alignStart : (ti === ticks.length - 1 ? alignEnd : alignCenter);
      view.observeComponentCreation2(() => {
        const th = getThemePalette(opts.getDark());
        Text.create(lbl);
        Text.layoutWeight(1);
        Text.flexShrink(1);
        Text.fontSize(12);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
        Text.textAlign(ta);
        Text.maxLines(1);
        Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      }, Text);
      Text.pop();
    }
    Row.pop();
  }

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
