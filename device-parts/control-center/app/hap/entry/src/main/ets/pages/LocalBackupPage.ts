/* SPDX-License-Identifier: Apache-2.0
 * LocalBackupPage.ts - Native HarmonyOS 7.0 ArkUI UIExtension page for Local
 * Encrypted Backup & Restore (System Settings -> System & Updates).
 *
 * Verified .130 SP10 ArkUI contracts:
 *   - Container components (MUST .pop()): Stack, Scroll, Column, Row, Text, Button, Toggle
 *   - Leaf components (NO .pop()): TextInput (uses Row bar instead of Progress)
 *   - Container-child buttons only, zero hardcoded theme hexes outside #FFFFFF/#00000000
 *   - Zero WordBreak.BREAK_ALL, zero U+00B7/U+30FB, zero desktop launcher icon
 *   - Default adapter routes strictly via libdijuncontrolnapi `--pass-fd` pipe IPC
 */
import router from "@ohos:router";
import { LocalBackupController } from "../model/LocalBackupController";
import { createLocalBackupNativeAdapter } from "../model/LocalBackupBridge";
import { HARDCODED_DENYLIST_NOTICE_ZH } from "../model/LocalBackupTypes";
import type {
  BackupMedium,
  LocalBackupNativeAdapter,
  LocalBackupUiState
} from "../model/LocalBackupTypes";
import {
  getSafeTopVp,
  getSafeBottomVp,
  getSafeLeftVp,
  getSafeRightVp,
  addSafeAreaListener,
  removeSafeAreaListener,
  getDarkMode,
  addDarkModeListener,
  removeDarkModeListener,
  getThemePalette,
  resolvePageHostSessionToken,
  requestPanelClose,
  readSharedHostLocalStorage
} from "../model/SafeAreaBus";
import {
  PAGE_PAD_H,
  CARD_PAD_H,
  CARD_RADIUS,
  INNER_RADIUS,
  TITLE_FP,
  SUBTITLE_FP,
  MAX_FONT_SCALE,
  wordBreakSafe,
  renderTopBar,
  renderGroupHeader
} from "../model/NativeUiKit";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Stack: any;
declare const Scroll: any;
declare const Column: any;
declare const Row: any;
declare const Text: any;
declare const Button: any;
declare const ButtonType: any;
declare const TextInput: any;
declare const Toggle: any;
declare const ToggleType: any;
declare const InputType: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const Alignment: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const TextAlign: any;
declare const TextOverflow: any;
declare const Visibility: any;
declare const BarState: any;
declare const EdgeEffect: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

function isLocalBackupAdapter(obj: any): obj is LocalBackupNativeAdapter {
  return Boolean(
    obj &&
    typeof obj === "object" &&
    typeof obj.startBackup === "function" &&
    typeof obj.startRestore === "function" &&
    typeof obj.inspectRecovery === "function"
  );
}

export class LocalBackupPage extends ViewPU {
  private controller: LocalBackupController;
  private uiState: LocalBackupUiState;
  private passphraseInput = "";
  private confirmInput = "";
  private unsubscribe: (() => void) | undefined = undefined;
  private safeCb: ((t: number, b: number, l: number, r: number) => void) | undefined = undefined;
  private darkCb: ((d: boolean) => void) | undefined = undefined;
  private obsList: any[] = [];
  private disposed = false;
  private localStorageRef: any = undefined;

  private __dark: any;
  private __safeTopVp: any;
  private __safeBotVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __scrolled: any;
  private __rev: any;
  private __mediumRev: any;
  private __otgInputRev: any;
  private __nasInputRev: any;
  private __archiveInputRev: any;
  private __restoreInputRev: any;
  private __pwRev: any;
  private lastMedium: BackupMedium;
  private lastArchivePath: string;

  constructor(
    adapterOrParent?: LocalBackupNativeAdapter | any,
    _params?: any,
    localStorage?: any
  ) {
    super(
      isLocalBackupAdapter(adapterOrParent) ? undefined : adapterOrParent,
      isLocalBackupAdapter(adapterOrParent) ? undefined : localStorage
    );
    const adapter = isLocalBackupAdapter(adapterOrParent)
      ? adapterOrParent
      : createLocalBackupNativeAdapter();
    this.localStorageRef = isLocalBackupAdapter(adapterOrParent)
      ? undefined
      : (localStorage || readSharedHostLocalStorage());
    this.controller = new LocalBackupController(adapter);
    this.uiState = this.controller.getState();

    this.__dark = this.trackObs(Boolean(getDarkMode()));
    this.__safeTopVp = this.trackObs(Number(getSafeTopVp() || 0));
    this.__safeBotVp = this.trackObs(Number(getSafeBottomVp() || 0));
    this.__safeLeftVp = this.trackObs(Number(getSafeLeftVp() || 0));
    this.__safeRightVp = this.trackObs(Number(getSafeRightVp() || 0));
    this.__scrolled = this.trackObs(false);
    this.__rev = this.trackObs(0);
    this.__mediumRev = this.trackObs(0);
    this.__otgInputRev = this.trackObs(0);
    this.__nasInputRev = this.trackObs(0);
    this.__archiveInputRev = this.trackObs(0);
    this.__restoreInputRev = this.trackObs(0);
    this.__pwRev = this.trackObs(0);
    this.lastMedium = this.uiState.medium;
    this.lastArchivePath = this.uiState.archivePath;

    this.unsubscribe = this.controller.subscribe((next) => {
      const prevMedium = this.lastMedium;
      const prevArc = this.lastArchivePath;
      const completedBackup = next.phase === "completed" && next.mode === "backup";
      this.uiState = next;
      this.lastMedium = next.medium;
      this.lastArchivePath = next.archivePath;
      if (!this.disposed) {
        this.__rev.set(Number(this.__rev.get() || 0) + 1);
        if (next.medium !== prevMedium) {
          this.__mediumRev.set(Number(this.__mediumRev.get() || 0) + 1);
        }
        if (completedBackup && next.archivePath !== prevArc) {
          this.__archiveInputRev.set(Number(this.__archiveInputRev.get() || 0) + 1);
        }
      }
    });
    this.safeCb = (t: number, b: number, l: number, r: number) => {
      if (this.disposed) return;
      this.__safeTopVp.set(t);
      this.__safeBotVp.set(b);
      this.__safeLeftVp.set(l);
      this.__safeRightVp.set(r);
    };
    this.darkCb = (d: boolean) => {
      if (this.disposed) return;
      this.__dark.set(Boolean(d));
    };
    addSafeAreaListener(this.safeCb);
    addDarkModeListener(this.darkCb);
    this.finalizeConstruction();
  }

  private trackObs(initVal: any): any {
    const obs = typeof ObservedPropertySimplePU !== "undefined"
      ? new ObservedPropertySimplePU(initVal, this, "local_backup")
      : {
        _v: initVal,
        get() { return this._v; },
        set(v: any) { this._v = v; },
        aboutToBeDeleted() {}
      };
    this.obsList.push(obs);
    return obs;
  }

  private observe(fn: () => void, ctor?: any): void {
    if (typeof (this as any).observeComponentCreation2 === "function") {
      (this as any).observeComponentCreation2(fn, ctor);
    } else {
      fn();
    }
  }

  getController(): LocalBackupController {
    return this.controller;
  }

  private cleanup(): void {
    if (this.disposed) return;
    this.disposed = true;
    if (this.unsubscribe) {
      this.unsubscribe();
      this.unsubscribe = undefined;
    }
    if (this.safeCb) {
      removeSafeAreaListener(this.safeCb);
      this.safeCb = undefined;
    }
    if (this.darkCb) {
      removeDarkModeListener(this.darkCb);
      this.darkCb = undefined;
    }
    this.passphraseInput = "";
    this.confirmInput = "";
    for (let i = 0; i < this.obsList.length; ++i) {
      try {
        if (typeof this.obsList[i].aboutToBeDeleted === "function") {
          this.obsList[i].aboutToBeDeleted();
        }
      } catch (_e) {
      }
    }
    this.obsList.length = 0;
  }

  aboutToDisappear(): void {
    this.cleanup();
  }

  aboutToBeDeleted(): void {
    this.cleanup();
    try {
      if (typeof SubscriberManager !== "undefined" && SubscriberManager.Get) {
        SubscriberManager.Get().delete(this.id__());
      }
    } catch (_e) {
    }
    try {
      if (typeof (this as any).aboutToBeDeletedInternal === "function") {
        (this as any).aboutToBeDeletedInternal();
      }
    } catch (_e) {
    }
  }

  private handleBack(): void {
    const token = resolvePageHostSessionToken(this.localStorageRef);
    try {
      if (router && typeof router.getLength === "function" && Number(router.getLength()) > 1) {
        router.back();
        return;
      }
    } catch (_e) {
    }
    requestPanelClose(token);
  }

  private clearPassphraseInputs(): void {
    this.passphraseInput = "";
    this.confirmInput = "";
    if (!this.disposed) {
      this.__pwRev.set(Number(this.__pwRev.get() || 0) + 1);
    }
  }

  private renderMediumInputBox(
    targetMedium: BackupMedium,
    getInputRev: () => number,
    getText: () => string,
    placeholder: string,
    onChange: (val: string) => void
  ): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    this.observe(() => {
      this.__mediumRev.get();
      Column.create();
      Column.width("100%");
      Column.visibility(this.uiState.medium === targetMedium ? (Visibility ? Visibility.Visible : 0) : (Visibility ? Visibility.None : 2));
    }, Column);

    this.observe(() => {
      getInputRev();
      const th = getThemePalette(getDark());
      TextInput.create({
        text: getText(),
        placeholder
      });
      TextInput.width("100%");
      TextInput.backgroundColor(th.surfaceBg);
      TextInput.borderRadius(INNER_RADIUS);
      TextInput.fontColor(th.textPrimary);
      if (typeof TextInput.placeholderColor === "function") {
        TextInput.placeholderColor(th.textSecondary);
      }
      TextInput.onChange(onChange);
    }, TextInput);
    /* Leaf component: intentionally NO TextInput.pop() */

    Column.pop();
  }

  private mediumLabel(m: BackupMedium): string {
    if (m === "hdc") return "电脑 HDC 通道";
    if (m === "otg") return "Type-C OTG U 盘";
    return "局域网飞牛 NAS";
  }

  private renderProgressBar(getDark: () => boolean, getPct: () => number, getGood: () => boolean): void {
    this.observe(() => {
      const th = getThemePalette(getDark());
      Row.create();
      Row.width("100%");
      Row.height(6);
      Row.backgroundColor(th.segmentTrackBg);
      Row.borderRadius(3);
      Row.clip(true);
    }, Row);

    this.observe(() => {
      const th = getThemePalette(getDark());
      const pct = Math.max(0, Math.min(100, Number(getPct() || 0)));
      Row.create();
      Row.width(String(pct) + "%");
      Row.height(6);
      Row.backgroundColor(getGood() ? th.accentGreen : th.accentSolidBg);
      Row.borderRadius(3);
    }, Row);
    Row.pop();

    Row.pop();
  }

  private renderActionButton(
    label: string,
    getTone: () => "primary" | "confirm" | "neutral",
    onClick: () => void,
    weight: number = 1,
    minHeight: number = 40
  ): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    this.observe(() => {
      const th = getThemePalette(getDark());
      const tone = getTone();
      const bg = tone === "primary"
        ? th.accentSolidBg
        : (tone === "confirm" ? th.accentGreen : th.pillSoftBg);
      Button.createWithChild({
        type: ButtonType ? ButtonType.Normal : 0,
        stateEffect: true
      });
      Button.layoutWeight(weight);
      Button.height(minHeight);
      Button.backgroundColor(bg);
      Button.border({
        width: tone === "neutral" ? 1 : 0,
        color: tone === "neutral" ? th.divider : "#00000000",
        radius: 12
      });
      Button.borderRadius(12);
      Button.clip(true);
      Button.onClick(onClick);
    }, Button);

    this.observe(() => {
      const th = getThemePalette(getDark());
      const tone = getTone();
      const fg = tone === "neutral" ? th.textPrimary : "#FFFFFF";
      Text.create(label);
      Text.fontSize(SUBTITLE_FP);
      Text.maxFontScale(MAX_FONT_SCALE);
      Text.fontWeight(FontWeight ? FontWeight.Medium : 500);
      Text.fontColor(fg);
      Text.textAlign(TextAlign ? TextAlign.Center : 1);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow ? TextOverflow.Ellipsis : 1 });
    }, Text);
    Text.pop();

    Button.pop();
  }

  private renderCard(content: () => void): void {
    const getDark = (): boolean => Boolean(this.__dark.get());
    this.observe(() => {
      const th = getThemePalette(getDark());
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(CARD_PAD_H);
      Column.backgroundColor(th.cardBg);
      Column.borderRadius(CARD_RADIUS);
      Column.alignItems(HorizontalAlign ? HorizontalAlign.Start : 0);
    }, Column);
    content();
    Column.pop();
  }

  initialRender(): void {
    const getDark = (): boolean => Boolean(this.__dark.get());

    this.observe(() => {
      const th = getThemePalette(getDark());
      Stack.create({ alignContent: Alignment ? Alignment.TopStart : 0 });
      Stack.width("100%");
      Stack.height("100%");
      Stack.backgroundColor(th.pageBg);
    }, Stack);

    this.observe(() => {
      Scroll.create();
      Scroll.width("100%");
      Scroll.height("100%");
      if (typeof Scroll.align === "function") {
        Scroll.align(Alignment ? Alignment.TopStart : 0);
      }
      if (typeof Scroll.clip === "function") {
        Scroll.clip(true);
      }
      if (typeof Scroll.scrollBar === "function" && typeof BarState !== "undefined") {
        Scroll.scrollBar(BarState.Auto);
      }
      if (typeof Scroll.edgeEffect === "function" && typeof EdgeEffect !== "undefined") {
        Scroll.edgeEffect(EdgeEffect.Spring);
      }
      Scroll.onDidScroll((_x: number, y: number) => {
        const next = y > 6;
        if (next !== Boolean(this.__scrolled.get())) {
          this.__scrolled.set(next);
        }
      });
    }, Scroll);

    this.observe(() => {
      const topPad = Number(this.__safeTopVp.get() || 0) + 72;
      const botPad = Number(this.__safeBotVp.get() || 0) + 28;
      Column.create({ space: 12 });
      Column.width("100%");
      Column.padding({
        top: topPad,
        left: PAGE_PAD_H + Number(this.__safeLeftVp.get() || 0),
        right: PAGE_PAD_H + Number(this.__safeRightVp.get() || 0),
        bottom: botPad
      });
      Column.alignItems(HorizontalAlign ? HorizontalAlign.Start : 0);
    }, Column);

    /* Security denylist card */
    this.renderCard(() => {
      this.observe(() => {
        const th = getThemePalette(getDark());
        Text.create("不可绕过的机密隔离策略");
        Text.width("100%");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight ? FontWeight.Medium : 500);
        Text.fontColor(th.textPrimary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();

      this.observe(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        Text.create(this.uiState.securityNoticeZh || HARDCODED_DENYLIST_NOTICE_ZH);
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.textSecondary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();
    });

    renderGroupHeader(this, getDark, "备份目标与加密口令", 4);

    /* Transport medium selector */
    this.renderCard(() => {
      this.observe(() => {
        const th = getThemePalette(getDark());
        Text.create("备份目标介质");
        Text.width("100%");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight ? FontWeight.Medium : 500);
        Text.fontColor(th.textPrimary);
      }, Text);
      Text.pop();

      this.observe(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);
      const media: BackupMedium[] = ["hdc", "otg", "nas"];
      for (let i = 0; i < media.length; ++i) {
        const m = media[i];
        this.renderActionButton(
          this.mediumLabel(m),
          () => {
            this.__rev.get();
            return this.uiState.medium === m ? "primary" : "neutral";
          },
          () => {
            this.controller.setMedium(m);
          },
          1,
          38
        );
      }
      Row.pop();

      this.renderMediumInputBox(
        "otg",
        () => Number(this.__otgInputRev.get() || 0),
        () => this.uiState.otgPath,
        "/mnt/otg/PaeoniaBackup",
        (val: string) => this.controller.setOtgPath(val)
      );

      this.renderMediumInputBox(
        "nas",
        () => Number(this.__nasInputRev.get() || 0),
        () => this.uiState.nasUrl,
        "smb://192.168.1.201/Data/backup",
        (val: string) => this.controller.setNasUrl(val)
      );
    });

    /* Passphrase section */
    this.renderCard(() => {
      this.observe(() => {
        const th = getThemePalette(getDark());
        Text.create("加密口令（AES-256-GCM + PBKDF2-HMAC-SHA256）");
        Text.width("100%");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight ? FontWeight.Medium : 500);
        Text.fontColor(th.textPrimary);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();

      this.observe(() => {
        this.__pwRev.get();
        const th = getThemePalette(getDark());
        TextInput.create({
          text: this.passphraseInput,
          placeholder: "输入备份口令（建议 10 位以上混合字符）"
        });
        TextInput.width("100%");
        TextInput.type(InputType ? InputType.Password : 1);
        TextInput.backgroundColor(th.surfaceBg);
        TextInput.borderRadius(INNER_RADIUS);
        TextInput.fontColor(th.textPrimary);
        if (typeof TextInput.placeholderColor === "function") {
          TextInput.placeholderColor(th.textSecondary);
        }
        TextInput.onChange((val: string) => {
          this.passphraseInput = val;
          this.controller.updatePassphrasePreview(val);
        });
      }, TextInput);
      /* Leaf component: intentionally NO TextInput.pop() */

      this.observe(() => {
        this.__pwRev.get();
        const th = getThemePalette(getDark());
        TextInput.create({
          text: this.confirmInput,
          placeholder: "再次确认备份口令"
        });
        TextInput.width("100%");
        TextInput.type(InputType ? InputType.Password : 1);
        TextInput.backgroundColor(th.surfaceBg);
        TextInput.borderRadius(INNER_RADIUS);
        TextInput.fontColor(th.textPrimary);
        if (typeof TextInput.placeholderColor === "function") {
          TextInput.placeholderColor(th.textSecondary);
        }
        TextInput.onChange((val: string) => {
          this.confirmInput = val;
        });
      }, TextInput);
      /* Leaf component: intentionally NO TextInput.pop() */

      this.renderProgressBar(
        getDark,
        () => {
          this.__rev.get();
          return this.uiState.passphraseEval.score * 25;
        },
        () => {
          this.__rev.get();
          return Boolean(this.uiState.passphraseEval.acceptable);
        }
      );

      this.observe(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        Text.create(this.uiState.passphraseEval.hintZh);
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(this.uiState.passphraseEval.acceptable ? th.successText : th.dangerText);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();
    });

    /* Data domains & Recovery 11-part link */
    this.renderCard(() => {
      this.observe(() => {
        const th = getThemePalette(getDark());
        Text.create("备份内容域与 Recovery 互通");
        Text.width("100%");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight ? FontWeight.Medium : 500);
        Text.fontColor(th.textPrimary);
      }, Text);
      Text.pop();

      const toggles: Array<{ label: string; key: "appManifest" | "userFiles" | "sysConfig" | "linkRecoveryMeta" }> = [
        { label: "第三方应用清单（包名、版本与来源索引）", key: "appManifest" },
        { label: "公共用户文件（受控白名单流式归档）", key: "userFiles" },
        { label: "非机密系统配置（Wi-Fi 公开框架/蓝牙/eUICC 元数据）", key: "sysConfig" },
        { label: "关联 Recovery 11 分区底层元数据（persist 只读）", key: "linkRecoveryMeta" }
      ];
      for (let i = 0; i < toggles.length; ++i) {
        const item = toggles[i];
        this.observe(() => {
          Row.create({ space: 8 });
          Row.width("100%");
          Row.alignItems(VerticalAlign ? VerticalAlign.Center : 1);
          Row.justifyContent(FlexAlign ? FlexAlign.SpaceBetween : 3);
        }, Row);

        this.observe(() => {
          const th = getThemePalette(getDark());
          Text.create(item.label);
          Text.fontSize(SUBTITLE_FP);
          Text.maxFontScale(MAX_FONT_SCALE);
          Text.fontColor(th.textPrimary);
          Text.layoutWeight(1);
          Text.flexShrink(1);
          Text.wordBreak(wordBreakSafe());
        }, Text);
        Text.pop();

        this.observe(() => {
          this.__rev.get();
          const th = getThemePalette(getDark());
          Toggle.create({
            type: ToggleType ? ToggleType.Switch : 1,
            isOn: Boolean(this.uiState.domains[item.key])
          });
          Toggle.flexShrink(0);
          Toggle.selectedColor(th.toggleSelected);
          Toggle.switchPointColor(th.toggleSwitchPoint);
          Toggle.onChange((isOn: boolean) => {
            const patch: Record<string, boolean> = {};
            patch[item.key] = isOn;
            this.controller.setDomains(patch);
          });
        }, Toggle);
        Toggle.pop();

        Row.pop();
      }
    });

    renderGroupHeader(this, getDark, "校验与安全还原", 4);

    /* Restore & verify card */
    this.renderCard(() => {
      this.observe(() => {
        const th = getThemePalette(getDark());
        Text.create("从加密备份包校验或还原");
        Text.width("100%");
        Text.fontSize(TITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontWeight(FontWeight ? FontWeight.Medium : 500);
        Text.fontColor(th.textPrimary);
      }, Text);
      Text.pop();

      this.observe(() => {
        this.__archiveInputRev.get();
        const th = getThemePalette(getDark());
        TextInput.create({
          text: this.uiState.archivePath,
          placeholder: "输入备份容器路径（*.pabk）"
        });
        TextInput.width("100%");
        TextInput.backgroundColor(th.surfaceBg);
        TextInput.borderRadius(INNER_RADIUS);
        TextInput.fontColor(th.textPrimary);
        if (typeof TextInput.placeholderColor === "function") {
          TextInput.placeholderColor(th.textSecondary);
        }
        TextInput.onChange((val: string) => this.controller.setArchivePath(val));
      }, TextInput);
      /* Leaf component: intentionally NO TextInput.pop() */

      this.observe(() => {
        this.__restoreInputRev.get();
        const th = getThemePalette(getDark());
        TextInput.create({
          text: this.uiState.restoreDir,
          placeholder: "输入还原目标目录（不存在的新目录）"
        });
        TextInput.width("100%");
        TextInput.backgroundColor(th.surfaceBg);
        TextInput.borderRadius(INNER_RADIUS);
        TextInput.fontColor(th.textPrimary);
        if (typeof TextInput.placeholderColor === "function") {
          TextInput.placeholderColor(th.textSecondary);
        }
        TextInput.onChange((val: string) => this.controller.setRestoreDir(val));
      }, TextInput);
      /* Leaf component: intentionally NO TextInput.pop() */

      this.observe(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);
      this.renderActionButton(
        "仅校验备份包",
        () => "neutral",
        () => {
          void this.controller.startRestoreOrVerify(
            this.uiState.archivePath,
            "",
            this.passphraseInput,
            true
          );
        },
        1,
        40
      );
      this.renderActionButton(
        "开始安全还原",
        () => "confirm",
        () => {
          void this.controller.startRestoreOrVerify(
            this.uiState.archivePath,
            this.uiState.restoreDir,
            this.passphraseInput,
            false
          ).then((res) => {
            if (res && res.ok) {
              this.clearPassphraseInputs();
            }
          });
        },
        1,
        40
      );
      Row.pop();
    });

    /* Progress, errors & cancel control */
    this.renderCard(() => {
      this.renderProgressBar(
        getDark,
        () => {
          this.__rev.get();
          return this.uiState.progressPct;
        },
        () => {
          this.__rev.get();
          return this.uiState.errorCode === "LB_OK";
        }
      );

      this.observe(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        Text.create(this.uiState.statusMessageZh);
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(this.uiState.errorCode === "LB_OK" ? th.textPrimary : th.dangerText);
        Text.wordBreak(wordBreakSafe());
      }, Text);
      Text.pop();

      this.observe(() => {
        this.__rev.get();
        const th = getThemePalette(getDark());
        const msg = String(this.uiState.errorMessageZh || "");
        Text.create(msg);
        Text.width("100%");
        Text.fontSize(SUBTITLE_FP);
        Text.maxFontScale(MAX_FONT_SCALE);
        Text.fontColor(th.dangerText);
        Text.wordBreak(wordBreakSafe());
        Text.visibility(msg.length > 0 ? (Visibility ? Visibility.Visible : 0) : (Visibility ? Visibility.None : 2));
      }, Text);
      Text.pop();

      this.observe(() => {
        Row.create({ space: 8 });
        Row.width("100%");
      }, Row);
      this.renderActionButton(
        "开始本地加密备份",
        () => "primary",
        () => {
          void this.controller.startEncryptedBackup(this.passphraseInput, this.confirmInput).then((res) => {
            if (res && res.ok) {
              this.clearPassphraseInputs();
            }
          });
        },
        2,
        44
      );
      this.renderActionButton(
        "取消当前操作",
        () => "neutral",
        () => {
          this.controller.requestCancel();
        },
        1,
        44
      );
      Row.pop();
    });

    Column.pop();
    Scroll.pop();

    renderTopBar(this, {
      getDark,
      getSafeTop: () => Number(this.__safeTopVp.get() || 0),
      getSafeLeft: () => Number(this.__safeLeftVp.get() || 0),
      getSafeRight: () => Number(this.__safeRightVp.get() || 0),
      getTitle: () => "本地加密备份与恢复",
      getCollapsed: () => Boolean(this.__scrolled.get()),
      getShowBack: () => true,
      onBack: () => { this.handleBack(); }
    });

    Stack.pop();
  }
}

registerNamedRoute(
  (localStorage?: any) => new LocalBackupPage(undefined, {}, localStorage || readSharedHostLocalStorage()),
  "",
  {
    bundleName: "org.paeoniaos.device.services",
    moduleName: "entry",
    pagePath: "pages/LocalBackupPage",
    pageFullPath: "entry/src/main/ets/pages/LocalBackupPage",
    integratedHsp: "false",
    moduleType: "followWithHap"
  }
);
