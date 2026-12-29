/* SPDX-License-Identifier: Apache-2.0
 * PowerProxyRouter.ts - Power menu safety policy & advanced reboot contract (P0-09 / P1-20).
 *
 * Contract:
 *   - P0-09 HARD REDLINE: Physical power key ALWAYS uses stock com.ohos.sceneboard/PoweroffAbility.
 *     /chip_prod/etc/systemui/poweroff_config.json MUST NOT point to org.paeoniaos.device.services.
 *     Advanced Reboot (Recovery / Fastbootd / Bootloader) is launched exclusively inside Settings -> Device Services.
 *   - Reboot hardware contract (P1-20):
 *       recovery / fastbootd -> writes misc+0x1000 DJBC then normal reboot (auto-revokes owned DJBC on reboot error).
 *       bootloader           -> NEVER writes DJBC; direct DoRebootExt("bootloader")
 *                               with mandatory double confirmation.
 */

export const PHYSICAL_POWER_KEY_HIJACK_DISABLED = true;
export const POWER_PROXY_TIMEOUT_MS = 300;
export const STOCK_SCENEBOARD_BUNDLE = "com.ohos.sceneboard";
export const STOCK_SYSTEMDIALOG_ABILITY = "com.ohos.sceneboard.systemdialog";

export type PowerMenuAction = "shutdown" | "reboot" | "recovery" | "fastbootd" | "bootloader";

export interface PowerProxyDeps {
  readAdvancedEnabled: () => Promise<boolean>;
  forwardToStockSceneBoard: (code: number, parcel: any) => Promise<boolean>;
  launchAdvancedDialog: (parcel: any) => Promise<boolean>;
  timeoutMs?: number;
}

export interface PowerProxyOutcome {
  route: "stock_sceneboard" | "advanced_dialog";
  reason: "stock_power_key_enforced" | "toggle_off" | "non_dialog_code" | "timeout_fallback" | "error_fallback" | "advanced_enabled";
  ok: boolean;
}

export interface PowerActionValidation {
  ok: boolean;
  writesDjbc: boolean;
  rebootArg: string;
  reason: string;
}

export function validatePowerActionContract(
  action: string,
  confirmed: boolean
): PowerActionValidation {
  if (!confirmed) {
    return {
      ok: false,
      writesDjbc: false,
      rebootArg: "",
      reason: "需要显式二次确认后才可执行电源操作"
    };
  }
  if (action === "shutdown") {
    return { ok: true, writesDjbc: false, rebootArg: "shutdown", reason: "ok" };
  }
  if (action === "reboot") {
    return { ok: true, writesDjbc: false, rebootArg: "user_requested", reason: "ok" };
  }
  if (action === "recovery") {
    return { ok: true, writesDjbc: true, rebootArg: "user_requested", reason: "ok" };
  }
  if (action === "fastbootd") {
    return { ok: true, writesDjbc: true, rebootArg: "user_requested", reason: "ok" };
  }
  if (action === "bootloader") {
    /* HARD REDLINE: Bootloader MUST NEVER write DJBC! */
    return { ok: true, writesDjbc: false, rebootArg: "bootloader", reason: "ok" };
  }
  return { ok: false, writesDjbc: false, rebootArg: "", reason: "未知电源操作目标" };
}

function withTimeout<T>(work: Promise<T>, ms: number): Promise<{ timedOut: boolean; value?: T }> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve({ timedOut: true });
      }
    }, ms);
    work.then((v) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ timedOut: false, value: v });
      }
    }).catch((err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });
  });
}

export async function routePoweroffIpc(
  code: number,
  parcel: any,
  deps: PowerProxyDeps
): Promise<PowerProxyOutcome> {
  /* P0-09: Physical power key is NEVER hijacked; always forward verbatim to stock SceneBoard. */
  if (PHYSICAL_POWER_KEY_HIJACK_DISABLED) {
    const ok = await deps.forwardToStockSceneBoard(code, parcel);
    return {
      route: "stock_sceneboard",
      reason: (code === 1) ? "stock_power_key_enforced" : "non_dialog_code",
      ok
    };
  }
  const budget = (typeof deps.timeoutMs === "number" && deps.timeoutMs > 0)
    ? deps.timeoutMs
    : POWER_PROXY_TIMEOUT_MS;
  const r = await withTimeout(deps.readAdvancedEnabled(), budget);
  void r;
  const fbOk = await deps.forwardToStockSceneBoard(code, parcel);
  return { route: "stock_sceneboard", reason: "stock_power_key_enforced", ok: fbOk };
}
