/* SPDX-License-Identifier: Apache-2.0
 * TorchMath.ts - 256-level Weber-Fechner gamma dimming, flash_therm derating,
 * 16-step haptic detent detection, and zero-fabrication dual-CCT channel math.
 * Matches C implementation in dijun_torch_math.h to <= 0.01 mA across 0..255.
 */

export const TORCH_MAX_LEVEL = 255;
export const TORCH_MAX_CCT = 100;
export const TORCH_MAX_TOTAL_MA = 500.0;
export const TORCH_HAPTIC_STEP = 16;

export interface TorchChannelPlan {
  level: number;
  requestedCct: number;
  effectiveCct: number;
  dualCctVerified: boolean;
  rawTotalMa: number;
  thermalCapMa: number;
  thermalState: number; /* 0=normal, 1=warn(55..65C), 2=crit(>=65C) */
  effTotalMa: number;
  led1Ma: number;
  led2Ma: number;
  led1Reg: number;
  led2Reg: number;
}

export function clampTorchLevel(level: number): number {
  if (typeof level !== "number" || level !== level) return 0;
  if (level <= 0) return 0;
  if (level >= TORCH_MAX_LEVEL) return TORCH_MAX_LEVEL;
  return Math.round(level);
}

export function clampTorchCct(cct: number): number {
  if (typeof cct !== "number" || cct !== cct) return 50;
  if (cct <= 0) return 0;
  if (cct >= TORCH_MAX_CCT) return TORCH_MAX_CCT;
  return Math.round(cct);
}

export function computeTorchGammaTotalMa(level: number): number {
  const l = clampTorchLevel(level);
  if (l === 0) return 0.0;
  const norm = (l - 1.0) / 254.0;
  const raw = 12.0 + (TORCH_MAX_TOTAL_MA - 12.0) * Math.pow(norm, 2.2);
  return raw > TORCH_MAX_TOTAL_MA ? TORCH_MAX_TOTAL_MA : raw;
}

export function computeFlashThermCapMa(flashThermC: number): { capMa: number; state: number } {
  if (typeof flashThermC !== "number" || flashThermC !== flashThermC) {
    return { capMa: TORCH_MAX_TOTAL_MA, state: 0 };
  }
  if (flashThermC >= 65.0) {
    return { capMa: 120.0, state: 2 };
  }
  if (flashThermC >= 55.0) {
    const ratio = (flashThermC - 55.0) / 10.0;
    const cap = 500.0 - 250.0 * ratio;
    return { capMa: cap < 250.0 ? 250.0 : cap, state: 1 };
  }
  return { capMa: TORCH_MAX_TOTAL_MA, state: 0 };
}

export function encodeSgm37864Reg(currentMa: number): number {
  if (currentMa < 0.98) return 0;
  const reg = Math.round((currentMa - 0.98) / 1.96);
  if (reg < 0) return 0;
  if (reg > 255) return 255;
  return reg;
}

export function solveTorchChannels(
  level: number,
  cct0To100: number,
  dualCctVerified: boolean,
  ledPolarity: number = 0,
  flashThermC: number = 25.0
): TorchChannelPlan {
  const l = clampTorchLevel(level);
  const cct = clampTorchCct(cct0To100);
  const rawTotalMa = computeTorchGammaTotalMa(l);
  const therm = computeFlashThermCapMa(flashThermC);
  const effTotalMa = Math.min(rawTotalMa, therm.capMa, TORCH_MAX_TOTAL_MA);

  if (l === 0 || effTotalMa <= 0.0) {
    return {
      level: 0,
      requestedCct: cct,
      effectiveCct: dualCctVerified ? cct : 50,
      dualCctVerified,
      rawTotalMa: 0.0,
      thermalCapMa: therm.capMa,
      thermalState: therm.state,
      effTotalMa: 0.0,
      led1Ma: 0.0,
      led2Ma: 0.0,
      led1Reg: 0,
      led2Reg: 0
    };
  }

  let led1Ma = 0.0;
  let led2Ma = 0.0;
  let effectiveCct = 50;

  if (!dualCctVerified) {
    /* Zero fabrication default: equal 50%/50% current share across both LEDs */
    led1Ma = effTotalMa * 0.5;
    led2Ma = effTotalMa - led1Ma;
    effectiveCct = 50;
  } else {
    effectiveCct = cct;
    const coolMa = effTotalMa * (cct / 100.0);
    const warmMa = effTotalMa - coolMa;
    if (ledPolarity === 1) {
      led1Ma = warmMa;
      led2Ma = coolMa;
    } else {
      led1Ma = coolMa;
      led2Ma = warmMa;
    }
  }

  return {
    level: l,
    requestedCct: cct,
    effectiveCct,
    dualCctVerified,
    rawTotalMa,
    thermalCapMa: therm.capMa,
    thermalState: therm.state,
    effTotalMa,
    led1Ma,
    led2Ma,
    led1Reg: encodeSgm37864Reg(led1Ma),
    led2Reg: encodeSgm37864Reg(led2Ma)
  };
}

export function shouldTriggerHapticDetent(prevLevel: number, nextLevel: number): boolean {
  const p = clampTorchLevel(prevLevel);
  const n = clampTorchLevel(nextLevel);
  if (p === n) return false;
  if (n === 0 || n === TORCH_MAX_LEVEL) return true;
  return Math.floor(p / TORCH_HAPTIC_STEP) !== Math.floor(n / TORCH_HAPTIC_STEP);
}
