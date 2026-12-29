/* SPDX-License-Identifier: Apache-2.0
 * TorchMath.ts - 256-level Weber-Fechner gamma dimming, flash_therm derating,
 * 16-step haptic detent detection, and zero-fabrication dual-CCT channel math.
 * Matches C implementation in dijun_torch_math.h to <= 0.01 mA across 0..255.
 */

export const TORCH_MAX_LEVEL = 255;
export const TORCH_DEFAULT_REMEMBERED_LEVEL = 128;
export const TORCH_MAX_CCT = 100;
export const TORCH_MIN_TOTAL_MA = 12.0;
export const TORCH_MAX_PER_CH_MA = 250.0;
export const TORCH_MAX_TOTAL_MA = 500.0;
export const TORCH_HAPTIC_STEP = 16;

export const TORCH_THERM_STATE_NORMAL = 0;
export const TORCH_THERM_STATE_WARN_DERATE = 1;
export const TORCH_THERM_STATE_CRIT_CLAMP = 2;
export const TORCH_THERM_STATE_SHUTOFF = 3;
export const TORCH_THERM_STATE_SENSOR_UNAVAILABLE = 4;

export interface TorchChannelPlan {
  level: number;
  requestedCct: number;
  effectiveCct: number;
  dualCctVerified: boolean;
  rawTotalMa: number;
  thermalCapMa: number;
  maxEffectiveLevel: number;
  thermalState: number; /* 0=normal, 1=warn(55..65C), 2=crit(>=65C), 3=shutoff(>=75C), 4=sensor_unavailable */
  thermalSensorOk: boolean;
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
  const raw = TORCH_MIN_TOTAL_MA + (TORCH_MAX_TOTAL_MA - TORCH_MIN_TOTAL_MA) * Math.pow(norm, 2.2);
  return raw > TORCH_MAX_TOTAL_MA ? TORCH_MAX_TOTAL_MA : raw;
}

/* Normalized Weber-Fechner gamma 2.2 current ratio (0.05..1.0) matching SGM37864
 * hardware current directly so camera_service setTorchModeOnWithLevel(ratio) has
 * ZERO two-stage linear-vs-gamma flash step when dijun_ctrl_agent applies gamma 2.2. */
export function computeTorchGammaRatio(level: number): number {
  const l = clampTorchLevel(level);
  if (l <= 0) return 0.0;
  const ratio = computeTorchGammaTotalMa(l) / TORCH_MAX_TOTAL_MA;
  const clamped = ratio < 0.05 ? 0.05 : (ratio > 1.0 ? 1.0 : ratio);
  return Math.round(clamped * 1000) / 1000;
}

export function invertTorchGammaRatioToLevel(
  ratio: number,
  fallbackLevel: number = TORCH_MAX_LEVEL
): number {
  if (typeof ratio !== "number" || !Number.isFinite(ratio) || ratio <= 0) {
    return clampTorchLevel(fallbackLevel > 0 ? fallbackLevel : TORCH_MAX_LEVEL);
  }
  const norm = ratio > 1.0 ? 1.0 : ratio;
  const targetMa = norm * TORCH_MAX_TOTAL_MA;
  if (targetMa <= TORCH_MIN_TOTAL_MA) return 1;
  if (targetMa >= TORCH_MAX_TOTAL_MA) return TORCH_MAX_LEVEL;
  const frac = (targetMa - TORCH_MIN_TOTAL_MA) / (TORCH_MAX_TOTAL_MA - TORCH_MIN_TOTAL_MA);
  const lvl = 1.0 + 254.0 * Math.pow(frac, 1.0 / 2.2);
  return clampTorchLevel(Math.max(1, Math.round(lvl)));
}

export function computeMaxTorchLevelForCapMa(capMa: number): number {
  if (typeof capMa !== "number" || !Number.isFinite(capMa) || capMa <= 0.0) {
    return 0;
  }
  if (capMa >= TORCH_MAX_TOTAL_MA) {
    return TORCH_MAX_LEVEL;
  }
  const capCma = Math.round(capMa * 100.0);
  let best = 0;
  for (let lvl = 1; lvl <= TORCH_MAX_LEVEL; ++lvl) {
    const gammaCma = Math.round(computeTorchGammaTotalMa(lvl) * 100.0);
    if (gammaCma <= capCma) {
      best = lvl;
    } else {
      break;
    }
  }
  return best;
}

export function computeFlashThermCapMa(flashThermC: number): {
  capMa: number;
  state: number;
  sensorOk: boolean;
  maxLevel: number;
} {
  if (typeof flashThermC !== "number" || !Number.isFinite(flashThermC) ||
      flashThermC < -40.0 || flashThermC > 150.0) {
    return {
      capMa: 120.0,
      state: TORCH_THERM_STATE_SENSOR_UNAVAILABLE,
      sensorOk: false,
      maxLevel: computeMaxTorchLevelForCapMa(120.0)
    };
  }
  if (flashThermC >= 75.0) {
    return {
      capMa: 0.0,
      state: TORCH_THERM_STATE_SHUTOFF,
      sensorOk: true,
      maxLevel: 0
    };
  }
  if (flashThermC >= 65.0) {
    return {
      capMa: 120.0,
      state: TORCH_THERM_STATE_CRIT_CLAMP,
      sensorOk: true,
      maxLevel: computeMaxTorchLevelForCapMa(120.0)
    };
  }
  if (flashThermC >= 55.0) {
    const ratio = (flashThermC - 55.0) / 10.0;
    const cap = Math.max(250.0, 500.0 - 250.0 * ratio);
    return {
      capMa: cap,
      state: TORCH_THERM_STATE_WARN_DERATE,
      sensorOk: true,
      maxLevel: computeMaxTorchLevelForCapMa(cap)
    };
  }
  return {
    capMa: TORCH_MAX_TOTAL_MA,
    state: TORCH_THERM_STATE_NORMAL,
    sensorOk: true,
    maxLevel: TORCH_MAX_LEVEL
  };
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
      maxEffectiveLevel: therm.maxLevel,
      thermalState: therm.state,
      thermalSensorOk: therm.sensorOk,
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

  if (led1Ma > TORCH_MAX_PER_CH_MA) led1Ma = TORCH_MAX_PER_CH_MA;
  if (led2Ma > TORCH_MAX_PER_CH_MA) led2Ma = TORCH_MAX_PER_CH_MA;
  if (led1Ma < 0.98) led1Ma = 0.0;
  if (led2Ma < 0.98) led2Ma = 0.0;
  const clampedTotalMa = Math.min(led1Ma + led2Ma, TORCH_MAX_TOTAL_MA);

  return {
    level: l,
    requestedCct: cct,
    effectiveCct,
    dualCctVerified,
    rawTotalMa,
    thermalCapMa: therm.capMa,
    maxEffectiveLevel: therm.maxLevel,
    thermalState: therm.state,
    thermalSensorOk: therm.sensorOk,
    effTotalMa: clampedTotalMa,
    led1Ma,
    led2Ma,
    led1Reg: led1Ma > 0.0 ? encodeSgm37864Reg(led1Ma) : 0,
    led2Reg: led2Ma > 0.0 ? encodeSgm37864Reg(led2Ma) : 0
  };
}

export function shouldTriggerHapticDetent(prevLevel: number, nextLevel: number): boolean {
  const p = clampTorchLevel(prevLevel);
  const n = clampTorchLevel(nextLevel);
  if (p === n) return false;
  if (n === 0 || n === TORCH_MAX_LEVEL) return true;
  return Math.floor(p / TORCH_HAPTIC_STEP) !== Math.floor(n / TORCH_HAPTIC_STEP);
}
