/* SPDX-License-Identifier: Apache-2.0 */
/* Plain TypeScript safe-area bus (zero functions stored in AppStorage) */
let currentTopVp: number = 48;
let currentBottomVp: number = 16;
const listeners: Array<(topVp: number, botVp: number) => void> = [];

export function getSafeTopVp(): number {
  return currentTopVp;
}

export function getSafeBottomVp(): number {
  return currentBottomVp;
}

export function updateSafeArea(topVp: number, botVp: number): void {
  currentTopVp = topVp;
  currentBottomVp = botVp;
  for (let i = 0; i < listeners.length; ++i) {
    try {
      listeners[i](topVp, botVp);
    } catch (_e) {
    }
  }
}

export function addSafeAreaListener(fn: (topVp: number, botVp: number) => void): void {
  if (typeof fn !== "function") return;
  if (listeners.indexOf(fn) < 0) {
    listeners.push(fn);
  }
}

export function removeSafeAreaListener(fn: ((topVp: number, botVp: number) => void) | undefined): void {
  if (typeof fn !== "function") return;
  const idx = listeners.indexOf(fn);
  if (idx >= 0) {
    listeners.splice(idx, 1);
  }
}

export function setSafeAreaListener(fn: ((topVp: number, botVp: number) => void) | undefined): void {
  listeners.length = 0;
  if (typeof fn === "function") {
    listeners.push(fn);
  }
}
