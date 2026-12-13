/* SPDX-License-Identifier: Apache-2.0 */
/* Plain TypeScript URI bus for one-tap package installation (zero functions in AppStorage) */
let pendingPkgUri: string = "";

export function setPendingInstallUri(uri: string): void {
  pendingPkgUri = String(uri || "");
}

export function getPendingInstallUri(): string {
  return pendingPkgUri;
}
