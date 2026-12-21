**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS/core

[![CI](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS/core?include_prereleases&label=Release)](https://github.com/PaeoniaOS/core/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.github.io/docs/tools/core)

**Core HarmonyOS & OpenHarmony Runtime Framework, `TPIDR_EL0` Hybris GPU Bridge, Bionic Sidecar, Android Container Engine & System Components**

> **Official Documentation**: [Core Runtime Guide — PaeoniaOS Docs Portal](https://paeoniaos.github.io/docs/tools/core)  
> **Project Scope & Compliance**: **Bringing HarmonyOS to more devices.** PaeoniaOS is **not a standalone operating system**; it is an open-source project porting HarmonyOS & OpenHarmony to non-native hardware (BSP, verification, recovery, and tooling). Currently under active development with zero proprietary firmware or prebuilt commercial images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

---

## 1. Core Subsystems

Maintaining these five runtime subsystems in one `Apache-2.0` repository keeps shared IPC protocols and core system interfaces synchronized:

| Directory | Role |
| :--- | :--- |
| [`early-bringup/`](early-bringup/) | Modular Stage-0/Stage-1 PID1 router (`stage1-init`), `misc+0x1000` persistent early log, and ConfigFS `USB ACM` / `hdc` controller guard (`usb-udc-guard`). |
| [`sidecar-runtime/`](sidecar-runtime/) | Isolated Android Bionic mount/linker namespace launcher, critical partition `ro,norecovery` mount guard, shared property arena, and typed IPC protocol headers (SoC-specific audio/DSP bridges reside in `PaeoniaOS-Devices/*-bsp`). |
| [`hybris-bridge/`](hybris-bridge/) | ARM64 static `bti c` `TPIDR_EL0` dual-TLS zero-copy GPU trampoline pools (`.data.rel.ro`, zero `TEXTREL`), Musl<->Bionic ABI shim, WSI bridge, and automatic Mesa `PanVK`/`Turnip` fallback router. |
| [`android-container/`](android-container/) | Android Container runtime (`android-container/runtime`): `XComponent` viewport composition, `FUSE_PASSTHROUGH` storage, `cgroup.freeze` standby suspension, and audio/camera/IME/APK bridge daemons. |
| [`device-parts/`](device-parts/) | Settings hardware control extension (`control-center` driven by per-device `capabilities.json` + standalone `hap-signer`) and native 120Hz GLES3 real-time SDF shader [`bootanimation/`](device-parts/bootanimation/). Graphical recovery and `fastbootd` live in [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery). |

---

## 2. Validation Scope & Portability Status

`PaeoniaOS/core` is organized around cross-platform runtime boundaries, and current hardware testing has been conducted on **Xiaomi 15S Pro (`dijun` / Xiaomi `XRING O1`)**:

- **Cross-device modules (untested on other hardware)**: `device-parts/bootanimation/`, `hap-signer/`, the ARM64 `TPIDR_EL0` trampoline/Bionic loader core in `hybris-bridge/`, the namespace/IPC skeleton in `sidecar-runtime/`, and the Android Container viewport/host bridge framework. Real-device test reports and PRs on other SoCs are welcome.
- **Remaining `XRING O1` / `dijun` reference defaults**: Several files still carry `dijun_*` symbol/file prefixes or reference hardware paths (such as default UDC names in `usb-udc-guard`, Arm Mali/G925 paths in `hybris-bridge`, and `smart_chg` sysfs paths in `control-center`). Board-specific Android Container `.prop` files and OEM TEE DRM backends are already separated into `PaeoniaOS-Devices/xiaomi-xring-o1-bsp`. Remaining defaults are kept to preserve parity with tested builds and will be parameterized as additional devices are added.

---

## 3. Quick Start (Host Verification)

```bash
make -C device-parts/bootanimation/native-player test-cpu
```

---

## 4. Related Repositories

- **Official Documentation Portal**: [Core Runtime Reference](https://paeoniaos.github.io/docs/tools/core) ([`PaeoniaOS/docs`](https://github.com/PaeoniaOS/docs))
- **Graphical Recovery & Build Tooling**: [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery) and [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)
- **Reference Silicon Integration**: [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp) and [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)

---

## 5. License & Compliance

- Licensed under the [Apache License, Version 2.0](LICENSE); see [`NOTICE`](NOTICE) and [`CREDITS.md`](CREDITS.md) for upstream attributions.
- **Compliance & Contributing**: Source and configuration only (zero proprietary binaries); commits require DCO 1.1 sign-off (`git commit -s`); run `python3 scripts/check_hygiene.py` before opening a PR. See [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
- **Non-Affiliation**: PaeoniaOS is not a standalone operating system; it is an independent open-source project porting HarmonyOS & OpenHarmony to non-native hardware, not affiliated with any silicon or device vendor; brand names are used solely for hardware compatibility identification.
