**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS/core

[![CI](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml) [![Latest Release](https://img.shields.io/github/v/release/PaeoniaOS/core?include_prereleases&label=Release)](https://github.com/PaeoniaOS/core/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C)](LICENSE) [![Docs Portal](https://img.shields.io/badge/Docs-PaeoniaOS_Portal-D62846)](https://paeoniaos.com/tools/core)

Shared userspace runtime for HarmonyOS and OpenHarmony ports: Stage-1 init, Bionic sidecar launcher, `TPIDR_EL0` GPU trampoline, Android container host runtime, and system components. Part of [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) ([docs](https://paeoniaos.com/tools/core)).

> HarmonyOS & OpenHarmony porting project (not a standalone operating system). No firmware or prebuilt images hosted; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md).

## Layout

| Directory | Contents |
| :--- | :--- |
| [`early-bringup/`](early-bringup/) | Stage-0/Stage-1 PID1 router (`stage1-init`), `misc+0x1000` early boot log, and ConfigFS `USB ACM` / `hdc` guard (`usb-udc-guard`). |
| [`sidecar-runtime/`](sidecar-runtime/) | Bionic mount/linker namespace launcher, `ro,norecovery` guard for critical partitions, shared property arena, and IPC headers (SoC audio/DSP code stays in `PaeoniaOS-Devices/*-bsp`). |
| [`hybris-bridge/`](hybris-bridge/) | ARM64 static `bti c` `TPIDR_EL0` dual-TLS GPU trampoline (`.data.rel.ro`, no `TEXTREL`), Musl<->Bionic shim, WSI bridge, and `PanVK`/`Turnip` fallback router. |
| [`android-container/`](android-container/) | Android container runtime (`android-container/runtime`): `XComponent` viewport, `FUSE_PASSTHROUGH`, `cgroup.freeze` suspend, and audio/camera/IME/APK bridges. |
| [`device-parts/`](device-parts/) | Settings hardware control extension (`control-center`, driven by `capabilities.json` + standalone `hap-signer`) and GLES3 120Hz SDF [`bootanimation/`](device-parts/bootanimation/). Recovery lives in [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery). |

## Testing & Known Hardcoding

Real-device testing so far is only on Xiaomi 15S Pro (`dijun` / `XRING O1`). `bootanimation/`, `hap-signer/`, the `TPIDR_EL0` trampoline core, the `sidecar-runtime/` IPC skeleton, and the container bridge framework have no board-specific dependencies by design, though they are untested on other SoCs.

A few files still use `dijun_*` prefixes or reference paths (default UDC name in `usb-udc-guard`, Mali/G925 paths in `hybris-bridge`, `smart_chg` sysfs in `control-center`). Board `.prop` files and vendor TEE DRM backends already live in `PaeoniaOS-Devices/xiaomi-xring-o1-bsp`.

## Build & Check

```bash
python3 scripts/check_hygiene.py
make -C device-parts/bootanimation/native-player test-cpu
```

## Related

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) umbrella repo and [core docs](https://paeoniaos.com/tools/core) ([`PaeoniaOS/docs`](https://github.com/PaeoniaOS/docs))
- [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery), [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder), [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

## License

- [Apache-2.0](LICENSE). Attributions in [`NOTICE`](NOTICE) and [`CREDITS.md`](CREDITS.md).
- Source and config only (no proprietary binaries). Commits require `git commit -s` (DCO 1.1). Unofficial project; see [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) and [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
