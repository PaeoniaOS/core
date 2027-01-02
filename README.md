**English** | [简体中文](README.zh-CN.md)

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS/core

Shared userspace runtime for HarmonyOS and OpenHarmony ports: early boot, sidecar launcher, GPU cross-ABI bridge, and Android container runtime.

[![CI](https://img.shields.io/github/actions/workflow/status/PaeoniaOS/core/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/PaeoniaOS/core?include_prereleases&style=flat-square&label=Release&color=23644C)](https://github.com/PaeoniaOS/core/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-23644C?style=flat-square)](LICENSE) [![Docs](https://img.shields.io/badge/Docs-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/tools/core)

[Flagship Hub](https://github.com/PaeoniaOS/PaeoniaOS) | [Docs](https://paeoniaos.com/tools/core) | [Device Matrix](https://github.com/PaeoniaOS/devices) | [Contributing](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md)

</div>

> [!NOTE]
> PaeoniaOS is not a standalone operating system; it provides open-source porting code for HarmonyOS and OpenHarmony with zero hosted firmware ([`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md)).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/core-runtime-stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/core-runtime-stack-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/core-runtime-stack-light.svg" width="860" alt="PaeoniaOS core userspace runtime stack" />
  </picture>
</p>

## Layout

| Directory | Role |
| :--- | :--- |
| [`early-bringup/`](early-bringup/) | Handles Stage-0 and Stage-1 PID1 routing, early boot logging, and ConfigFS USB composite channel monitoring. |
| [`sidecar-runtime/`](sidecar-runtime/) | Launches isolated Bionic namespaces with `ro,norecovery` mount protection, shared properties, and typed IPC headers. |
| [`hybris-bridge/`](hybris-bridge/) | Bridges Musl and Bionic graphics stacks via a `TPIDR_EL0` dual-TLS switching layer with Mesa fallback routing. |
| [`android-container/`](android-container/) | Runs the Android container runtime with `XComponent` display, `FUSE_PASSTHROUGH`, standby freezing, and device bridges. |
| [`device-parts/`](device-parts/) | Provides the Settings hardware control extension, standalone `hap-signer`, and native 120Hz GLES3 boot animation. |

<details>
<summary>Testing scope and known hardware paths</summary>

Hardware verification currently covers Xiaomi 15S Pro (`dijun` on `XRING O1`). The boot animation engine, `hap-signer`, the `TPIDR_EL0` bridge core, the `sidecar-runtime/` IPC skeleton, and the container bridge layer carry no board-specific dependencies by design, though they remain untested on other SoCs.

A few source files still keep `dijun_*` prefixes or reference paths, such as the default UDC name in `usb-udc-guard`, Mali/G925 paths in `hybris-bridge`, and `smart_chg` sysfs nodes in `control-center`. Board `.prop` files, audio/DSP backends, and vendor TEE DRM integrations live in [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp). The graphical recovery environment lives in [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery).

</details>

## Quick Start

Requires `clang` (preferred default in `native-player/Makefile`; pass `CC=gcc` to build with GCC).

CI scope: runs hygiene, script syntax (`py_compile` / `bash -n`), bootanimation `test-cpu`, and `usb-udc-guard` host C11 tests; GPU tests requiring external UOB1 packs (`test-gpu`), ARM64 cross-builds, and on-device runtime run outside CI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O -B ../.github/scripts/hygiene_gate.py --root . --profile core
make -C device-parts/bootanimation/native-player test-cpu
```

## References & Credits

- [OpenHarmony](https://www.openharmony.cn/) (`Apache-2.0`) and [Linux Kernel](https://www.kernel.org/) (`GPL-2.0-only`).
- [`libhybris`](https://github.com/libhybris/libhybris) (`Apache-2.0`), [Mesa 3D](https://www.mesa3d.org/) (`MIT`), [`musl libc`](https://musl.libc.org/) (`MIT`), and [Android Bionic](https://android.googlesource.com/platform/bionic/) (`BSD-3-Clause` / `Apache-2.0`).
- [Waydroid](https://github.com/waydroid/waydroid) (`GPL-3.0-only`) and [Redroid](https://github.com/remote-android/redroid-doc) (`Apache-2.0`).
- [Google Noto Sans](https://github.com/notofonts/latin-greek-cyrillic) (`SIL OFL 1.1`), [LLVM / Clang](https://llvm.org/) (`Apache-2.0 WITH LLVM-exception`), and [SPDX License List](https://spdx.org/licenses/).

## Related

- [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) and [core docs](https://paeoniaos.com/tools/core) ([`PaeoniaOS/docs`](https://github.com/PaeoniaOS/docs))
- [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery), [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder), [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

## License

- [Apache-2.0](LICENSE). Attributions in [`NOTICE`](NOTICE) and [`CREDITS.md`](CREDITS.md).
Legal & DCO 1.1: [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) | [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md).
