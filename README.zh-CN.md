[English](README.md) | **简体中文**

<div align="center">

<img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/paeonia-icon.svg" width="68" alt="PaeoniaOS" />

# PaeoniaOS/core

面向 HarmonyOS 与 OpenHarmony 移植的通用用户态运行时，涵盖早期启动、Sidecar 加载、GPU 跨 ABI 桥接层与 Android 容器运行时。

[![CI 状态](https://img.shields.io/github/actions/workflow/status/PaeoniaOS/core/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/core?include_prereleases&style=flat-square&label=%E7%89%88%E6%9C%AC&color=23644C)](https://github.com/PaeoniaOS/core/releases) [![许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C?style=flat-square)](LICENSE) [![官网文档](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS-D62846?style=flat-square)](https://paeoniaos.com/zh/tools/core)

[总仓入口](https://github.com/PaeoniaOS/PaeoniaOS) | [官网文档](https://paeoniaos.com/zh/tools/core) | [机型矩阵](https://github.com/PaeoniaOS/devices) | [参与贡献](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)

</div>

> [!NOTE]
> PaeoniaOS 并非独立操作系统，仅为 HarmonyOS 与 OpenHarmony 非原生硬件移植提供开源适配代码，不托管固件（[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)）。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/core-runtime-stack-zh-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/core-runtime-stack-zh-light.svg" />
    <img src="https://raw.githubusercontent.com/PaeoniaOS/.github/main/brand/diagrams/core-runtime-stack-zh-light.svg" width="860" alt="PaeoniaOS 核心用户态运行时分层图" />
  </picture>
</p>

## 目录结构

| 目录 | 职责 |
| :--- | :--- |
| [`early-bringup/`](early-bringup/) | 负责 Stage-0/Stage-1 PID1 启动路由、早期日志记录与 USB 复合通道监控。 |
| [`sidecar-runtime/`](sidecar-runtime/) | 拉起隔离的 Bionic 命名空间，提供关键分区 `ro,norecovery` 只读挂载保护、共享属性区与 IPC 头文件。 |
| [`hybris-bridge/`](hybris-bridge/) | 提供 GPU 跨 ABI 桥接层（`TPIDR_EL0` 双 TLS 切换）与 `PanVK`/`Turnip` 回退路由，避免动态库直接互链。 |
| [`android-container/`](android-container/) | 承载 Android 容器运行时，提供 `XComponent` 视口、`FUSE_PASSTHROUGH` 存储、休眠冻结与外设桥接。 |
| [`device-parts/`](device-parts/) | 包含设置页硬件控制扩展、独立 `hap-signer` 签名工具与原生 120Hz GLES3 开机动画。 |

<details>
<summary>实测范围与已知硬编码现状</summary>

目前真机验证仅覆盖 Xiaomi 15S Pro（`dijun`，`XRING O1`）。开机动画引擎、`hap-signer`、`TPIDR_EL0` 桥接核心、`sidecar-runtime/` IPC 骨架和容器桥接框架均按无板级依赖拆分，但尚未在其他芯片平台（SoC）完成上机验证。

部分源码仍保留 `dijun_*` 命名前缀或参考节点路径，例如 `usb-udc-guard` 的默认 UDC 名称、`hybris-bridge` 的 Mali/G925 路径与 `control-center` 的 `smart_chg` sysfs 节点。板级 `.prop` 配置、芯片音频/DSP 桥接与厂商 TEE DRM 后端已拆分至 [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)。图形恢复环境（PaeoniaOS Recovery）位于 [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery)。

</details>

## 快速验证

前置依赖：`native-player/Makefile` 默认优先使用 `clang`（也可显式传 `CC=gcc` 使用 GCC 编译）。

CI 范围：自动校验仓库卫生、脚本语法（`py_compile` / `bash -n`）、开机动画 `test-cpu` 与 `usb-udc-guard` 宿主机 C11 测试；依赖外部 UOB1 包的 GPU 测试（`test-gpu`）、ARM64 交叉编译与真机环境在 CI 外执行。

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O -B ../.github/scripts/hygiene_gate.py --root . --profile core
make -C device-parts/bootanimation/native-player test-cpu
```

## 参考资料与致谢

- [OpenHarmony](https://www.openharmony.cn/)（`Apache-2.0`）与 [Linux Kernel](https://www.kernel.org/)（`GPL-2.0-only`）。
- [`libhybris`](https://github.com/libhybris/libhybris)（`Apache-2.0`）、[Mesa 3D](https://www.mesa3d.org/)（`MIT`）、[`musl libc`](https://musl.libc.org/)（`MIT`）与 [Android Bionic](https://android.googlesource.com/platform/bionic/)（`BSD-3-Clause` / `Apache-2.0`）。
- [Waydroid](https://github.com/waydroid/waydroid)（`GPL-3.0-only`）与 [Redroid](https://github.com/remote-android/redroid-doc)（`Apache-2.0`）。
- [Google Noto Sans](https://github.com/notofonts/latin-greek-cyrillic)（`SIL OFL 1.1`）、[LLVM / Clang](https://llvm.org/)（`Apache-2.0 WITH LLVM-exception`）与 [SPDX License List](https://spdx.org/licenses/)。

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与[核心文档](https://paeoniaos.com/zh/tools/core)（[`PaeoniaOS/docs`](https://github.com/PaeoniaOS/docs)）
- [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery)、[`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)、[`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

## 许可

- [Apache-2.0](LICENSE)。第三方声明见 [`NOTICE`](NOTICE) 与 [`CREDITS.zh-CN.md`](CREDITS.zh-CN.md)。
合规与 DCO 1.1：[`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) | [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
