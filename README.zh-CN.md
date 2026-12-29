[English](README.md) | **简体中文**

# PaeoniaOS/core

[![CI 状态](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/core?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS/core/releases) [![开源许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.com/zh/tools/core)

HarmonyOS 与 OpenHarmony 移植共用的用户态运行层：Stage-1 启动路由、Bionic Sidecar 加载器、`TPIDR_EL0` GPU 跳板、安卓方案（安卓容器方案）宿主运行态与系统组件。所属总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS)（[文档](https://paeoniaos.com/zh/tools/core)）。

> HarmonyOS 与 OpenHarmony 移植项目（并非独立操作系统）。不托管固件或预编译镜像，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

## 目录结构

| 目录 | 内容 |
| :--- | :--- |
| [`early-bringup/`](early-bringup/) | Stage-0/Stage-1 PID1 路由（`stage1-init`）、`misc+0x1000` 早期日志与 ConfigFS `USB ACM` / `hdc` 守卫（`usb-udc-guard`）。 |
| [`sidecar-runtime/`](sidecar-runtime/) | Bionic 挂载与 linker 命名空间加载器、关键分区 `ro,norecovery` 只读守卫、共享属性区与 IPC 头文件（芯片音频/DSP 桥在 `PaeoniaOS-Devices/*-bsp`）。 |
| [`hybris-bridge/`](hybris-bridge/) | ARM64 静态 `bti c` `TPIDR_EL0` 双 TLS GPU 跳板（`.data.rel.ro`，无 `TEXTREL`）、Musl<->Bionic 垫片、WSI 桥接与 `PanVK`/`Turnip` 回退路由。 |
| [`android-container/`](android-container/) | 安卓方案（安卓容器方案）运行态（`android-container/runtime`）：`XComponent` 视口、`FUSE_PASSTHROUGH`、`cgroup.freeze` 休眠冻结与音频/相机/输入法/应用桥接。 |
| [`device-parts/`](device-parts/) | 设置页硬件控制扩展（`control-center`，按 `capabilities.json` 驱动，含独立 `hap-signer`）与 GLES3 120Hz SDF [`bootanimation/`](device-parts/bootanimation/)。Recovery 位于 [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery)。 |

## 实测范围与遗留硬编码

目前真机仅在 Xiaomi 15S Pro（`dijun` / `XRING O1`）测过。`bootanimation/`、`hap-signer/`、`TPIDR_EL0` 跳板核心、`sidecar-runtime/` IPC 骨架和容器桥接框架按无板级依赖拆分，但尚未在其他 SoC 上验证。

部分源码仍保留 `dijun_*` 前缀或默认节点路径（如 `usb-udc-guard` 默认 UDC 名、`hybris-bridge` 的 Mali/G925 路径、`control-center` 的 `smart_chg` 节点）；板级 `.prop` 与厂商 TEE DRM 后端已拆分至 `PaeoniaOS-Devices/xiaomi-xring-o1-bsp`。

## 构建与自检

```bash
python3 scripts/check_hygiene.py
make -C device-parts/bootanimation/native-player test-cpu
```

## 相关仓库

- 总仓 [`PaeoniaOS/PaeoniaOS`](https://github.com/PaeoniaOS/PaeoniaOS) 与[文档](https://paeoniaos.com/zh/tools/core)（[`PaeoniaOS/docs`](https://github.com/PaeoniaOS/docs)）
- [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery)、[`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)、[`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)
- [`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

## 许可

- [Apache-2.0](LICENSE)。第三方声明见 [`NOTICE`](NOTICE) 与 [`CREDITS.zh-CN.md`](CREDITS.zh-CN.md)。
- 仅收源码与配置，不含闭源二进制；提交附 `git commit -s`（DCO 1.1）。非官方项目，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
