[English](README.md) | **简体中文**

# PaeoniaOS/core

[![CI 状态](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml/badge.svg)](https://github.com/PaeoniaOS/core/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/PaeoniaOS/core?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/PaeoniaOS/core/releases) [![开源许可证：Apache-2.0](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0-23644C)](LICENSE) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.github.io/docs/zh/tools/core)

**PaeoniaOS 面向 HarmonyOS 与 OpenHarmony 的核心运行态框架、`TPIDR_EL0` 双 TLS GPU 跳板、Sidecar 隔离加载器、安卓方案（安卓容器方案）引擎与系统配套组件**

> **官方文档专题**：[Core 核心运行态文档：PaeoniaOS 文档站](https://paeoniaos.github.io/docs/zh/tools/core)  
> **项目定位与合规说明**：**把鸿蒙带到更多设备。** PaeoniaOS **并非独立操作系统**，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的开源项目（提供硬件适配层、内核校验、图形恢复与测试工具）。当前处于早期迭代阶段，公开仓库不托管闭源固件或商业预编译镜像；完整合规与非官方关联说明见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。

---

## 1. 核心子目录

将以下五个关联紧密的核心运行态子系统放在同一 `Apache-2.0` 仓库中，便于同步维护 IPC 协议与系统接口：

| 子目录 | 核心职责 |
| :--- | :--- |
| [`early-bringup/`](early-bringup/) | 模块化第一阶段 PID1 路由（`stage1-init`）、`misc+0x1000` 早期持久化日志与 ConfigFS `USB ACM` / `hdc` 控制器守卫（`usb-udc-guard`）。 |
| [`sidecar-runtime/`](sidecar-runtime/) | 最小化 Android Bionic 隔离命名空间加载器、关键基带与校准分区 `ro,norecovery` 只读挂载守卫、共享属性区与通用 IPC 协议头（芯片专属音频/DSP 桥位于对应芯片 BSP 仓）。 |
| [`hybris-bridge/`](hybris-bridge/) | ARM64 静态 `bti c` `TPIDR_EL0` 双 TLS 进程内零拷贝 GPU 跳板（`.data.rel.ro`，零 `TEXTREL`）、Musl<->Bionic ABI 垫片、WSI 桥接与开源 Mesa `PanVK`/`Turnip` 自动回退路由器。 |
| [`android-container/`](android-container/) | 安卓方案（安卓容器方案）运行态引擎（`android-container/runtime`）：`XComponent` 视口合成、`FUSE_PASSTHROUGH` 零拷贝存储、`cgroup.freeze` 熄屏冻结，以及音频/相机/输入法/应用安装桥接服务。 |
| [`device-parts/`](device-parts/) | 设置页硬件控制扩展（`control-center`，按 `capabilities.json` 动态渲染并内置独立 `hap-signer`）以及原生 120Hz GLES3 实时 SDF 着色器开机动画 [`bootanimation/`](device-parts/bootanimation/)。图形化恢复模式与 `fastbootd` 已独立维护在 [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery)。 |

---

## 2. 实测范围与通用化现状

`PaeoniaOS/core` 按跨平台运行态边界组织架构，当前真机实测覆盖 **Xiaomi 15S Pro（`dijun` / 小米玄戒 `XRING O1`）**：

- **按跨设备设计的模块（尚未在其他机型实测）**：`device-parts/bootanimation/`、`hap-signer/`、`hybris-bridge/` 的 ARM64 `TPIDR_EL0` 跳板与 Bionic 加载核心、`sidecar-runtime/` 命名空间与 IPC 骨架，以及安卓方案（安卓容器方案）视口与宿主机桥接框架。欢迎持有其他芯片设备的开发者反馈实测结果并提交 PR。
- **仍带 `XRING O1` / `dijun` 默认参考路径的部分**：少量源码仍沿用 `dijun_*` 符号前缀或参考节点路径（如 `usb-udc-guard` 默认 UDC 名称、`hybris-bridge` 的 Arm Mali/G925 路径与 `control-center` 的 `smart_chg` 节点）；板级安卓方案（安卓容器方案）`.prop` 与厂商 TEE DRM 后端已拆分至 `PaeoniaOS-Devices/xiaomi-xring-o1-bsp`。其余默认值暂保留以与已测基线对齐，后续随新设备接入逐步参数化。

---

## 3. 快速上手（本地自检）

```bash
make -C device-parts/bootanimation/native-player test-cpu
```

---

## 4. 相关仓库

- **官方文档站点**：[Core 核心运行态专题](https://paeoniaos.github.io/docs/zh/tools/core)（[`PaeoniaOS/docs`](https://github.com/PaeoniaOS/docs)）
- **恢复核心与构建工具**：[`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery) 与 [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder)
- **参考芯片对接**：[`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp) 与 [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices)

---

## 5. 开源许可证与合规

- 采用 [Apache License, Version 2.0](LICENSE) 开源发布，第三方声明与上游致谢见 [`NOTICE`](NOTICE) 与 [`CREDITS.zh-CN.md`](CREDITS.zh-CN.md)。
- **开源合规与贡献**：仅接收纯文本源码与配置（不含任何闭源固件或编译二进制），提交须附带 DCO 1.1 签名（`git commit -s`），提交 PR 前可运行 `python3 scripts/check_hygiene.py` 自检，详见 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md) 与 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md)。
- **项目定位与非官方声明**：PaeoniaOS 并非独立操作系统，而是将 HarmonyOS 与 OpenHarmony 移植到非原生硬件的独立开源项目，与各芯片及终端厂商无隶属或背书关系，文中品牌名称仅用于硬件兼容说明。
