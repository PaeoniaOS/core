[English](ARCHITECTURE-LAYERS.md) | **简体中文**

# PaeoniaOS 一底两顶分层架构说明

`PaeoniaOS/core` 将双顶共享的通用南向基础设施与供体专属覆层、容器后端严格隔离，覆盖全部 `75` 项受控 BSP 子目录：

| 分层标签 | 计数 | 职责与耦合边界 |
| :--- | :---: | :--- |
| `southbound-oss` | `25` | 两顶共享的纯开源通用南向层，同时支撑纯开源 OpenHarmony（`ohos-oss`）与本地 BYOF 合成（`hmos-donor`）。 |
| `donor-hmos-overlay` | `34` | 仅限 HMOS 供体顶层的桥接或已排除私有工作台，`ohos-oss` 顶层零依赖。 |
| `container-legacy` | `14` | 近期原厂兼容安卓容器运行态与已排除的私有阶段/实验原型（含私有 Debian 原型 `containers` 与已归档旧目录 `archive`）。 |
| `container-oss` | `2` | `container-oss: 2 (paeonia-fusion & paeonia-linux incubating privately; pending Phase-2 split and dedicated public export review)`。 |

## `container-oss` 接口槽

状态：`container-oss: 2 (paeonia-fusion & paeonia-linux incubating privately; pending Phase-2 split and dedicated public export review)`。

远期开源容器后端通过 `container_backend: "waydroid-lepton-oss"` 接入统一的视口合成、直通存储（`FUSE_PASSTHROUGH`）与熄屏冻结（`cgroup.freeze`）边界，无需改动 `southbound-oss` 通用模块。
