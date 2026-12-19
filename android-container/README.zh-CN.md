[English](README.md) | **简体中文**

# android-container

安卓方案（安卓容器方案）运行态（`android-container/runtime`）：基于 `XComponent` 的视口合成、`FUSE_PASSTHROUGH` 直通存储、`cgroup.freeze` 熄屏冻结与跨容器 IPC 桥接。

各机型专属容器 `.prop` 配置与厂商 TEE DRM 后端存放在对应的 `PaeoniaOS-Devices/<厂商>-<芯片>-bsp` 仓库；遵循 `LEGAL.zh-CN.md`，官方分支不包含锁状态伪装或隐匿对抗模块。
