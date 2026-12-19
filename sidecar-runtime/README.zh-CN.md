[English](README.md) | **简体中文**

# sidecar-runtime

隔离态 Bionic 命名空间启动器（`dijun_sidecar_init.c`）、关键分区 `ro,norecovery` 只读挂载守卫（`dijun_sidecar_mounts.c`）、共享属性内存池（`dijun_prop_area.c`）以及类型化 Unix 套接字与 `DMA-BUF` IPC 协议头。

特定芯片的 Sidecar 音频与 DSP 服务端实现（如玄戒 O1 `xr_audio_backend.c`）独立存放在对应的 `PaeoniaOS-Devices/<厂商>-<芯片>-bsp` 仓库中。
