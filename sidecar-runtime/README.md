**English** | [简体中文](README.zh-CN.md)

# sidecar-runtime

Isolated Bionic namespace launcher (`dijun_sidecar_init.c`), critical partition `ro,norecovery` mount guard (`dijun_sidecar_mounts.c`), shared property arena (`dijun_prop_area.c`), and typed Unix-socket / `DMA-BUF` IPC protocol headers.

Silicon-specific Sidecar audio/DSP server implementations (such as XRING O1 `xr_audio_backend.c`) reside exclusively in their respective `PaeoniaOS-Devices/<vendor>-<soc>-bsp` repositories.
