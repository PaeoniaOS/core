[English](README.md) | **简体中文**

# PaeoniaOS 原生 120Hz OLED 实时着色器开机动画（`paeonia-bootanim`）

全分辨率自适应的开源 OpenGL ES 3.0 方案 C 实时牡丹绽放与 SDF 着色器开机动画，支持高刷 OLED 屏（如 `1440x3200 @ 120Hz`、`1080x2400 @ 120Hz`、平板及折叠屏）。

## 目录结构

| 目录 | 职责说明 |
| :--- | :--- |
| `native-player/` | 纯 C11（仅依赖 `libc.so`）原生 GLES 3.0 方案 C 引擎（`paeonia-bootanim`）、143 帧矢量牡丹绽放关键帧、三通道牡丹 SDF（`#D62846` / `#F38FA3` / `#23644C`）、SIL OFL 1.1 字标 SDF 重烘焙工具（`tools/gen_wordmark_sdf.py`）、可选 1:1 `UOB1` 播放器与宿主机单测/GPU 离屏校验套件。 |
| `web-studio/` | 100% 离线可运行的 120Hz 纯平牡丹 SVG/HTML5 实时预览工坊（`paeonia-bootanim-studio.html`，零外部 CDN、零内置商业字体轮廓、零渐变）。 |

## 字体与开源合规边界

本仓库**绝不提交**任何 `.ttf`/`.otf` 字体原文件或非 OFL 预计算商业字形 SDF 头文件：
- 公开版 `src/paeonia_assets_data.h` 保留纯几何三通道牡丹 SDF，并使用 SIL OFL 1.1 开源字体 `Noto Sans Medium` 可复现重烘焙字标 SDF 图集；
- 开发者可使用本机任意开源字体通过如下命令重新生成：

```bash
python3 -B native-player/tools/gen_wordmark_sdf.py --font /path/to/NotoSans-Medium.ttf --out native-player/src/paeonia_assets_data.h
```

## 宿主机快速编译自测

```bash
make -C native-player test-cpu
# 若宿主机具备 EGL + GLES3 驱动环境：
make -C native-player test-gpu
```
