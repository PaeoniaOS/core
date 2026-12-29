**English** | [简体中文](README.zh-CN.md)

# PaeoniaOS Native 120Hz OLED Bootanimation (`paeonia-bootanim`)

Resolution-independent open-source OpenGL ES 3.0 Option-C real-time peony bloom & SDF bootanimation engineered for high-refresh-rate OLED OpenHarmony devices (`1440x3200 @ 120Hz`, `1080x2400 @ 120Hz`, tablets, foldables, and desktop monitors).

## Layout

| Path | Role |
| :--- | :--- |
| `native-player/` | Pure C11 (`DT_NEEDED = [libc.so]` only) OpenGL ES 3.0 Option-C engine (`paeonia-bootanim`), 143-frame vector bloom keyframes, 3-channel peony SDF (`#D62846` / `#F38FA3` / `#23644C`), SIL OFL 1.1 wordmark SDF rebake tool (`tools/gen_wordmark_sdf.py`), optional 1:1 `UOB1` player, and host unit/GPU verification suites. |
| `web-studio/` | Offline-capable 120Hz flat peony SVG/HTML5 interactive preview studio (`paeonia-bootanim-studio.html`, zero external CDN, zero bundled proprietary fonts, zero gradients) for real-time bloom and wordmark preview in any modern browser. |

## Typography & Font Compliance Boundary

Zero font binaries (`.ttf`/`.otf`) or non-OFL precomputed glyph SDF headers are stored in Git.
- Public `src/paeonia_assets_data.h` preserves the pure-geometry 3-channel peony SDF and ships its wordmark SDF atlas rebaked reproducibly from SIL OFL 1.1 `Noto Sans Medium`.
- To regenerate from any locally installed open-source font:

```bash
# Set FONT_PATH to your local NotoSans-Medium.ttf
python3 -B native-player/tools/gen_wordmark_sdf.py --font "$FONT_PATH" --out native-player/src/paeonia_assets_data.h
```

## Quick Host Build & Self-Test

```bash
make -C native-player test-cpu
# Optional: requires host EGL + GLES3 libraries AND external UOB1 packs (ring + star, not bundled in this public repo):
make -C native-player test-gpu
```
