**English** | [简体中文](ARCHITECTURE-LAYERS.zh-CN.md)

# PaeoniaOS One-Base-Two-Tops Layer Taxonomy

`PaeoniaOS/core` separates shared southbound infrastructure from top-layer OS overlays and container backends across all `75` accounted BSP subdirectories:

| Layer Tag | Count | Role & Coupling Boundary |
| :--- | :---: | :--- |
| `southbound-oss` | `25` | Shared open-source southbound layer reusable by both pure open-source OpenHarmony (`ohos-oss`) and local BYOF synthesis (`hmos-donor`). |
| `donor-hmos-overlay` | `34` | HMOS donor-only integration bridges or excluded private donor workbenches; never required by `ohos-oss`. |
| `container-legacy` | `14` | Phase-1 donor-compatible Android container runtime and excluded staging/experimental prototypes (including private Debian prototype `containers` and archived legacy staging `archive`). |
| `container-oss` | `2` | `container-oss: 2 (paeonia-fusion & paeonia-linux incubating privately; pending Phase-2 split and dedicated public export review)`. |

## `container-oss` Interface Slot

Status: `container-oss: 2 (paeonia-fusion & paeonia-linux incubating privately; pending Phase-2 split and dedicated public export review)`.

Future open-source container adapters implement the same viewport/storage/freeze boundary (`XComponent` or DRM/Wayland surface handoff, `FUSE_PASSTHROUGH`, `cgroup.freeze`) behind `container_backend: "waydroid-lepton-oss"` without touching `southbound-oss` modules.
