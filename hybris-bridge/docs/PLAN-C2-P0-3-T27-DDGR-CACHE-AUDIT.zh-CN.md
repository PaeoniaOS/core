[English](PLAN-C2-P0-3-T27-DDGR-CACHE-AUDIT.md) | **简体中文**

# PlanC-2 (`P0-3 / T27`) DDGR 缓存加载失败与 `/data/*/shader_cache` SELinux 闭环审计

## 1. 背景与 `.130` 供体二进制实证（对比 `stock reference baseline`）

- **`stock reference baseline`（`reference SoC` / `vulkan.hvgr_v200.so`）**：`/chip_prod/etc/graphic/` 中不存在 6 枚 32B `ddgr_*` 占位文件，原厂为 `super_cache/` 下 37,432 个 `SUC$` 驱动原生二进制着色器块；`/data/` 下持久化缓存依赖 5 条精确 `file_contexts` 标签。
- **`.130 SP10` 供体 `libddgr.z.so`（直接扫描与 `llvm-objdump` 实证）**：
  - 全文件命中 `super_cache`: **0** 次，`SUC$`: **0** 次；
  - `PipelineManagerBase::GetSpirvCacheRuntimePath`（`0x3cc144`）返回 `/data/service/el0/render_service/`（`0x154bfa`）；
  - `PipelineManagerBase::GetSpirvCachePresetPath`（`0x3cc1c8`）返回 `/chip_prod/etc/graphic/`（`0x154c1c`）；
  - `SpirvCache::Init`（`0x3cc24c`）拼接 `ddgr_{k2h,h2s}_cache_<proc>`（`/proc/self/cmdline` 的 `basename`：`render_service`、`com.ohos.sceneboard`、`common`），经 `0x3cc850`/`0x3cc8c4` 先尝试 `runtimePath`，失败打印 `PersistentCache Load: Open file failed` 后回退 `presetPath`；
  - `PipelineManagerBase::GetPipelineCacheFileName`（`0x35cf90`）硬编码 `/data/service/el0/render_service/ShaderCache.ddgr`（`0x143fe7`）；
  - `PipelineManagerBase::LoadPipelineCache`（`0x35cc90`）以 `fopen(..., "rb")` 打开 `/data/service/el0/render_service/ShaderCache.ddgr`，**仅当 `fopen` 返回 `NULL`** 时打印 `PipelineManager::LoadPipelineCache Read file error in get pipeline cache`（`0x35cd28`）；文件存在且为 0 字节时，`ftell()==0`、`fread(0)==0` 通过并向 `vkCreatePipelineCache` 传入 `initialDataSize=0`（合法 Vulkan 1.3 空管线缓存，零伪造魔数）。
- **`b000019` 21 次失败与根因定界（如实记录证据）**：
  - `LoadPipelineCache` **不读取** `/chip_prod/etc/graphic/ddgr_*`；但在 `/chip_prod/etc/graphic/` 写入 6 枚 32B 空壳文件偏离原厂结构与 Stage 1E 禁造假红线，且不能解决运行态缺失；
  - `b000019` 报 `10` 次 `PersistentCache Load: Open file failed` + `11` 次 `LoadPipelineCache Read file error` 的直接原因是运行态 `/data/service/el0/render_service/ShaderCache.ddgr` 未就绪、叠加以下 3 处已实证的 SELinux / init / 沙箱缺陷：
    1. **`appspawn` 缺失 `data_service_el0_file:dir { getattr search }`**：`system_common.cil` 与 `b000019` `vendor_common.cil` 中 `appspawn` 仅有 `(allow appspawn data_service_el0_file (dir (mounton)))`，缺少 `getattr`/`search`，导致 `appdata-sandbox.json` 对 `com.ohos.sceneboard` 的 `rdonly` bind-mount 在 `Enforcing=1` 下被拒并因 `check-action-status="false"` 静默跳过；
    2. **`init.dijun.ddgr_cache.cfg` 在 `u:r:chipset_init:s0` 下执行越域递归 `restorecon`**：`system_common.cil` 实证 `chipset_init` 对 `data_service_el0_file:file` 只有 `relabelfrom` 缺少 `relabelto`，对 `data_local_shadercache`/`data_app_el1_shadercache`/`data_service_el1_shadercache` 零权限；
    3. **32B 假空头预设逻辑残留**：`dijun_ddgr_cache_seed.c --preset` 与 `appdata_sandbox_ddgr_patch.py --gen-presets` 仍可产出 32B 占位文件，且 `appdata-sandbox.json` 多余挂载 `/chip_prod/etc/graphic`。

## 2. 5 条 `/data/*/shader_cache` `file_contexts` 核对结果

`.130` 供体 `system_file_contexts:434-438` 与 `vendor_file_contexts:17-21` **已逐字包含全部 5 条**与 `stock reference baseline` 一致的精确上下文：

| 路径正则 | SELinux 标签 | 供体位置 |
| :--- | :--- | :--- |
| `/data/local/shader_cache(/.*)?` | `u:object_r:data_local_shadercache:s0` | `system_file_contexts:434` / `vendor_file_contexts:17` |
| `/data/app/el1/public/shader_cache(/.*)?` | `u:object_r:data_app_el1_shadercache:s0` | `system_file_contexts:435` / `vendor_file_contexts:18` |
| `/data/app/el1/[0-9]+/shader_cache(/.*)?` | `u:object_r:data_app_el1_shadercache:s0` | `system_file_contexts:436` / `vendor_file_contexts:19` |
| `/data/app/el1/[0-9]+/system_optimize/.+/shader_cache(/.*)?` | `u:object_r:data_app_el1_shadercache:s0` | `system_file_contexts:437` / `vendor_file_contexts:20` |
| `/data/service/el1/public/shader_cache(/.*)?` | `u:object_r:data_service_el1_shadercache:s0` | `system_file_contexts:438` / `vendor_file_contexts:21` |

## 3. 本次修复范围（严格限定 `bsp/mali-hybris-loader/`）

1. **`ddgr-cache/dijun_ddgr_cache_seed.c`**：不再创建任何 32B `ddgr_{k2h,h2s}_cache_*` 占位文件；`--preset` Fail-Closed 返回退出码 `2`；自动安全清理历史遗留 32B `count==0` 精确空壳占位（绝不碰 `count > 0` 真实缓存、非 DDGR 32B 文件与符号链接）；仅幂等创建 0 字节合法 `ShaderCache.ddgr`（`0644`，`dirfd + O_NOFOLLOW + O_CREAT|O_EXCL + fsync + renameat2(RENAME_NOREPLACE)`）；`--verify` 校验 `ShaderCache.ddgr` 存在且拒绝残留 32B 空壳。
2. **`ddgr-cache/init.dijun.ddgr_cache.cfg`**：移除 `chipset_init` 域下缺 `file:relabelto` 的 `restorecon /data/service/el0/render_service`，保留 `mkdir/chown/chmod 0711 graphics graphics` 与非特权 `dijun_ddgr_cache_seed` 启动。
3. **`ddgr-cache/appdata_sandbox_ddgr_patch.py`**：禁用 `--gen-presets`（exit 2）；新增安全清理 `--prune-presets`；移除 `/chip_prod/etc/graphic` 冗余 bind-mount（并自动剔除历史残留项）；保留 `/data/service/el0/render_service` 的 `["bind", "rec", "rdonly"]`。
4. **`selinux/selinux_delta_r8r10_ddgr_cache.cil`**：补齐最小权限 `(allow appspawn_40 data_service_el0_file_40 (dir (getattr mounton search)))`（严格对齐原厂 `appspawn` 对 3 类 `shadercache` 目录的权限）；移除 `dijun_ddgr_seed` 不再需要的 `chip_prod_file_40` 读权限。
5. **`tests/test_r8_r10_ddgr_cache.py`**：扩展 3 模负向防回归单测、ARM64 工具链自动探测（经显式 `--export-bin` 导出至 `~/.cache/paeonia-tmp/plan-c2-ddgr-cache/out/` 或 `$DIJUN_DDGR_OUT_DIR`）、5 条 `shader_cache` `file_contexts` 校验、`secilc35 -O -v` 严格无 `-N` `neverallow`/`neverallowx` 零增量校验与 `avtab_query` Fail-Closed 门禁。

## 4. 跨目录待同步事项与坦诚边界说明

以下事项超出 `bsp/mali-hybris-loader/` 目录边界，不在本次提交中越界修改：
1. **在 `u:r:init:s0` 域补齐 4 条 `restorecon`**（`system:/system/etc/init/graphic.cfg` 仅执行了 `restorecon /data/app/el1/public/shader_cache`）：建议在 `vendor:/etc/init.O1_asic.cfg` 的 `post-fs-data` 或 `system:/system/etc/init/graphic.cfg` 中确保执行：
   - `restorecon /data/service/el0/render_service`
   - `restorecon /data/local/shader_cache`
   - `restorecon /data/app/el1/public/shader_cache`（已有）
   - `restorecon /data/service/el1/public/shader_cache`
2. **打包脚本同步（`b000021+`）**：移除 `step3_pack_r8_r10_super.py` 中向 `chip_prod` 写入 6 枚 32B `ddgr_*` 假占位的 `cp_add`，更新冷门禁 `verify_r8_r10_cold_gates.py` 断言 `etc/graphic/ddgr_* == 0` 并打包新版 `dijun_ddgr_cache_seed`、`init.dijun.ddgr_cache.cfg`、`selinux_delta_r8r10_ddgr_cache.cil` 与新版 `appdata-sandbox.patched.json`。
3. **诚实预期说明**：彻底清除 32B `ddgr_*` 假空壳后，首次冷启在 `SpirvCache::SaveIfNeeded`（默认 30 分钟周期）首次写出真实缓存前，仍可能打印冷启 `PersistentCache Load: Open file failed`（属无历史真实缓存的真实状态，不再伪造 32B 空头掩盖）；`LoadPipelineCache Read file error` 则由 0 字节合法 `ShaderCache.ddgr` 与 `appspawn` 沙箱权限打通解决。`sceneboard_hap_40` 对 `data_service_el0_file_40` 继续保持严格只读，避免越权写共享目录。
