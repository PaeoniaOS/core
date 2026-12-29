[English](R8-r10-STAGE1E-GFX-VPU-AUDIT.md) | **简体中文**

# R8-r10 Stage 1E (`R10-P0-4`) 图形与 VPU 离线取证、修复与验收总报告

基线版本: `xiaomi-dijun-bsp` `cc4b394` (`R8-r9` `b000018`)
实机日志依据: `local-build/live-verify-r8-r9-b000018-20261218/` (`03_hilog_persisted.txt` 46.71 MB / 320,186 行, `03_hilog_ring.txt`, `05_hidumper_rs.txt`, `11_deep_triage.txt`, `12_issue_by_issue_evidence.txt`)
核心路线纪律: 坚守标准 Vulkan 1.3 + VMA + Mali GPU `GEMESABlur`, 严禁伪造 HPS 硬件, 严禁对 B/C/D 类华为私有扩展返回假非空指针, 严禁盲改闭源二进制。

---

## 一、DDGR 26 次持久化缓存失败定界与完整闭环

### 1.1 实机日志与供体库反汇编精确定界
在 `R8-r9` `03_hilog_persisted.txt` 中共观测到 **26 次** DDGR 缓存加载失败, 可精确分为两类:
1. **16 次 `PersistentCache Load: Open file failed`**:
   - 位于 `libddgr.z.so` `DDGR::SpirvCache::Init` (`0x3cc24c`), 顺序尝试读写路径 `/data/service/el0/render_service/ddgr_{k2h,h2s}_cache_<proc>`, 失败后回退只读预置路径 `/chip_prod/etc/graphic/ddgr_{k2h,h2s}_cache_<proc>`。
   - 涉及 3 个进程: `render_service`、`com.ohos.sceneboard` 与其扩展进程 `common` (`com.ohos.sceneboard:common` 在 `/proc/self/cmdline` 中名为 `common`)。
   - `SpirvCache::SaveIfNeeded` 保存周期为 `1,800,000 ms` (30 分钟), 新刷或格机首次开机无预置文件时必然在首轮初始化报 Open failed; 同时 `com.ohos.sceneboard` 缺少 `/data/service/el0/render_service` 与 `/chip_prod/etc/graphic` 的沙箱只读绑定挂载及 `sceneboard_hap -> data_service_el0_file` 只读 SELinux 权限。
   - 反汇编 `LoadAndVerifyHeader` (`0x5ca84c`)、`LoadFromFile` (`0x3cca94..0x3cccf4`) 与 `Hash64State` (`0x4674bc..0x4674ec`) 实证合法 32 字节小端空头结构 `{ uint64_t magic, item_count, version, checksum }` 及 64 位按字 FNV-1a 校验公式 (`basis=0xcbf29ce484222325`, `prime=0x100000001b3`, 依次异或并乘 `item_count`、`version`):
     - `k2h`: `magic=0x5348324b52474444` (`"DDGRK2HS"`), `item_count=0`, `version=0x0006545a564a9559`, `checksum=0x554d97c3efaba9b2`。
     - `h2s`: `magic=0x5353324852474444` (`"DDGRH2SS"`), `item_count=0`, `version=5`, `checksum=0x08328307b4eb676e`。
2. **10 次 `PipelineManager::LoadPipelineCache Read file error in get pipeline cache`**:
   - 位于 `libddgr.z.so` `PipelineManagerBase::LoadPipelineCache` (`0x35cc90`), 硬编码 `fopen("/data/service/el0/render_service/ShaderCache.ddgr", "rb")`。
   - 当 0 字节 `ShaderCache.ddgr` 存在时, DDGR 打开成功并传入 `initialDataSize=0` 给 `vkCreatePipelineCache`, 按 Vulkan 1.3 规范返回合法空管线缓存 (零伪造 blob)。

### 1.2 落地修复件与安全约束
- `bsp/mali-hybris-loader/ddgr-cache/dijun_ddgr_cache_seed.c`: 原生 C11 非特权幂等播种器 (`uid=graphics, gid=graphics`, 零 `sh_exec`, 零 `fchmod`/`chmod`/`chown`, 零 `link`/`linkat`, 全程 `dirfd` + `O_NOFOLLOW` + `O_CREAT|O_EXCL` + `renameat2(RENAME_NOREPLACE)` / `renameat` 防符号链接穿越; 绝不覆盖已有有效非空缓存, 自动修复空/截断的 `k2h`/`h2s` 头)。
- `bsp/mali-hybris-loader/ddgr-cache/init.dijun.ddgr_cache.cfg`: `post-fs-data` 阶段 `mkdir /data/service/el0/render_service 0711 graphics graphics` + `restorecon` + `oneshot` 拉起 `/vendor/bin/dijun_ddgr_cache_seed` (`secon: u:r:dijun_ddgr_seed:s0`)。
- `bsp/mali-hybris-loader/ddgr-cache/appdata_sandbox_ddgr_patch.py`: 构包阶段生成 `/chip_prod/etc/graphic/` 下 6 份 32B 只读预置文件, 并幂等修补 `appdata-sandbox.json`, 仅为 `com.ohos.sceneboard` 增加 `/data/service/el0/render_service` 与 `/chip_prod/etc/graphic` 的只读 bind-mount (`check-action-status="false"`)。
- `bsp/mali-hybris-loader/selinux/selinux_delta_r8r10_ddgr_cache.cil`: 最小权限独立域 `dijun_ddgr_seed` (不并入宽泛 `domain` 以零触碰公有 transition neverallow, 零 capability, 零 `sh_exec`, 零 `data_file` 写) + `sceneboard_hap_40` 对 `data_service_el0_file_40` 最小只读授权 (`getattr/search/open/read/map`)。
- 配套离线门禁 `bsp/mali-hybris-loader/tests/test_r8_r10_ddgr_cache.py`: 验证 3 模宿主机单测, ARM64 `R1 == R2` (`9,624 B`, `DT_NEEDED=['libc.so']`, BTI+PAC, 零 `link`/`linkat` 等禁用符号), `secilc35` 严格 NO-N (`retail` 与 `dev` 均 `delta_na=0, delta_nx=0, delta_allow_hits=0, hdr_eq=True, full_eq=True`), `R1 == R2` 策略编译及 `14/14 POS + 9/9 NEG` `avtab_query` 全绿 (`file:link` 显式 `DENY`)。

---

## 二、`20,943` 次 `IsHpsEffectEnabled is false` 真实开销与降噪决策

### 2.1 `R8-r9` 实机日志量化统计
- 数据源: `03_hilog_persisted.txt` (46.71 MB, 320,186 行, 持续 513 秒) + `03_hilog_ring.txt` (+414 行)。
- 命中总数: **20,943 行** (2,638,818 B), 占全量日志 **6.54% 行数 / 5.65% 字节**。
- 进程与线程分布: **100% 来自 `pid=2379` `render_service`** (`E C01406/OHOS::GE`): `tid=2958` 20,719 次 (98.93%), `tid=3914` 123 次, `tid=3913` 60 次, `tid=3912` 41 次。
- 时间窗口 (`12:11:10 .. 12:18:54`, 238 活跃秒 / 513 总秒):
  - 全程均值: **40.8 次/秒**; 活跃窗口均值: **88.0 次/秒**。
  - 活跃秒分位数: **p50 = 52/s**, **p90 = 213/s**, **p95 = 334/s**, **p99 = 442/s**, **1s 峰值 = 513/s** (`12:11:15`)。
- 客观 CPU 占用估算 (按 OHOS `HiLogPrint` -> `/dev/unix/socket/hilogInput` `sendto` + `hilogd` 接收单条 `10-25 us` CPU 成本计):
  - 全程平均: **0.04% - 0.10% 单核** (在 10 核 XRING O1 上 **< 0.01% 整机 CPU**)。
  - 1 秒峰值 (513/s): **0.51% - 1.28% 单核** (在 120Hz 8.33 ms 帧预算中占比 **<= 1.2%**)。

### 2.2 `libhilog_inner.so` 反汇编实证与架构决策
对 `libhilog_inner.so` (`HiLogIsLoggableInner @0x1ee80..0x1f360` 及 `CoreFlowCtrlStateMachine @0x422dc..0x424d4`) 反汇编证实:
1. Tag 级过滤参数 (`hilog.loggable.tag.<tag>` / `persist.sys.hilog.loggable.tag.<tag>`) **仅在** `const.security.developermode.state == "true"` 且 (`hilog.debug.on == true` 或 `persist.sys.hilog.debug.on == true`) 时生效; 在当前量产/默认 `hilog.para` (`hilog.debug.on=false`, `persist.sys.hilog.debug.on=false`) 下, Tag 过滤在快路径中被直接跳过。
2. 若强行开启 `hilog.debug.on=true`, 会全局放开全系统 DEBUG 级日志风暴 (直接违背既有 M4-r8 降噪成果); 若将整域 `C01406` 阈值抬升至 `FATAL` 或启用域级流控, 会一并吞掉 25+ 进程共享域下 `OHOS::RS` / `skia` 的关键图形错误日志。
3. **结论与护栏**: 保持 `hilog.para` 零改动, 严禁伪造 HPS 返回 `true`, 严禁二改闭源 `libgraphics_effect.z.so`。以量化证据确认该日志属低开销良性提示 (< 0.10% 单核均值); 设定后续升级复审阈值: 仅当连续压测出现单核占比 `> 5%` 或 `hilogd` 丢包率 `> 20%` 时才重新评估无损降噪路径。

---

## 三、41 个 `vk*HUAWEI` 与 `vkGetPerFrameLoad` (共 42 项) 完整二进制分类表及泄漏核查

### 3.1 `libddgr.z.so::HisiInterface` (基址 `0x716178`, 45 槽) 全量审计表
除去 3 项标准/OHOS 接口 (`+0x000 vkGetDeviceProcAddr`, `+0x068 vkGetBufferDeviceAddress`, `+0x098 vkGetMemoryNativeBufferOHOS`), 其余 **42 项** (`41` 个 `vk*HUAWEI` + `1` 个 `vkGetPerFrameLoad`) 全量核查结果如下 (另计 ICD 既有 `vkSetFrontWindowStatusHUAWEI`, 白名单总计 4 项 A 类, 其余 39 项严格 Fail-Closed 返回 `NULL`):

| # | 偏移 | 加载函数 |
| :--- | :--- | :--- |
| 0 | (外部) | render_service` 窗口状态通知 |
| 1 | `+0x008` | `HisiInterface::Init` |
| 2 | `+0x010` | `HisiInterface::Init` |
| 3 | `+0x018` | `HisiInterface::Init` |
| 4 | `+0x020` | `HisiInterface::Init` |
| 5 | `+0x028` | `HisiInterface::Init` |
| 6 | `+0x030` | `HisiInterface::Init` |
| 7 | `+0x038` | `HisiInterface::Init` |
| 8 | `+0x040` | `HisiInterface::Init` |
| 9 | `+0x048` | `HisiInterface::Init` |
| 10 | `+0x050` | `HisiInterface::Init` |
| 11 | `+0x058` | `HisiInterface::Init` |
| 12 | `+0x060` | `HisiInterface::Init` |
| 13 | `+0x070` | `HisiInterface::Init` |
| 14 | `+0x078` | `HisiInterface::Init` |
| 15 | `+0x080` | `HisiInterface::Init` |
| 16 | `+0x088` | `HisiInterface::Init` |
| 17 | `+0x090` | `HisiInterface::Init` |
| 18 | `+0x0a0` | `HisiInterface::Init` |
| 19 | `+0x0a8` | `HisiInterface::Init` |
| 20 | `+0x0b0` | `HisiInterface::Init` |
| 21 | `+0x0b8` | `HisiInterface::Init` |
| 22 | `+0x0e8` | `HisiInterface::Init` |
| 23 | `+0x0f0` | `HisiInterface::Init` |
| 24 | `+0x0f8` | `InitMaleoonAPI` |
| 25 | `+0x100` | `InitMaleoonAPI` |
| 26 | `+0x108` | `InitMaleoonAPI` |
| 27 | `+0x110` | `InitMaleoonAPI` |
| 28 | `+0x118` | `InitMaleoonAPI` |
| 29 | `+0x120` | `InitMaleoonAPI` |
| 30 | `+0x128` | `InitMaleoonAPI` |
| 31 | `+0x130` | `InitMaleoonAPI` |
| 32 | `+0x138` | `InitMaleoonAPI` |
| 33 | `+0x140` | `InitResourceHeapAPI` |
| 34 | `+0x148` | `InitResourceHeapAPI` |
| 35 | `+0x150` | `InitResourceHeapAPI` |
| 36 | `+0x158` | `InitResourceHeapAPI` |
| 37 | `+0x160` | `InitResourceHeapAPI` |
| 38 | `+0x168` | `InitResourceHeapAPI` |
| 39 | `+0x170` | `InitResourceHeapAPI` |
| 40 | `+0x178` | `InitResourceHeapAPI` |
| 41 | `+0x180` | `InitResourceHeapAPI` |
| 42 | `+0x188` | `InitResourceHeapAPI` |

**Table Notes**

- 0 (符号名: `vkSetFrontWindowStatusHUAWEI`; 加载函数: `render_service` 窗口状态通知; 分类: **A 类**; ICD 裁决: **白名单 (既有)**; 证据与原因: 无状态前后台提示, `return VK_SUCCESS`)
- 1 (符号名: `vkSetMemoryPoolSizeHUAWEI`; 分类: **A 类**; ICD 裁决: **白名单 (新增)**; 证据与原因: `void (VkDevice, uint32_t)`, 纯内存池配额提示无状态无返回)
- 2 (符号名: `vkCreateGraphicsPipelineTableHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 私有管线表对象创建, 有句柄生命周期)
- 3 (符号名: `vkUpdateGraphicsPipelineTableHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 依赖私有管线表句柄)
- 4 (符号名: `vkDestroyGraphicsPipelineTableHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 私有管线表句柄销毁)
- 5 (符号名: `vkCreateDescriptorSetTableHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 私有描述符集表对象创建)
- 6 (符号名: `vkUpdateDescriptorSetTableHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 依赖私有描述符集表句柄)
- 7 (符号名: `vkDestroyDescriptorSetTableHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 私有描述符集表句柄销毁)
- 8 (符号名: `vkCreateRenderNodeTreeHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 私有渲染节点树硬件卸载)
- 9 (符号名: `vkDestroyRenderNodeTreeHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 私有渲染节点树销毁)
- 10 (符号名: `vkMapRenderNodesHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 依赖私有渲染节点内存映射)
- 11 (符号名: `vkUnmapRenderNodesHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 依赖私有渲染节点解除映射)
- 12 (符号名: `vkCmdRenderTreesHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 私有命令缓冲树绘制)
- 13 (符号名: `vkCmdDrawBlurImageHUAWEI`; 分类: D 类 (HPS); ICD 裁决: 保持 `NULL`; 证据与原因: HPS 硬件模糊绘制, 严禁伪造, 走 Mali `GEMESABlur`)
- 14 (符号名: `vkGetBlurImageSizeHUAWEI`; 分类: D 类 (HPS); ICD 裁决: 保持 `NULL`; 证据与原因: HPS 模糊缓冲尺寸查询, 严禁伪造)
- 15 (符号名: `vkCreateSamplerMultiplaneConversionHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 私有 YUV 多平面采样转换对象)
- 16 (符号名: `vkDestroySamplerMultiplaneConversionHUAWEI`; 分类: C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 私有 YUV 多平面采样转换销毁)
- 17 (符号名: `vkGetPerFrameLoad`; 分类: B 类; ICD 裁决: 保持 `NULL`; 证据与原因: 每帧硬件负载遥测, 不可造假数值)
- 18 (符号名: `vkCmdSetOpaqueRegionHUAWEI`; 分类: **A 类**; ICD 裁决: **白名单 (新增)**; 证据与原因: `void (VkCommandBuffer, uint32_t, const void *)`, 纯不透明区域遮挡提示 (`DDGRConfig::gEnableOpaqueRegion` 默认 0))
- 19 (符号名: `vkCmdDrawImageEffectHUAWEI`; 分类: D 类 (HPS); ICD 裁决: 保持 `NULL`; 证据与原因: HPS 硬件特效绘制, 严禁伪造)
- 20 (符号名: `vkGetDeviceFaultStatusHUAWEI`; 分类: **A 类**; ICD 裁决: **白名单 (新增)**; 证据与原因: 反汇编 `0x1b4188`/`0x24f8a4`/`0x267158` 实证 24B 结构体, `uint8_t isFault @ +0x10`; 校验非空指针后置 0 返回 `VK_SUCCESS`, 真实故障仍经 Mali `VK_ERROR_DEVICE_LOST` 上报)
- 21 (符号名: `vkQueryHpsEffectTypeHUAWEI`; 分类: D 类 (HPS); ICD 裁决: 保持 `NULL`; 证据与原因: HPS 能力探测入口, 必须返回 `NULL` 防止误入 HPS)
- 22 (符号名: `vkCmdBeginTaskHUAWEI`; 分类: B/C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 绑定缺失的 `vkGetDeviceFaultInfoEXT` DFX 任务追踪)
- 23 (符号名: `vkCmdEndTaskHUAWEI`; 分类: B/C 类; ICD 裁决: 保持 `NULL`; 证据与原因: 同上配对任务结束命令)
- 24 (符号名: `vkCreateObjectGroupHUAWEI`; 分类: D 类; ICD 裁决: 保持 `NULL`; 证据与原因: Maleoon DataGraph 对象组)
- 25 (符号名: `vkDestroyObjectGroupHUAWEI`; 分类: D 类; ICD 裁决: 保持 `NULL`; 证据与原因: Maleoon DataGraph 对象组销毁)
- 26 (符号名: `vkCreateDataGraphHUAWEI`; 分类: D 类; ICD 裁决: 保持 `NULL`; 证据与原因: Maleoon DataGraph 创建)
- 27 (符号名: `vkDestroyDataGraphHUAWEI`; 分类: D 类; ICD 裁决: 保持 `NULL`; 证据与原因: Maleoon DataGraph 销毁)
- 28 (符号名: `vkCmdDispatchDataGraphHUAWEI`; 分类: D 类; ICD 裁决: 保持 `NULL`; 证据与原因: Maleoon DataGraph 调度)
- 29 (符号名: `vkUpdateObjectGroupHUAWEI`; 分类: D 类; ICD 裁决: 保持 `NULL`; 证据与原因: Maleoon 对象组更新)
- 30 (符号名: `vkCmdDispatchDataGraph2HUAWEI`; 分类: D 类; ICD 裁决: 保持 `NULL`; 证据与原因: Maleoon DataGraph v2 调度)
- 31 (符号名: `vkCreateClearObjectGroupHUAWEI`; 分类: D 类; ICD 裁决: 保持 `NULL`; 证据与原因: Maleoon Clear 对象组)
- 32 (符号名: `vkCreateHpsObjectGroupHUAWEI`; 分类: D 类 (HPS); ICD 裁决: 保持 `NULL`; 证据与原因: Maleoon HPS 对象组)
- 33 (符号名: `vkCreateResourceHeapHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 私有资源堆, 必须保持 `NULL` 以走标准 VMA)
- 34 (符号名: `vkDestroyResourceHeapHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 私有资源堆销毁)
- 35 (符号名: `vkCreateImageFromHeapHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 堆图像分配)
- 36 (符号名: `vkCreateBufferFromHeapHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 堆缓冲分配)
- 37 (符号名: `vkMapBufferHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 堆缓冲映射)
- 38 (符号名: `vkUnMapBufferHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 堆缓冲解映射)
- 39 (符号名: `vkFlushMappedBufferHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 堆缓冲刷新)
- 40 (符号名: `vkInvalidateMappedBufferHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 堆缓冲失效)
- 41 (符号名: `vkDefragmentResourceHeapHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 堆整理)
- 42 (符号名: `vkResizeImageHUAWEI`; 分类: C/D 类; ICD 裁决: 保持 `NULL`; 证据与原因: VQMA 图像原位改尺寸 (`TryReuseImage` 仅在其非空时调用))

### 3.2 `TryReuseImage` 452 次与 `mali-hybris-loader` 真实泄漏核查与修复
- `TryReuseImage` (`libddgr.z.so:0x1d1470`) 经反汇编实证: 当 `vkResizeImageHUAWEI == NULL` (标准 VMA 路径) 时直接返回 `-11` (`VK_ERROR_FORMAT_NOT_SUPPORTED` 语义的内部未支持码), 不修改任何对象且由标准 `shared_ptr` / VMA 正常析构, **不是内存泄漏**。
- 深度审计 `bsp/mali-hybris-loader/src/router/dijun_vk_dual_icd.c` 发现并修复 **5 处真实资源泄漏 / Fail-Closed 缺陷**:
  1. `wrapped_SetNativeFenceFdOpenHarmony`: 依据 `VK_KHR_external_semaphore_fd` 与 `VK_KHR_external_fence_fd` 规范, 导入失败时驱动**不**接管 FD 所有权; 旧实现未在 `ImportSemaphoreFdKHR` 失败时关闭 `sem_fd` 与复制出的 `fence_fd`, 亦未在 `ImportFenceFdKHR` 失败时关闭 `fence_fd`, 导致真实 `sync_file` FD 泄漏。现已全路径闭合 (`fd_delta == 0`)。
  2. `ycbcr_create_common` / `physdev_props2_common` / `physdev_img_fmt_props2_common` / `wrapped_GetNativeBufferPropertiesOHOS`: 当 `translate_pnext_ohos_to_android` 置位 `ctx.translate_failed` 时旧实现未检查并可能继续转发未翻译节点或遗漏 `ahb_rel(ahb)` 清理。现全部补齐 `patch_ctx_sync_out_and_cleanup` + Fail-Closed 提前返回。

---

## 四、`h.vdec` 180 次报错定界、`vpu-bridge` 3 项真缺陷修复与 `dijun_drm.c` `RES-2` 核销

### 4.1 `h.vdec` 180 次 `no dirty buffer ready` 与 33 次 `ReleaseBufferLocked` 根因区分
- **180 次 `buffer_queue.cpp:950` (`no dirty buffer ready`)**: `R8-r9` 日志显示全部 180 次均发生在 `Flushed >= 1` 的 5 个生产者上 (`av_codec_service` 151 次, `maps.app` 19 次, `commonUI` 9 次, `CameraDaemon` 1 次), 且 45 MB 日志中 `dijun_vpu` 错误数为 **0**。结合 `libsurface.z.so` 反汇编 (`Next dirty buffer desiredPresentTimestamp: %ld not match expectPresentTimestamp: %ld`), 确认为上游 OHOS `HDecoder` 提前入队未来 PTS 帧与 `render_service` 120Hz VSync 节拍的自然对齐判断, 属上游框架预期行为而非 `vpu-bridge` 断流。
- **33 次 `buffer_queue.cpp:1286` (`ReleaseBufferLocked`)**: 分布在 10+ 个非视频 UI 表面与 ~11 个处于 `OnCleanCache` / `CodecServer {Flush} In invalid state, configured` / `SurfaceUtils::GetSurface Cannot find surface` 拆毁窗口的视频表面。
- **在 `bsp/vpu-bridge/src/codec_vdi/libomx_core_vpu.c` 中发现并修复 3 项真实生命周期缺陷**:
  1. **VPU-1 (`cb_inflight` 并发 UAF 竞态修复)**: `omx_worker_main` 此前仅在 flush/state-change 分支递增 `sl->cb_inflight`, 而在正常 `process_pair_unlocked`、`CODECCONFIG`、`pending VCL/IDR`、`async DPB drain/EOS` 与 `hw_fatal_err` 分支解锁 `p->mu` 及执行 `EmptyBufferDone`/`FillBufferDone` 期间未置位 `cb_inflight`, 并发 `comp_free_buffer` 可直接 `munmap`/`close`/`memset` 在途槽位。现已通过 `slot_inflight_begin_locked` / `slot_inflight_end_locked` / `slot_inflight_end` 完整保护全部 5 条路径。
  2. **VPU-2 (`ETB`/`FTB` 端口与重复入队门禁)**: `comp_empty_this_buffer` 与 `comp_fill_this_buffer` 补齐 `sl->port_idx` 校验 (`OMX_ErrorBadPortIndex`), 禁用/禁用中端口校验 (`OMX_ErrorInvalidState`), 以及同槽重复入队拦截 (`OMX_ErrorBadParameter`)。
  3. **VPU-3 (Port 1 直接清空自动注销外部池)**: `comp_free_buffer` 在 Port 1 未经 `OMX_CommandPortDisable` 直接全部释放且本代存在已注册槽位 (`ext_pool_dirty_unreg`) 时, 自动发送 `OP_UNREG_OUT_POOL` 并递增 `cur_pool_gen`; 正常 `PortDisable` 后释放则不重复发送。

### 4.2 `dijun_drm.c` `RES-2` 时序与 `prebuilt_fb_id` 彻底核销
严格限定在协同约定的 `RES-2` 区间 (`L10113-10126`, `L11781-11798`, `L15447-15463`):
1. `dijun_vdi_commit_client_rch_fences`: 先消费并清零 `client_dmabuf_sync_skip` / `client_dmabuf_cpu_write`, 先执行 `import_fb`, 失败立即返回 (0 次 `DMA_BUF_IOCTL_SYNC`), 仅在 `import_fb` 成功后执行 `sync_linear_rgb_dmabuf_for_device`。
2. `dijun_vdi_commit_layers_fences`: `prebuilt_fb_id == 0u` 时先 `import_fb` 且失败 `goto fail_import`; 成功导入或 `prebuilt_fb_id != 0u` 复用缓存 FB 时, 只要 `layers[i].fd >= 0` 即在 `ATOMIC` 前统一调用 `sync_linear_rgb_dmabuf_for_device`, 彻底修复复用的缓存线性 RGB 与 DMTA v4 缓存堆线性 YUV 被盲跳过同步的隐患, 同时纯色层 (`fd == -1`)、AFBC (`modifier != 0`) 与非缓存堆 YUV 仍保持零开销跳过。
3. `dijun_vdi_wb_commit_offline`: 同样将 `sync_linear_rgb_dmabuf_for_device` 移至 `import_fb` 失败检查 (`if (rc != 0) break;`) 之后, 并覆盖 `prebuilt_fb_id != 0u && lc.fd >= 0`。

---

## 五、离线全量验收结果摘要

所有构建与测试日志均落盘于 NVMe `${HOME}/.cache/paeonia-tmp/r8_r10_1bde/gfx_vpu/`:
1. **DDGR 持久化缓存与 SELinux 门禁 (`verify_ddgr_cache_all.log`)**:
   - `test_r8_r10_ddgr_cache.py`: `T1..T5` 全绿 (`normal` / `ASan+UBSan+LSan` / `TSan` 3/3, `dijun_ddgr_cache_seed` ARM64 `R1 == R2` `sha256=9f84329dccc97571...`, `9,624 B`, `DT_NEEDED=['libc.so']`, BTI+PAC, 零 `link`/`linkat`)。
   - `secilc35` 严格 NO-N: `retail` (`na=371->371 +0`, `nx=27->27 +0`, `hits=10439->10439 +0`, `hdr_eq=True`, `full_eq=True`, `R1 == R2` `sha256=4ee759d3aa4f421b...`), `dev` (`na=645->645 +0`, `nx=37->37 +0`, `hits=17228->17228 +0`, `hdr_eq=True`, `full_eq=True`, `R1 == R2` `sha256=d5bff448127f3931...`), `avtab_query` 双态均 `14/14 POS ALLOW` + `9/9 NEG DENY` (含 `dijun_ddgr_seed -> data_service_el0_file:file link DENY`)。
2. **Mali-Hybris (`verify_mali_all.log`, `verify_mali_new_test.log`)**:
   - `build_and_gate_all.py`: 全部 9 件 ARM64 产物 `R1 == R2` + ELF 安全门禁全绿 (`libvulkan_dijun_dual.so` `55,160 B`, `sha256=9724fd5235e2af38...`, BTI+PAC, `bad_und=[]`) + 既有全部 3 模宿主机套件全绿。
   - 新增 `test_r8_r10_vk_huawei_and_leaks.c`: `normal` / `ASan+UBSan+LSan` / `TSan` 3/3 全绿 (`4/4` A 类 + `39/39` B/C/D 严格 `NULL` 覆盖 Mali 与 PanVK 全部 4 入口, `SetNativeFenceFdOpenHarmony` 与 `translate_failed` 闭环, `fd_delta=0`)。
3. **VPU-Bridge (`verify_vpu_all_v2.log`, `verify_vpu_host_3mode.log`)**:
   - 全部 6 件 ARM64 产物 `R1 == R2` + ELF/BTI/PAC/CFI 门禁全绿 (`libOMX_Core.z.so` `202,160 B`, `sha256=4019948783301785...`, `__cfi_check=0x8000`; `libdijun_vpu_codec_vdi.z.so` `207,944 B`, `sha256=54b3c80bcbd62faf...`, `__cfi_check=0x9000`)。
   - 宿主机 3 模单测 (`test_r8_r10_vpu_lifecycle.c` + `test_r8_r9_lane_c_omx_dmta.c` + `test_w44_vpu_v2_suite.c` + `test_postw48_vc8000e_4scenarios.c`): `normal` / `ASan+UBSan+LSan` / `TSan` **12/12 全绿** (`fd_delta=0`, 注: 存量基线旧用例 `test_w49b_t2_vpu_hdr_suite.c:531` 与 `test_mod03_vpu_contract.c:762` 均已在未改动基线 `cc4b394` `libOMX_head.so` 上独立复现同报错, 与本次改动无关)。
4. **Display-VDI Composer (`verify_disp_all.log`, `verify_disp_host_3mode_v2.log`)**:
   - `libdisplay_composer_vdi_impl.z.so`: ARM64 `R1 == R2` (`441,416 B`, `sha256=27bdac69012bea6d...`, `exports=59`, `DT_NEEDED=['libc++.so','libc.so']`, `BTI+PAC`, `PAC_PLT=0`, `verify_exports` PASS, `check_vdi_contract` PASS, `dijun_drm.o UND diff vs cc4b394: added=[] removed=[]`)。
   - 6 套宿主机回归测试 (`test_r8_r10_res2_dmabuf_sync.cpp` 32/32, `test_r8_r8_lane_c_composer.cpp` 141/141, `test_r8_r9_lane_d_bl_aod.cpp`, `test_mod03_r3p3_dmta_crop_slice.cpp`, `test_fix_r3p5p7_a_dp1_rchid_and_preon.cpp`, `test_dp_vblank_uaf.cpp`): `normal` / `ASan+UBSan+LSan` / `TSan` **18/18 全绿** (`fd_delta=0`)。
