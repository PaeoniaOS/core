[English](README.md) | **简体中文**

# bsp/common

本目录是 `xiaomi-dijun-bsp` 的唯一公共基础层，收敛跨模块复用的 OHOS AArch64 musl 启动垫片与纯 C11 共享契约头文件。

## 文件说明

- `ohos_crt_start.c`: 唯一规范版 AArch64 OpenHarmony musl PIE `_start` 启动垫片（`Scrt1` 等价）。默认清零 `ldso_fini` 并在不可达尾部执行 `brk #0`；支持按模块需要传入编译宏：
  - `-DDIJUN_OHOS_CRT_PASS_LDSO_FINI=1`: 透传初始 `x0` 作为 `ldso_fini`（对齐 musl `crt/aarch64/crt1.s`）。
  - `-DDIJUN_OHOS_CRT_TRAP_WFI=1`: 在不可达尾部改用 `wfi` 指令。
- `dijun_common_contract.h`: 零外部依赖的纯 C11 公共契约头（四层驱动枚举、五大 L4 孤岛名单、Sidecar 冗余平板音频 XML 裁剪清单、绝对路径规范化与有界长度校验辅助函数）。

## 全仓 48 份 `ohos_crt_start.c` 盘点台账

### 一期已迁入（14 份，均已同步重定向 16 个构建脚本）

1. `bsp/bench-suite/src/ohos_crt_start.c` -> `bsp/bench-suite/tools/build_and_verify_bench_suite.py`
2. `bsp/containers/src/common/ohos_crt_start.c` -> `bsp/containers/tools/build_and_gate_w46_debian_live_fix.py` (`PASS_LDSO_FINI=1`, `TRAP_WFI=1`)
3. `bsp/gfx-ab-bench/src/ohos_crt_start.c` -> `bsp/gfx-ab-bench/tools/build_and_verify_gfx_ab_bench.py`
4. `bsp/hmos-init-cfg/src/ohos_crt_start.c` -> `bsp/hmos-init-cfg/tools/build_and_gate_dijun_ab_boot_mark.py`
5. `bsp/hmos-init-cfg/vi530x-mmi-guard/src/ohos_crt_start.c` -> `bsp/hmos-init-cfg/vi530x-mmi-guard/Makefile`
6. `bsp/perf-standby/src/perf/ohos_crt_start.c` -> `bsp/perf-standby/scripts/build_and_verify_p2_1b.py` (`TRAP_WFI=1`)
7. `bsp/peripherals/bt-finder-beacon/src/ohos_crt_start.c` -> `bsp/peripherals/bt-finder-beacon/scripts/build_and_verify_bt_finder_b8.py`
8. `bsp/peripherals/idle-maintenance/src/ohos_crt_start.c` -> `bsp/peripherals/idle-maintenance/scripts/build_and_verify_idle_maint_b12.py` (`PASS_LDSO_FINI=1`, `TRAP_WFI=1`)
9. `bsp/peripherals/net-sla-guard/src/ohos_crt_start.c` -> `bsp/peripherals/net-sla-guard/scripts/build_and_verify_net_sla_b9.py`
10. `bsp/peripherals/touch-enhancer/src/ohos_crt_start.c` -> `bsp/peripherals/touch-enhancer/scripts/build_touch_enhancer_arm64.sh`
11. `bsp/peripherals/uwb/ble-wake/src/ohos_crt_start.c` -> `bsp/peripherals/uwb/ble-wake/scripts/build_and_gate.sh`
12. `bsp/peripherals/wifi6g-mt6639/src/ohos_crt_start.c` -> `bsp/peripherals/wifi6g-mt6639/scripts/build_and_verify_w49g_t4.py`
13. `bsp/typec-charging/src/w39/ohos_crt_start.c` -> `bsp/typec-charging/scripts/build_and_verify_w44.py`
14. `bsp/vpu-bridge/src/codec_vdi/ohos_crt_start.c` -> `build_and_verify_p2_3b.py` / `build_vpu_ondevice_test.py` / `build_and_gate_w44_vpu_v2.py`

### 二期稳态待迁清单（34 份）

#### A. 第 1 至 7 站活跃写域（本单严禁修改，18 份）

- `bsp/Android Container-keymint-bridge/host/src/ohos_crt_start.c`
- `bsp/Android Container-native-adapter/freezer/src/ohos_crt_start.c`
- `bsp/Android Container-native-adapter/launcher/src/ohos_crt_start.c`
- `bsp/Android Container-native-adapter/stealth/src/ohos_crt_start.c`
- `bsp/Android Container-opt1-s4a-mitee-fp-pay/bridge/src/ohos_crt_start.c`
- `bsp/Android Container-opt1-s4b-cpa-protected-plane/src/ohos_crt_start.c`
- `bsp/Android Container-opt1-s4b-uwb-ese/src/ohos_crt_start.c`
- `bsp/android-container/runtime/src/common/ohos_crt_start.c`
- `bsp/Android Container-s2-donor130/freezer-stealth/freezer/src/ohos_crt_start.c`
- `bsp/Android Container-s2-donor130/freezer-stealth/stealth/src/ohos_crt_start.c`
- `bsp/Android Container-s3-donor130/overlay-ctl/src/ohos_crt_start.c`
- `bsp/Android Container-s4-donor130/sidecar-adapter/broker/src/ohos_crt_start.c`
- `bsp/camera-daemon/src/cam/src/ohos_crt_start.c`
- `bsp/display-vdi/bootanim/native-bootanim/src/ohos_crt_start.c`
- `bsp/display-vdi/bootanim/ohos_crt_start.c`
- `bsp/paeonia-fusion/src/common/ohos_crt_start.c`
- `bsp/paeonia-fusion/waveh2-hyperos-suite/bridge/src/ohos_crt_start.c`
- `bsp/peripherals/gnss-sensors/gnss/ohos_crt_start.c`

#### B. 历史归档冻结区（3 份）

- `bsp/archive/Android Container-legacy/Android Container-opt1-s2-hw-ux/cam-bridge/src/ohos_crt_start.c`
- `bsp/archive/Android Container-legacy/Android Container-opt1-s2-hw-ux/stealth-mountinfo/src/ohos_crt_start.c`
- `bsp/archive/Android Container-legacy/Android Container-opt1-s3-gms-overlay/overlay-ctl/src/ohos_crt_start.c`

#### C. 跨站被第 4 站 `bsp/fs-v2` stage4 钩子硬编码引用（1 份）

- `bsp/security-codesign/sovereign-daemon/common/ohos_crt_start.c`（被 `bsp/fs-v2/tools/apply_stage4_super_hooks.py:741` 与 `stage4_pack_hooks_manifest.json:59` 引用，待二期与第 4 站协同切换）

#### D. 无独立仓内构建脚本直接点名的稳态源文件（12 份）

- `bsp/audio-bt-dac/src/typec_audio/ohos_crt_start.c`
- `bsp/cb1-dyn_hdr/r2_src/ohos_crt_start.c`
- `bsp/npu-bridge/src/client/ohos_crt_start.c`
- `bsp/npu-oss-adapter/src/ohos_crt_start.c`
- `bsp/perf-standby/kernel-tuner/ohos_crt_start.c`
- `bsp/perf-standby/src/dp_workstation/src/ohos_crt_start.c`
- `bsp/perf-standby/src/fstrim/ohos_crt_start.c`
- `bsp/perf-standby/src/init_sh/ohos_crt_start.c`
- `bsp/perf-standby/src/ring0_arbiter/src/ohos_crt_start.c`
- `bsp/perf-standby/src/thermal/ohos_crt_start.c`
- `bsp/perf-standby/src/touch_gesture_guard/ohos_crt_start.c`
- `bsp/peripherals/consumerir-dual/ohos_crt_start.c`
