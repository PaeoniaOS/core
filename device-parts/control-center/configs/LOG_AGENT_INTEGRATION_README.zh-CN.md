[English](LOG_AGENT_INTEGRATION_README.md) | **简体中文**

# dijun_log_collector_agent 总装与安全接入说明

本目录收口了 `dijun_log_collector_agent` 升级版的 init 配置、SELinux 文件标签与增量 CIL 策略：

| 仓内路径 | 设备侧落盘目标 | 说明 |
| --- | --- | --- |
| `configs/init.dijun.log_agent.cfg` | `/vendor/etc/init/init.dijun.log_agent.cfg` | 按需套接字拉起 (`ondemand: true`, `once: 0`)，空闲 30 秒自动退出，零开机自启、零后台常驻 |
| `configs/file_contexts_dijun_log_agent` | 合并入 `vendor_file_contexts` | 标注 `/vendor/bin/dijun_log_collector_agent`、`/dev/unix/socket/dijun_log_agent`、`/data/vendor/dijun/log_agent_state(/.*)?` |
| `configs/selinux_delta_dijun_log_agent.cil` | 下一轮打包合入 `DELTA_CILS.json` | 叠加在 `b000031` 28-CIL 基线之上的增量最小权限策略（`neverallow delta == 0`） |

## 套接字权限与三层纵深防御契约 (Gate-V3)

1. **为什么 `init.dijun.log_agent.cfg` 使用 `"permissions": "0666"` 而非 `"0660"`**：
   - `org.paeoniaos.device.services`（含 `SystemToolsExtAbility`、`SettingsMenuExtAbility` 等全部 13 个合法扩展进程）以应用 UID（`20010xxx` / `20017`）运行，不具备补充 `system` GID。若套接字 DAC 权限设为 `0660 root:system`，应用在内核 `connect()` 阶段即会被 DAC 直接拦截。
   - 因此按 `Gate-V3` 契约将 DAC 权限设为 `0666` 并强制启用 `SOCKET_OPTION_PASSCRED`，访问边界由以下两层硬控制兜底：
2. **SELinux 内核强制访问控制**：
   - `/dev/unix/socket/dijun_log_agent` 标记为 `u:object_r:dijun_log_agent_socket:s0`，仅允许 `system_basic_hap_40`（以及授权本地诊断域 `omnisu_root`）对其执行 `unix_stream_socket:connectto`，普通三方应用（`normal_hap_40`）无法连接。
3. **代理进程应用层三校验 (Fail-Closed)**：
   - `SO_PEERCRED` 校验 UID/PID；
   - `openat(/proc/<pid>)` 双重 `starttime` + `/proc/<pid>/status` + `/proc/<pid>/cmdline` 精确扩展进程白名单校验（防 PID 复用与伪造进程名）；
   - `SO_PEERSEC` 安全上下文校验（仅放行 `system_basic_hap:s0` / `dijun_control_hap:s0` 及合法 MLS 范围，真机运行态默认 Fail-Closed）。

## 下一包 `DELTA_CILS.json` 合入索引（不直接修改主干 `DELTA_CILS.json`）

在下一轮 `enforcing-boot-guard` 合入时，向 `bsp/security-codesign/enforcing-boot-guard/configs/DELTA_CILS.json` 的 `repo_deltas` 数组追加以下条目（并同步刷新 `bytes` 与 `sha256`）：

```json
{
  "label": "b000032_feedback_log_agent_v2",
  "repo_relpath": "src/xiaomi-dijun-bsp/bsp/dijun-control-app/configs/selinux_delta_dijun_log_agent.cil"
}
```
