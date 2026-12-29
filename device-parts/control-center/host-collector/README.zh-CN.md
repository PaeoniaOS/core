[English](README.md) | **简体中文**

# dijun 电脑端离线日志采集与自动脱敏工具 (`host-collector`)

本工具包用于小米 15S Pro（`dijun` / HarmonyOS NEXT 与 `PaeoniaOS Recovery`）的纯离线日志抓取与本地自动隐私脱敏。所有采集与脱敏均在你的设备与电脑本地完成，**不联网、不上传任何服务器**。

---

## 一、双模式使用引导

### 场景 A：系统可以正常开机进入桌面（`minimal` / `full` 模式）
1. 手机开启 USB 调试并连接电脑，确认 `hdc list targets` 可以看到设备。
2. 运行采集脚本：
   - **Linux / macOS**：
     ```bash
     # 默认精简模式（日常反馈首选，体积小、速度快）
     bash collect_dijun_logs.sh --mode minimal

     # 完整模式（需要完整 hilog、故障转储、子系统运行态与审计日志时使用）
     bash collect_dijun_logs.sh --mode full
     ```
   - **Windows**：
     - 直接双击 `collect_dijun_logs.bat`，按控制台英文提示输入数字选择模式：
       - `1` = 精简模式（`minimal`，默认）
       - `2` = 完整模式（`full`）
       - `3` = 救援导出（`recovery`，手机处于 `PaeoniaOS Recovery` 模式）
     - 或在命令行运行：
       ```cmd
       collect_dijun_logs.bat --mode minimal
       collect_dijun_logs.bat --mode full
       ```
     - 说明：为避免 Windows `cmd.exe` 在 `CP65001` 下解析多字节中文字符导致批处理偏移错乱，`collect_dijun_logs.bat` 严格采用纯 7-bit ASCII 编码（CRLF、无 BOM、不调用 `chcp 65001`），所有中文说明统一以本 `README.md` 与生成的中文报告为准。

### 场景 B：无法开机 / 卡首屏 / 重启异常（`recovery` 模式）
1. 进入 `PaeoniaOS Recovery`，可选以下任一方式：
   - **手机端一键离线导出（无需电脑实时操作）**：进入 Recovery -> **高级选项** -> **导出脱敏故障包**（也支持音量键 + 电源键选择）。完成后屏幕会显示 `.tar.gz` 保存路径（`/tmp/dijun_fault_bundle_<时间>.tar.gz`）、文件数量与自动脱敏总条数；若内置存储可读可写且未加密，还会同步副本到 `/data/media/0/Download/`。
   - **电脑端一键救援拉取（自动兼容 HDC 与 `12d1:5000` ACM 救援串口）**：
     - Linux / macOS：`bash collect_dijun_logs.sh --mode recovery`
     - Windows：双击 `collect_dijun_logs.bat` 选择 `3`，或运行 `collect_dijun_logs.bat --mode recovery`
     - 若 Recovery 启用了 6 位恢复密码，请先在手机屏幕解锁后再执行电脑端拉取。

---

## 二、覆盖范围与 `SUMMARY.txt` 总览

1. **自动读取真实 Build ID 与核心运行态**：
   - 优先读取 `const.dijun.build.version`（兼容 `param get`、`/vendor/etc/param/dijun_core.para`、`/vendor/build.prop` 等），同步采集内核版本、SELinux 状态、显示色彩策略状态、音频与传感器/定位运行日志、相机诊断日志、安卓应用兼容运行态、近期 `faultlogger` 与 `pstore`。
2. **自动生成顶层可读首页 `SUMMARY.txt`**：
   - 每个归档包顶层均自动生成 `SUMMARY.txt`，汇总 ROM Build ID、内核版本、SELinux 状态、采集模式、异常重启与崩溃计数、Top 异常进程名、SELinux AVC 拒绝计数、22 类敏感信息脱敏命中统计与跳过拦截统计，方便一眼定位问题。

---

## 三、隐私保护与本地自动脱敏承诺

1. **硬排除个人隐私、定位密钥与校准分区**：
   - 严禁并硬阻断采集任何匹配 `*location_keys*`（含 `location_keys.json`、`location_keys.json.default`）、`*secret*`、`*keystore*`、`*private_key*`、`*credential*`、`*eeprom*`、`*.key`、`*.pem` 的文件；
   - 严禁采集短信、联系人、相册 / `DCIM`、`/data/app/el2` 三方应用私有数据、指纹与 TEE 安全芯片私有目录、恢复密码哈希（`recovery_pin.hash`）以及原始校准分区（`nvdata` / `persist` / `fsg` / `efs` 等）；
   - 自动跳过无法逐行文本脱敏的压缩包与二进制数据库，并阻止符号链接越界读取。
2. **强制 22 类本地自动脱敏（与手机端 C 脱敏引擎对齐）**：
   - 硬件与 SIM 标识：IMEI、IMSI、ICCID、设备序列号（SN）、出厂号（SNO）、CTA 入网码、UDID、指纹标识 UID、相机模组 FuseID（含 `EEPROM.backup_<hex>`）；
   - 个人联系与位置：手机号（11 位及 `+86` / `0086`）、邮箱、精确经纬度坐标；
   - 网络与凭据：WLAN 名称（SSID）、路由器 BSSID、WLAN 密码（PSK）、独立密码键值（`password` / `passwd` / `client_secret` 等）、MAC 地址、公网 IPv4、IPv6 地址、认证令牌与地理/云 API Key（Bearer / JWT / `api_key` / `amap_key` / `baidu_ak` / `tencent_key` 等）、Cookie / Set-Cookie、PEM 私钥块。
   - **保留排障必要信息**：私网与本机回环 IPv4（`10.x`、`172.16-31.x`、`192.168.x`、`127.x`、`169.254.x`）、IPv6 回环 `::1`、全零/广播 MAC、内核时间戳、PCI 地址、错误码与软件版本号保持原样，不破坏定位线索。
3. **可预览脱敏计数**：
   - 每次打包都会生成 `SUMMARY.txt` 与 `SANITIZE-SUMMARY.txt`；也可先执行 `python3 sanitize_dijun_logs.py --input <日志目录> --dry-run` 仅统计不改写。

---

## 四、反馈模板

### 1. 极简群内模板（默认，同目录 `FEEDBACK-TEMPLATE.txt`）

```text
=== PaeoniaOS (dijun) 问题反馈模板 ===
ROM 版本:
必现或偶现:
简短复现步骤:
脱敏日志附件:
```

### 2. 详细排查模板（Markdown）

```markdown
## 问题反馈排查单
- 设备型号: Xiaomi 15S Pro (dijun)
- 系统版本: <查看 SUMMARY.txt 中的 rom_build_id>
- 内核版本: <查看 SUMMARY.txt 中的 kernel_version>
- 问题分类: <常规与卡顿 / 相机与人脸 / 屏幕与亮度 / 声音与蓝牙 / 定位与信号 / 发热与充电 / 死机与重启 / 安卓与应用>
- 出现频率: <必现 / 偶现>
- 复现步骤:
  1.
  2.
  3.
- 脱敏日志附件: <填写生成的 .tar.gz 或 .zip 文件名>
```
