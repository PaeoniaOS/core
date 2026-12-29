#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# collect_dijun_logs.sh - Offline Diagnostic Log Collector & Auto-Sanitizer
# for Xiaomi 15S Pro (dijun / HarmonyOS NEXT & PaeoniaOS Recovery).
#
# Supports Linux and macOS (bash + python3 stdlib only, zero third-party deps).
# - Auto-detects online `hdc` targets and USB `12d1:5000` / `12d1:5001` ACM ports
# - Never trusts `hdc shell` exit codes (verifies explicit `__DIJUN_RC__=0__` sentinel)
# - Raises TIOCM_DTR | TIOCM_RTS automatically when talking to Recovery ACM serial
# - Enforces pure-local 22-category sanitization via `sanitize_dijun_logs.py`
# - Generates top-level readable `SUMMARY.txt` in every archive
# - Hard-excludes location_keys*, *secret*, *keystore*, *.key, *.pem, sms,
#   contacts, photos/DCIM, /data/app/el2, biometric/TEE, and calibration partitions

set -euo pipefail

VERSION="2.0.0"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SANITIZER_PY="$SCRIPT_DIR/sanitize_dijun_logs.py"
TEMPLATE_TXT="$SCRIPT_DIR/FEEDBACK-TEMPLATE.txt"

MODE="minimal"
FORMAT="tar.gz"
TARGET=""
SERIAL_DEV=""
HDC_BIN="${HDC_BIN:-}"
OUT_DIR="./dijun-logs-out"
PREFER_SERIAL=0
SKIP_SERIAL=0

usage() {
    cat <<'EOF'
用法: collect_dijun_logs.sh [选项]

选项:
  --mode minimal|full|recovery   采集模式 (默认: minimal)
                                   minimal  : Build ID + 内核 + pstore + 近期崩溃 + hilog + 核心子系统状态
                                   full     : 完整系统日志、全部故障与审计、显示/音频/定位/相机/安卓兼容诊断
                                   recovery : 在 PaeoniaOS Recovery 中触发一键脱敏导出 (支持 HDC 或 12d1:5000 串口)
  --format tar.gz|zip            输出归档格式 (默认: tar.gz)
  --out-dir <目录>               输出目录 (默认: ./dijun-logs-out)
  --target <设备ID>              显式指定 hdc -t 目标设备
  --serial <串口路径>            显式指定 ACM 串口 (如 /dev/ttyACM0 或 /dev/cu.usbmodem*)
  --hdc <路径>                   显式指定 hdc 可执行文件路径
  --prefer-serial                recovery 模式下优先走 ACM 串口通道
  --skip-serial                  禁用 ACM 串口探测
  --version                      显示版本号
  -h, --help                     显示本帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            [[ $# -ge 2 ]] || { echo "错误: --mode 缺少参数" >&2; exit 2; }
            MODE="$2"; shift 2 ;;
        --format)
            [[ $# -ge 2 ]] || { echo "错误: --format 缺少参数" >&2; exit 2; }
            FORMAT="$2"; shift 2 ;;
        --out-dir)
            [[ $# -ge 2 ]] || { echo "错误: --out-dir 缺少参数" >&2; exit 2; }
            OUT_DIR="$2"; shift 2 ;;
        --target)
            [[ $# -ge 2 ]] || { echo "错误: --target 缺少参数" >&2; exit 2; }
            TARGET="$2"; shift 2 ;;
        --serial)
            [[ $# -ge 2 ]] || { echo "错误: --serial 缺少参数" >&2; exit 2; }
            SERIAL_DEV="$2"; shift 2 ;;
        --hdc)
            [[ $# -ge 2 ]] || { echo "错误: --hdc 缺少参数" >&2; exit 2; }
            HDC_BIN="$2"; shift 2 ;;
        --prefer-serial)
            PREFER_SERIAL=1; shift ;;
        --skip-serial)
            SKIP_SERIAL=1; shift ;;
        --version)
            echo "collect_dijun_logs.sh $VERSION"
            exit 0 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "错误: 未知参数 $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

case "$MODE" in
    minimal|full|recovery) ;;
    *) echo "错误: --mode 仅支持 minimal | full | recovery (收到: $MODE)" >&2; exit 2 ;;
esac

case "$FORMAT" in
    tar.gz|zip) ;;
    *) echo "错误: --format 仅支持 tar.gz | zip (收到: $FORMAT)" >&2; exit 2 ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
    echo "错误: 未找到 python3，本脚本需要 Python 3.8+ 执行强制本地脱敏。" >&2
    exit 1
fi

if [[ ! -f "$SANITIZER_PY" ]]; then
    echo "错误: 缺少同目录脱敏引擎: $SANITIZER_PY" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
OUT_DIR_ABS="$(cd -- "$OUT_DIR" && pwd)"

STAGE_ROOT="$(python3 -B -c 'import os, tempfile, sys; base = os.environ.get("DIJUN_COLLECTOR_TMP_BASE") or sys.argv[1]; os.makedirs(base, exist_ok=True); print(tempfile.mkdtemp(prefix=".dijun_stage_", dir=base))' "$OUT_DIR_ABS")"
RAW_DIR="$STAGE_ROOT/raw"
SAN_DIR="$STAGE_ROOT/sanitized"
mkdir -p "$RAW_DIR" "$SAN_DIR"

cleanup() {
    if [[ -n "${STAGE_ROOT:-}" && -d "$STAGE_ROOT" ]]; then
        python3 -B -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$STAGE_ROOT"
    fi
}
trap cleanup EXIT

COLLECT_LOG="$RAW_DIR/collector_notes.txt"
log_note() {
    printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >> "$COLLECT_LOG"
}

detect_hdc_bin() {
    if [[ -n "$HDC_BIN" ]]; then
        if [[ -x "$HDC_BIN" ]]; then
            return 0
        fi
        if command -v "$HDC_BIN" >/dev/null 2>&1; then
            HDC_BIN="$(command -v "$HDC_BIN")"
            return 0
        fi
        echo "警告: 指定的 hdc 不可执行: $HDC_BIN" >&2
        HDC_BIN=""
    fi
    if command -v hdc >/dev/null 2>&1; then
        HDC_BIN="$(command -v hdc)"
        return 0
    fi
    for cand in \
        "$SCRIPT_DIR/hdc" \
        "$HOME/.local/bin/hdc" \
        "/usr/local/bin/hdc" \
        "/opt/harmonyos/toolchains/hdc" \
        "/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/toolchains/hdc"; do
        if [[ -x "$cand" ]]; then
            HDC_BIN="$cand"
            return 0
        fi
    done
    return 1
}

detect_hdc_target() {
    if [[ -n "$TARGET" ]]; then
        return 0
    fi
    if [[ -z "$HDC_BIN" ]]; then
        return 1
    fi
    local raw_list
    raw_list="$("$HDC_BIN" list targets 2>&1 || true)"
    TARGET="$(python3 -B -c '
import sys
lines = [ln.strip() for ln in sys.stdin.read().splitlines()]
cands = []
for ln in lines:
    if not ln or ln == "[Empty]" or ln.startswith("[") or "Fail" in ln or "Error" in ln:
        continue
    tok = ln.split()[0]
    if tok and tok != "[Empty]":
        cands.append(tok)
if not cands:
    sys.exit(1)
for c in cands:
    if "DIJUN" in c.upper():
        print(c)
        sys.exit(0)
print(cands[0])
' <<< "$raw_list" 2>/dev/null || true)"
    [[ -n "$TARGET" ]]
}

detect_acm_serial() {
    if [[ -n "$SERIAL_DEV" ]]; then
        [[ -e "$SERIAL_DEV" ]] && return 0
        echo "错误: 指定的串口不存在: $SERIAL_DEV" >&2
        return 1
    fi
    [[ "$SKIP_SERIAL" -eq 1 ]] && return 1

    SERIAL_DEV="$(python3 -B -c '
import glob, os, platform, subprocess, sys
sysname = platform.system()
if sysname == "Linux":
    for tty_sys in sorted(glob.glob("/sys/class/tty/ttyACM*")):
        dev_name = os.path.basename(tty_sys)
        dev_path = "/dev/" + dev_name
        if not os.path.exists(dev_path):
            continue
        cur = os.path.realpath(os.path.join(tty_sys, "device"))
        vid = pid = ""
        for _ in range(5):
            vp = os.path.join(cur, "idVendor")
            pp = os.path.join(cur, "idProduct")
            if os.path.isfile(vp) and os.path.isfile(pp):
                vid = open(vp, "r", encoding="ascii", errors="ignore").read().strip().lower()
                pid = open(pp, "r", encoding="ascii", errors="ignore").read().strip().lower()
                break
            nxt = os.path.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
        if vid == "12d1" and pid in ("5000", "5001"):
            print(dev_path)
            sys.exit(0)
elif sysname == "Darwin":
    ports = sorted(glob.glob("/dev/cu.usbmodem*"))
    if ports:
        matched = ""
        for ioreg_cmd in (["ioreg", "-r", "-c", "IOUSBHostDevice", "-l", "-w", "0"], ["ioreg", "-p", "IOUSB", "-l", "-w", "0"]):
            try:
                out = subprocess.check_output(ioreg_cmd, text=True, stderr=subprocess.DEVNULL)
            except Exception:
                continue
            low = out.lower()
            has_vid = ("0x12d1" in low) or ("\"idvendor\" = 4817" in low)
            has_pid = ("0x5000" in low) or ("0x5001" in low) or ("\"idproduct\" = 20480" in low) or ("\"idproduct\" = 20481" in low)
            if has_vid and has_pid:
                for p in ports:
                    tail = os.path.basename(p).replace("cu.", "")
                    if p in out or tail in out:
                        matched = p
                        break
                if matched:
                    break
        if matched:
            print(matched)
            sys.exit(0)
sys.exit(1)
' 2>/dev/null || true)"
    [[ -n "$SERIAL_DEV" ]]
}

# Run a remote command over hdc shell and verify explicit `__DIJUN_RC__=0__` sentinel.
# NEVER trusts hdc's host process exit code (which often stays 0 even when remote command fails).
run_hdc_shell() {
    local remote_cmd="$1"
    local out_file="$2"
    local tmp_out="$STAGE_ROOT/hdc_cmd.tmp"
    "$HDC_BIN" -t "$TARGET" shell "( $remote_cmd ); printf '\n__DIJUN_RC__=%d__\n' \"\$?\"" > "$tmp_out" 2>&1 || true

    python3 -B "$SANITIZER_PY" --helper parse-hdc-rc "$tmp_out" "$out_file"
}

collect_hdc_cmd() {
    local label="$1"
    local remote_cmd="$2"
    local rel_out="$3"
    local dst="$RAW_DIR/$rel_out"
    mkdir -p "$(dirname -- "$dst")"
    if run_hdc_shell "$remote_cmd" "$dst"; then
        log_note "OK hdc_cmd $label -> $rel_out"
        return 0
    else
        local rc=$?
        log_note "WARN hdc_cmd $label rc=$rc -> $rel_out"
        return 1
    fi
}

collect_hdc_single_file() {
    local label="$1"
    local remote_path="$2"
    local rel_out="$3"
    local tail_bytes="$4"
    local low_name
    low_name="$(printf '%s' "$(basename -- "$remote_path")" | tr '[:upper:]' '[:lower:]')"
    case "$low_name" in
        *location_keys*|*location_key*|*secret*|*keystore*|*private_key*|*credential*|*eeprom*|*local_nlp_cache*|*.key|*.pem|*.p12|*.pfx|*.jks|*.hash)
            log_note "SKIP_FORBIDDEN_FILE $remote_path"
            return 0 ;;
    esac
    local dst="$RAW_DIR/$rel_out"
    mkdir -p "$(dirname -- "$dst")"
    if run_hdc_shell "[ -f \"$remote_path\" ] && [ ! -L \"$remote_path\" ] && tail -c $tail_bytes \"$remote_path\"" "$dst"; then
        log_note "OK hdc_file $label -> $rel_out"
    else
        rm -f "$dst" 2>/dev/null || true
        log_note "SKIP_MISSING_OR_DENIED $remote_path"
    fi
}

# Pull bounded text files from a remote directory via hdc shell (hard-excludes secrets/binaries).
collect_hdc_dir_files() {
    local label="$1"
    local remote_dir="$2"
    local rel_dir="$3"
    local max_files="$4"
    local tail_bytes="$5"
    local ext_filter="$6" # "all" | "log_or_txt" | "diag"

    local list_file="$STAGE_ROOT/list_${label}.txt"
    local safe_file="$STAGE_ROOT/safe_${label}.txt"
    if ! run_hdc_shell "[ -d \"$remote_dir\" ] && ls -1t \"$remote_dir\" 2>/dev/null | head -n $max_files" "$list_file"; then
        log_note "SKIP_MISSING hdc_dir $remote_dir"
        return 0
    fi

    python3 -B "$SANITIZER_PY" --helper filter-dir-list "$list_file" "$safe_file" "$ext_filter"

    local count=0
    while IFS= read -r fname; do
        fname="${fname%$'\r'}"
        [[ -z "$fname" ]] && continue
        local dst="$RAW_DIR/$rel_dir/$fname"
        mkdir -p "$(dirname -- "$dst")"
        if run_hdc_shell "[ -f \"$remote_dir/$fname\" ] && [ ! -L \"$remote_dir/$fname\" ] && tail -c $tail_bytes \"$remote_dir/$fname\"" "$dst"; then
            count=$((count + 1))
        else
            rm -f "$dst" 2>/dev/null || true
            log_note "SKIP_UNREADABLE $remote_dir/$fname"
        fi
    done < "$safe_file"
    log_note "DIR_DONE $label remote=$remote_dir collected=$count"
}

collect_via_hdc_system() {
    echo "[1/4] 正在通过 HDC ($TARGET) 采集设备基础信息、Build ID 与内核日志..."
    collect_hdc_cmd "uname" "uname -a" "system/uname.txt" || true
    collect_hdc_cmd "uptime" "cat /proc/uptime 2>/dev/null" "system/uptime.txt" || true
    collect_hdc_cmd "cmdline" "cat /proc/cmdline 2>/dev/null" "system/cmdline.txt" || true
    collect_hdc_cmd "selinux" "cat /sys/fs/selinux/enforce 2>/dev/null || getenforce 2>/dev/null" "system/selinux_enforce.txt" || true
    collect_hdc_cmd "rom_props" "(printf 'const.dijun.build.version='; param get const.dijun.build.version 2>/dev/null; echo; cat /vendor/etc/param/dijun_core.para 2>/dev/null; printf 'const.product.software.version='; param get const.product.software.version 2>/dev/null; echo; printf 'const.ohos.fullname='; param get const.ohos.fullname 2>/dev/null; echo; getprop ro.build.display.id 2>/dev/null; true)" "system/version_info.txt" || true
    collect_hdc_cmd "dmesg" "dmesg 2>/dev/null | tail -c 1048576" "kernel/dmesg.txt" || true
    collect_hdc_dir_files "pstore" "/sys/fs/pstore" "pstore" 16 1048576 "all"

    # Key b000031 subsystem runtime states (hard-excludes location_keys* & private credentials)
    collect_hdc_single_file "disp_rt" "/data/vendor/display/display_color_runtime.state" "data/vendor_display/display_color_runtime.state" 131072
    collect_hdc_single_file "disp_cct" "/data/vendor/display/ambient_cct.state" "data/vendor_display/ambient_cct.state" 65536
    collect_hdc_single_file "disp_pol" "/data/vendor/display/mi_disp_policy.conf" "data/vendor_display/mi_disp_policy.conf" 65536
    collect_hdc_single_file "audio_vdi" "/data/vendor/audio_vdi_diag.log" "data/vendor_audio/audio_vdi_diag.log" 262144
    collect_hdc_single_file "audio_rt" "/data/vendor/dijun/audio_runtime.state" "data/vendor_dijun/audio_runtime.state" 65536
    collect_hdc_single_file "sensor_vdi" "/data/vendor/sensor_bridge_diag.log" "data/vendor_gnss/sensor_bridge_diag.log" 262144
    collect_hdc_single_file "cam_mivi" "/data/dijun-sidecar/data_vendor/camera/offlinelog/MiCam_Debug_MiviErrorInfoDump.txt" "data/sidecar_camera/MiCam_Debug_MiviErrorInfoDump.txt" 524288
    collect_hdc_single_file "cam_aidl" "/data/vendor/dijun/cam_aidl_backend_diag.txt" "data/vendor_dijun/cam_aidl_backend_diag.txt" 262144
    collect_hdc_single_file "cam_host" "/data/dijun-sidecar/data_vendor/xring_cam_host.log" "data/sidecar_vendor/xring_cam_host.log" 262144

    if [[ "$MODE" == "minimal" ]]; then
        echo "[2/4] 正在采集近期故障日志与 hilog 尾部 (minimal 模式)..."
        collect_hdc_dir_files "faultlogger" "/data/log/faultlog/faultlogger" "data/faultlogger" 16 524288 "all"
        collect_hdc_cmd "hilog_tail" "hilog -x 2>/dev/null | tail -c 1048576" "data/hilog/hilog_snapshot.log" || true
        collect_hdc_dir_files "hilog_files" "/data/log/hilog" "data/hilog" 6 524288 "log_or_txt"
        collect_hdc_dir_files "vendor_dijun" "/data/vendor/dijun" "data/vendor_dijun" 16 262144 "diag"
    else
        echo "[2/4] 正在采集完整诊断日志 (full 模式)..."
        collect_hdc_cmd "ps" "ps -ef 2>/dev/null || ps 2>/dev/null" "system/ps.txt" || true
        collect_hdc_cmd "df" "df -h 2>/dev/null || df 2>/dev/null" "system/df.txt" || true
        collect_hdc_cmd "mount" "cat /proc/mounts 2>/dev/null" "system/mounts.txt" || true
        collect_hdc_cmd "lsmod" "lsmod 2>/dev/null || cat /proc/modules 2>/dev/null" "system/modules.txt" || true
        collect_hdc_dir_files "faultlogger" "/data/log/faultlog/faultlogger" "data/faultlogger" 48 1048576 "all"
        collect_hdc_cmd "hilog_dump" "hilog -x 2>/dev/null | tail -c 2097152" "data/hilog/hilog_snapshot.log" || true
        collect_hdc_dir_files "hilog_files" "/data/log/hilog" "data/hilog" 24 1048576 "log_or_txt"
        collect_hdc_dir_files "selinux_audit" "/data/log/selinux_audit" "data/selinux_audit" 24 1048576 "all"
        collect_hdc_dir_files "selinux_vendor" "/data/vendor/dijun/selinux_audit" "data/selinux_audit_vendor" 16 524288 "all"
        collect_hdc_dir_files "vendor_dijun" "/data/vendor/dijun" "data/vendor_dijun" 40 524288 "diag"
        collect_hdc_dir_files "vendor_display" "/data/vendor/display" "data/vendor_display" 16 262144 "diag"
        collect_hdc_dir_files "vendor_gnss" "/data/vendor/gnss" "data/vendor_gnss" 16 262144 "diag"
        collect_hdc_dir_files "sidecar_vendor" "/data/dijun-sidecar/data_vendor" "data/sidecar_vendor" 24 524288 "diag"
    fi
}

collect_via_hdc_recovery() {
    echo "[1/4] 正在通过 HDC ($TARGET) 触发 PaeoniaOS Recovery 一键脱敏导出..."
    local exp_out="$STAGE_ROOT/rec_export_stdout.txt"
    local exp_cmd='if [ -x /bin/export-fault-bundle ]; then /bin/export-fault-bundle --try-mount-data-ro --no-mirror; elif [ -x /sbin/dijun-recovery ]; then /sbin/dijun-recovery --export-fault-bundle --try-mount-data-ro --no-mirror; else exit 127; fi'
    if run_hdc_shell "$exp_cmd" "$exp_out"; then
        local parsed
        parsed="$(python3 -B - "$exp_out" <<'PY'
import sys
txt = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
kv = {}
for ln in txt.splitlines():
    if "=" in ln and ln.startswith("DIJUN_FAULT_EXPORT_"):
        k, v = ln.split("=", 1)
        kv[k.strip()] = v.strip()
ok = kv.get("DIJUN_FAULT_EXPORT_STATUS") == "OK" and "DIJUN_FAULT_EXPORT_DONE rc=0" in txt
if not ok or not kv.get("DIJUN_FAULT_EXPORT_PATH"):
    sys.exit(1)
print(kv["DIJUN_FAULT_EXPORT_PATH"])
print(kv.get("DIJUN_FAULT_EXPORT_SHA256", ""))
print(kv.get("DIJUN_FAULT_EXPORT_BYTES", "0"))
PY
        )" || parsed=""
        if [[ -n "$parsed" ]]; then
            local rpath rsha rbytes
            rpath="$(printf '%s\n' "$parsed" | sed -n '1p')"
            rsha="$(printf '%s\n' "$parsed" | sed -n '2p')"
            rbytes="$(printf '%s\n' "$parsed" | sed -n '3p')"
            local pulled="$STAGE_ROOT/recovery_bundle.tar.gz"
            echo "[2/4] 正在拉取设备端脱敏故障包: $rpath ($rbytes B)..."
            "$HDC_BIN" -t "$TARGET" file recv "$rpath" "$pulled" >/dev/null 2>&1 || true
            if [[ -f "$pulled" && -s "$pulled" ]]; then
                if ! python3 -B "$SANITIZER_PY" --helper extract-tgz "$pulled" "$RAW_DIR/from_recovery" "$rsha"; then
                    echo "错误: 拉取的 Recovery 故障包 SHA-256 校验不一致" >&2
                    return 1
                fi
                log_note "OK recovery_hdc_export remote=$rpath bytes=$rbytes"
                cp "$exp_out" "$RAW_DIR/recovery_export_report.txt"
                return 0
            fi
            echo "警告: hdc file recv 拉取失败，尝试回退逐项抓取..." >&2
        fi
    fi

    echo "[2/4] 远端未发现 export-fault-bundle 或回退逐项抓取 Recovery 日志..."
    collect_hdc_cmd "dmesg" "dmesg 2>/dev/null | tail -c 1048576" "kernel/dmesg.txt" || true
    collect_hdc_dir_files "pstore" "/sys/fs/pstore" "pstore" 32 1048576 "all"
    collect_hdc_dir_files "tmp_logs" "/tmp" "recovery" 16 1048576 "log_or_txt"
    collect_hdc_dir_files "faultlogger" "/data/log/faultlog/faultlogger" "data/faultlogger" 32 524288 "all"
    collect_hdc_dir_files "hilog_files" "/data/log/hilog" "data/hilog" 16 524288 "log_or_txt"
    return 0
}

collect_via_acm_serial() {
    echo "[1/4] 正在通过 12d1:5000 ACM 救援串口 ($SERIAL_DEV) 握手并触发导出..."
    local acm_tgz="$STAGE_ROOT/acm_bundle.tar.gz"
    local acm_log="$STAGE_ROOT/acm_session.txt"
    if ! python3 -B - "$SERIAL_DEV" "$acm_tgz" "$acm_log" <<'PY'
import base64, errno, fcntl, hashlib, os, platform, re, select, struct, sys, termios, time

dev_path, out_tgz, log_path = sys.argv[1], sys.argv[2], sys.argv[3]
fd = os.open(dev_path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)

def log(msg: str) -> None:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(msg + "\n")

def write_all(wfd: int, data: bytes, timeout_s: float = 5.0) -> None:
    off = 0
    dl = time.monotonic() + timeout_s
    while off < len(data):
        try:
            w = os.write(wfd, data[off:])
            if w > 0:
                off += w
                continue
        except OSError as e:
            if e.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                raise
        rem = dl - time.monotonic()
        if rem <= 0:
            raise TimeoutError("serial write timeout")
        select.select([], [wfd], [], min(0.1, rem))

try:
    try:
        attrs = termios.tcgetattr(fd)
        attrs[0] &= ~(termios.IGNBRK | termios.BRKINT | termios.PARMRK | termios.ISTRIP |
                      termios.INLCR | termios.IGNCR | termios.ICRNL | termios.IXON)
        attrs[1] &= ~termios.OPOST
        attrs[2] &= ~(termios.CSIZE | termios.PARENB)
        attrs[2] |= termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] &= ~(termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG | termios.IEXTEN)
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
    except termios.error:
        pass

    try:
        default_tiocmbis = 0x8004746C if platform.system() == "Darwin" else 0x5416
        TIOCMBIS = getattr(termios, "TIOCMBIS", default_tiocmbis)
        TIOCM_DTR = getattr(termios, "TIOCM_DTR", 0x002)
        TIOCM_RTS = getattr(termios, "TIOCM_RTS", 0x004)
        fcntl.ioctl(fd, TIOCMBIS, struct.pack("I", TIOCM_DTR | TIOCM_RTS))
    except OSError:
        pass

    def drain(dur: float) -> str:
        end = time.monotonic() + dur
        chunks = []
        while time.monotonic() < end:
            r, _, _ = select.select([fd], [], [], max(0.02, end - time.monotonic()))
            if not r:
                continue
            try:
                b = os.read(fd, 8192)
                if not b:
                    break
                chunks.append(b)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                break
        return b"".join(chunks).decode("utf-8", errors="replace")

    def read_until(markers, timeout_s: float, regex_stop=None, initial_txt: str = "") -> str:
        end = time.monotonic() + timeout_s
        buf = bytearray(initial_txt.encode("utf-8"))
        while True:
            txt = buf.decode("utf-8", errors="replace")
            if markers and any(m in txt for m in markers):
                return txt
            if regex_stop is not None and regex_stop.search(txt):
                return txt
            rem = end - time.monotonic()
            if rem <= 0:
                return txt
            r, _, _ = select.select([fd], [], [], min(0.25, max(0.02, rem)))
            if not r:
                continue
            try:
                b = os.read(fd, 16384)
                if not b:
                    break
                buf.extend(b)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                break
        return buf.decode("utf-8", errors="replace")

    pre = drain(0.15)
    if "Enter 6-digit Recovery PIN" in pre:
        log("STATUS=RECOVERY_PIN_LOCKED_BANNER")
        print("错误: Recovery 已开启 6 位恢复密码，请先在手机屏幕解锁后再重新采集。", file=sys.stderr)
        sys.exit(3)

    write_all(fd, b"\r\nprintf '__DIJUN_ACM_%s__\\n' PROBE_OK\r\n")
    probe = read_until(["__DIJUN_ACM_PROBE_OK__", "Enter 6-digit Recovery PIN"], 2.5, initial_txt=pre)
    log(f"probe_len={len(probe)}")

    if "Enter 6-digit Recovery PIN" in probe:
        log("STATUS=RECOVERY_PIN_LOCKED")
        print("错误: Recovery 已开启 6 位恢复密码，请先在手机屏幕解锁后再重新采集。", file=sys.stderr)
        sys.exit(3)

    if "__DIJUN_ACM_PROBE_OK__" in probe:
        cmd = (
            b"if [ -x /bin/export-fault-bundle ]; then "
            b"/bin/export-fault-bundle --try-mount-data-ro --no-mirror --base64; "
            b"else /sbin/dijun-recovery --export-fault-bundle --try-mount-data-ro --no-mirror --base64; fi\r\n"
        )
        write_all(fd, cmd)
        done_re = re.compile(r"DIJUN_FAULT_EXPORT_DONE rc=(-?\d+)\s*[\r\n]")
        resp = read_until(None, 120.0, regex_stop=done_re)
        log("mode=recovery_acm_shell")
        m_done = done_re.search(resp)
        if not m_done or int(m_done.group(1)) != 0:
            log("STATUS=ACM_EXPORT_FAIL")
            print("错误: Recovery ACM 串口导出命令未返回 rc=0。", file=sys.stderr)
            sys.exit(4)
        b_start = resp.find("===DIJUN_FAULT_BUNDLE_B64_BEGIN===")
        m_end = re.search(r"===DIJUN_FAULT_BUNDLE_B64_END sha256=([0-9a-fA-F]{64}) bytes=(\d+)===", resp)
        if b_start < 0 or not m_end:
            log("STATUS=ACM_B64_FRAME_MISSING")
            print("错误: ACM 串口未收到完整的 base64 归档帧。", file=sys.stderr)
            sys.exit(5)
        b64_body = resp[b_start + len("===DIJUN_FAULT_BUNDLE_B64_BEGIN==="):m_end.start()]
        b64_clean = "".join(ch for ch in b64_body if ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
        payload = base64.b64decode(b64_clean, validate=False)
        exp_sha = m_end.group(1).lower()
        exp_bytes = int(m_end.group(2))
        got_sha = hashlib.sha256(payload).hexdigest()
        if len(payload) != exp_bytes or got_sha != exp_sha:
            log(f"STATUS=ACM_SHA_MISMATCH exp={exp_sha}/{exp_bytes} got={got_sha}/{len(payload)}")
            print(f"错误: ACM 串口传输校验失败 (期望 {exp_bytes}B/{exp_sha[:12]} 实得 {len(payload)}B/{got_sha[:12]})。", file=sys.stderr)
            sys.exit(6)
        with open(out_tgz, "wb") as wf:
            wf.write(payload)
        log(f"STATUS=OK bytes={len(payload)} sha256={got_sha}")
        sys.exit(0)

    write_all(fd, b"PING\n")
    s1 = read_until(["PONG", "DIJUNSERIAL"], 1.5)
    if "PONG" in s1 or "DIJUNSERIAL" in s1:
        log("STATUS=STAGE1_DIJUNSERIAL_DETECTED")
        print("提示: 检测到 Stage-1 早期救援串口 (DIJUNSERIAL)，请先进入 PaeoniaOS Recovery 或等待系统开机。", file=sys.stderr)
        sys.exit(10)

    log("STATUS=ACM_NO_INTERACTIVE_SHELL")
    print("提示: 该 ACM 串口未响应 Recovery 交互指令 (请改用 HDC 模式)。", file=sys.stderr)
    sys.exit(11)
finally:
    os.close(fd)
PY
    then
        return 1
    fi

    echo "[2/4] ACM 串口传输校验通过，正在解包并进行电脑端二次脱敏复核..."
    cp "$acm_log" "$RAW_DIR/acm_session.txt"
    python3 -B "$SANITIZER_PY" --helper extract-tgz "$acm_tgz" "$RAW_DIR/from_recovery"
    return 0
}

# === Main Transport Dispatch ===
HAS_HDC=0
if detect_hdc_bin && detect_hdc_target; then
    HAS_HDC=1
fi
HAS_ACM=0
if detect_acm_serial; then
    HAS_ACM=1
fi

TRANSPORT_USED=""
if [[ "$MODE" == "recovery" ]]; then
    if [[ "$PREFER_SERIAL" -eq 1 && "$HAS_ACM" -eq 1 ]]; then
        collect_via_acm_serial
        TRANSPORT_USED="acm_serial:$SERIAL_DEV"
    elif [[ "$HAS_HDC" -eq 1 ]]; then
        collect_via_hdc_recovery
        TRANSPORT_USED="hdc:$TARGET"
    elif [[ "$HAS_ACM" -eq 1 ]]; then
        collect_via_acm_serial
        TRANSPORT_USED="acm_serial:$SERIAL_DEV"
    else
        echo "错误: 未检测到在线的 HDC 设备，也未检测到 12d1:5000 / 12d1:5001 ACM 救援串口。" >&2
        echo "请确认手机已进入 PaeoniaOS Recovery 并连接数据线。" >&2
        exit 1
    fi
else
    if [[ "$HAS_HDC" -eq 1 ]]; then
        collect_via_hdc_system
        TRANSPORT_USED="hdc:$TARGET"
    elif [[ "$HAS_ACM" -eq 1 ]]; then
        echo "提示: 未检测到在线 HDC，自动检测到 12d1:5000 救援串口 ($SERIAL_DEV)，切换至 Recovery 串口导出..."
        MODE="recovery"
        collect_via_acm_serial
        TRANSPORT_USED="acm_serial:$SERIAL_DEV"
    else
        echo "错误: 未检测到在线的 HDC 设备或 12d1:5000 ACM 串口。" >&2
        echo "若系统正常开机，请开启 USB 调试并确认 hdc list targets 可见；若无法开机，请进入 PaeoniaOS Recovery 后重试。" >&2
        exit 1
    fi
fi

# === Mandatory Pure-Local 22-Category Sanitization + SUMMARY.txt ===
echo "[3/4] 正在执行强制本地 22 类敏感信息脱敏并生成 SUMMARY.txt..."
SAN_SUMMARY="$SAN_DIR/SANITIZE-SUMMARY.txt"
SAN_OVERVIEW="$SAN_DIR/SUMMARY.txt"
SAN_REPORT="$(python3 -B "$SANITIZER_PY" \
    --input "$RAW_DIR" \
    --output "$SAN_DIR" \
    --summary "$SAN_SUMMARY" \
    --summary-overview "$SAN_OVERVIEW" \
    --mode-label "$MODE" \
    --transport-label "$TRANSPORT_USED")"
echo "      $SAN_REPORT"
if [[ -f "$SAN_DIR/from_recovery/SANITIZE-SUMMARY.txt" ]]; then
    DEV_SAN_NOTE="$(python3 -B "$SANITIZER_PY" --helper merge-recovery-summary "$SAN_SUMMARY" "$SAN_DIR/from_recovery/SANITIZE-SUMMARY.txt")"
    [[ -n "$DEV_SAN_NOTE" ]] && echo "      Recovery 设备端脱敏计数: $DEV_SAN_NOTE (电脑端二次复核通过)"
fi

if [[ -f "$TEMPLATE_TXT" ]]; then
    cp "$TEMPLATE_TXT" "$SAN_DIR/FEEDBACK-TEMPLATE.txt"
else
    python3 -B "$SANITIZER_PY" --helper write-template "$SAN_DIR/FEEDBACK-TEMPLATE.txt"
fi

# === Package Final Archive (.tar.gz or .zip) ===
TS="$(date -u +%Y%m%d_%H%M%S)"
ARCHIVE_NAME="dijun_logs_${MODE}_${TS}.${FORMAT}"
ARCHIVE_PATH="$OUT_DIR_ABS/$ARCHIVE_NAME"
echo "[4/4] 正在打包脱敏故障归档: $ARCHIVE_PATH ..."

PACK_INFO="$(python3 -B "$SANITIZER_PY" --helper pack-archive "$SAN_DIR" "$ARCHIVE_PATH" "$FORMAT" "$MODE" "$TRANSPORT_USED")"

cp "$SAN_SUMMARY" "$OUT_DIR_ABS/SANITIZE-SUMMARY.txt"
cp "$SAN_OVERVIEW" "$OUT_DIR_ABS/SUMMARY.txt"
cp "$SAN_DIR/FEEDBACK-TEMPLATE.txt" "$OUT_DIR_ABS/FEEDBACK-TEMPLATE.txt"

echo ""
echo "================ 采集与脱敏完成 ================"
echo "$PACK_INFO"
echo "总览首页报告: $OUT_DIR_ABS/SUMMARY.txt"
echo "脱敏统计报告: $OUT_DIR_ABS/SANITIZE-SUMMARY.txt"
echo "群内反馈模板: $OUT_DIR_ABS/FEEDBACK-TEMPLATE.txt"
echo ""
cat "$OUT_DIR_ABS/FEEDBACK-TEMPLATE.txt"
echo "================================================"
