#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Safe 5-second visual CIT single-LED CCT calibration script for dijun SGM37864.
#
# Electrical safety invariants:
#   - Strictly 20 mA per channel (4% of 500 mA total budget), never > 250 mA/ch.
#   - Holds dijun_torch.lock via non-blocking flock mutex across hardware writes.
#   - Strict explicit power order:
#       ON : power="1" -> dual_curr="<l1> <l2>" -> torch_en="1 <e1> 2 <e2>"
#       OFF: dual_curr="0 0" -> torch_en="1 0 2 0" -> power="0"
#   - trap EXIT/INT/TERM/HUP unconditionally executes OFF in the exact order above.
#   - Zero fabrication: torch_dual_cct_verified=1 is written ONLY after explicit user
#     confirmation (confirm_dual=1) with polarity 0 or 1.

set -eu

SYSFS_DIR="/sys/kernel/xrisp/xrisp_flash"
CAM_STATE="/data/vendor/dijun/camera_active.state"
LOCK_FILE="/data/vendor/dijun/dijun_torch.lock"
CONF_OUT="/data/vendor/dijun/torch_capability.conf"
DRY_RUN=0
CONFIRM_DUAL=""
POLARITY=""
LED_MA=20
T1="${CIT_STEP_DELAY_1:-2}"
TG="${CIT_STEP_DELAY_GAP:-0.5}"
T2="${CIT_STEP_DELAY_2:-2}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --sysfs-dir)
            [ "$#" -ge 2 ] || { echo "ERR missing value for --sysfs-dir" >&2; exit 2; }
            SYSFS_DIR="$2"
            shift 2
            ;;
        --camera-state)
            [ "$#" -ge 2 ] || { echo "ERR missing value for --camera-state" >&2; exit 2; }
            CAM_STATE="$2"
            shift 2
            ;;
        --lock-file)
            [ "$#" -ge 2 ] || { echo "ERR missing value for --lock-file" >&2; exit 2; }
            LOCK_FILE="$2"
            shift 2
            ;;
        --conf-out)
            [ "$#" -ge 2 ] || { echo "ERR missing value for --conf-out" >&2; exit 2; }
            CONF_OUT="$2"
            shift 2
            ;;
        --confirm-dual)
            [ "$#" -ge 2 ] || { echo "ERR missing value for --confirm-dual" >&2; exit 2; }
            CONFIRM_DUAL="$2"
            shift 2
            ;;
        --polarity)
            [ "$#" -ge 2 ] || { echo "ERR missing value for --polarity" >&2; exit 2; }
            POLARITY="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            echo "Usage: cit_torch_dual_cct_5s.sh [--sysfs-dir DIR] [--camera-state FILE] [--lock-file FILE] [--conf-out FILE] [--confirm-dual 0|1] [--polarity 0|1] [--dry-run]"
            exit 0
            ;;
        *)
            echo "ERR unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

case "$CONFIRM_DUAL" in
    ""|0|1) ;;
    *) echo "ERR --confirm-dual must be 0 or 1" >&2; exit 2 ;;
esac
case "$POLARITY" in
    ""|0|1) ;;
    *) echo "ERR --polarity must be 0 or 1" >&2; exit 2 ;;
esac

# Bounded delay sanity check (max 3s per pulse)
case "$T1" in 0|0.*|1|1.*|2|2.*|3) ;; *) echo "ERR invalid CIT_STEP_DELAY_1=$T1" >&2; exit 2 ;; esac
case "$TG" in 0|0.*|1|1.*) ;; *) echo "ERR invalid CIT_STEP_DELAY_GAP=$TG" >&2; exit 2 ;; esac
case "$T2" in 0|0.*|1|1.*|2|2.*|3) ;; *) echo "ERR invalid CIT_STEP_DELAY_2=$T2" >&2; exit 2 ;; esac

DUAL_NODE="${SYSFS_DIR}/xrisp_flash_torch_dual_curr"
EN_NODE="${SYSFS_DIR}/xrisp_flash_torch_en"
PWR_NODE="${SYSFS_DIR}/xrisp_flash_power"

POWERED_HERE=0
LIT_ANY=0
LOCK_HELD=0
CLEANED=0

write_node() {
    node="$1"
    val="$2"
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] write ${node} <- '${val}'"
        return 0
    fi
    printf '%s\n' "$val" > "$node"
}

read_dual_node() {
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "0 0"
        return 0
    fi
    if [ -r "$DUAL_NODE" ]; then
        tr '\n' ' ' < "$DUAL_NODE" | sed 's/[[:space:]]*$//'
    else
        echo "unreadable"
    fi
}

check_camera_idle() {
    if [ ! -f "$CAM_STATE" ] || [ ! -r "$CAM_STATE" ]; then
        return 0
    fi
    cam_norm="$(tr -d ' \t\r\n' < "$CAM_STATE" 2>/dev/null || true)"
    case "$cam_norm" in
        1|active=1)
            echo "ERR camera is active (${CAM_STATE}), refusing torch CIT" >&2
            exit 16
            ;;
    esac
    # Multi-line key=value strict match (catches 'active = 1', ignores 'active=10' or '100')
    if grep -Eq '^[[:space:]]*active[[:space:]]*=[[:space:]]*1[[:space:]]*$' "$CAM_STATE" 2>/dev/null; then
        echo "ERR camera is active (${CAM_STATE}), refusing torch CIT" >&2
        exit 16
    fi
}

power_on_pulse() {
    led1="$1"
    led2="$2"
    en1=0
    en2=0
    [ "$led1" -gt 0 ] && en1=1
    [ "$led2" -gt 0 ] && en2=1
    LIT_ANY=1
    POWERED_HERE=1
    write_node "$PWR_NODE" "1"
    write_node "$DUAL_NODE" "${led1} ${led2}"
    write_node "$EN_NODE" "1 ${en1} 2 ${en2}"
}

power_off_pulse() {
    if [ "$DRY_RUN" -eq 1 ]; then
        write_node "$DUAL_NODE" "0 0"
        write_node "$EN_NODE" "1 0 2 0"
        write_node "$PWR_NODE" "0"
        POWERED_HERE=0
        LIT_ANY=0
        return 0
    fi
    # Strict shutoff order: dual_curr="0 0" -> torch_en="1 0 2 0" -> power="0"
    if [ -w "$DUAL_NODE" ]; then
        printf '0 0\n' > "$DUAL_NODE" 2>/dev/null || true
    fi
    if [ -w "$EN_NODE" ]; then
        printf '1 0 2 0\n' > "$EN_NODE" 2>/dev/null || true
    fi
    if [ "$POWERED_HERE" -eq 1 ] && [ -w "$PWR_NODE" ]; then
        printf '0\n' > "$PWR_NODE" 2>/dev/null || true
        POWERED_HERE=0
    fi
    LIT_ANY=0
}

cleanup() {
    rc=$?
    if [ "$CLEANED" -eq 1 ]; then
        exit "$rc"
    fi
    CLEANED=1
    if [ "$DRY_RUN" -eq 0 ] && { [ "$LIT_ANY" -eq 1 ] || [ "$POWERED_HERE" -eq 1 ]; }; then
        power_off_pulse
        rb="$(read_dual_node)"
        echo "[CIT] trap cleanup dual_readback='${rb}'"
    fi
    if [ "$LOCK_HELD" -eq 1 ]; then
        exec 9>&- 2>/dev/null || true
        LOCK_HELD=0
    fi
    exit "$rc"
}

trap cleanup EXIT INT TERM HUP

check_camera_idle

if [ "$DRY_RUN" -eq 0 ]; then
    for nd in "$PWR_NODE" "$DUAL_NODE" "$EN_NODE"; do
        if [ ! -e "$nd" ] || [ ! -w "$nd" ]; then
            echo "ERR missing or unwritable flash node: ${nd}" >&2
            exit 19
        fi
    done
    lock_dir="$(dirname "$LOCK_FILE")"
    mkdir -p "$lock_dir"
    if ! command -v flock >/dev/null 2>&1; then
        echo "ERR flock unavailable; refusing unlocked torch CIT" >&2
        exit 19
    fi
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        echo "ERR torch lock busy (${LOCK_FILE}); aborting CIT" >&2
        exec 9>&- 2>/dev/null || true
        exit 11
    fi
    LOCK_HELD=1
    # Re-check camera occupancy under lock to prevent TOCTOU race
    check_camera_idle
fi

echo "[CIT] start 5s dual-LED visual calibration (${LED_MA} mA/ch, dry_run=${DRY_RUN})"

echo "[CIT] Step 1/4: LED1 = ${LED_MA} mA, LED2 = 0 mA (${T1}s) -> observe color"
power_on_pulse "$LED_MA" 0
sleep "$T1"

echo "[CIT] Step 2/4: OFF (${TG}s)"
power_off_pulse
sleep "$TG"

echo "[CIT] Step 3/4: LED1 = 0 mA, LED2 = ${LED_MA} mA (${T2}s) -> observe color"
power_on_pulse 0 "$LED_MA"
sleep "$T2"

echo "[CIT] Step 4/4: OFF & verify balanced return to 0 0"
power_off_pulse
rb_final="$(read_dual_node)"
echo "[CIT] final dual_readback='${rb_final}'"
if [ "$DRY_RUN" -eq 0 ] && [ "$rb_final" != "0 0" ]; then
    echo "ERR dual_readback is '${rb_final}', expected '0 0'" >&2
    exit 5
fi
echo "[CIT] explicit power sequence completed (power=1 -> dual_curr -> torch_en, OFF dual_curr=0 0 -> torch_en=0 -> power=0)"

if [ -z "$CONFIRM_DUAL" ]; then
    if [ -t 0 ]; then
        printf 'Did LED1 and LED2 show distinct cool/warm colors? (1=yes, 0=no/unsure): '
        read -r ans_dual || ans_dual="0"
        case "$ans_dual" in
            1|y|Y|yes|YES) CONFIRM_DUAL="1" ;;
            *) CONFIRM_DUAL="0" ;;
        esac
    else
        CONFIRM_DUAL="0"
    fi
fi

if [ "$CONFIRM_DUAL" = "1" ] && [ -z "$POLARITY" ]; then
    if [ -t 0 ]; then
        printf 'Polarity (0: LED1=cool/LED2=warm, 1: LED1=warm/LED2=cool): '
        read -r ans_pol || ans_pol=""
        case "$ans_pol" in
            0|1) POLARITY="$ans_pol" ;;
            *) echo "ERR invalid polarity '${ans_pol}', keeping dual_cct_verified=0" >&2; CONFIRM_DUAL="0"; POLARITY="0" ;;
        esac
    else
        echo "ERR --polarity 0|1 required when --confirm-dual 1 non-interactively; keeping unverified" >&2
        CONFIRM_DUAL="0"
        POLARITY="0"
    fi
fi

if [ "$CONFIRM_DUAL" != "1" ]; then
    echo "[CIT] NOT confirmed as dual-CCT; keeping torch_dual_cct_verified=0 (zero fabrication)"
    if [ -n "$CONF_OUT" ] && [ "$DRY_RUN" -eq 0 ] && [ ! -e "$CONF_OUT" ]; then
        conf_dir="$(dirname "$CONF_OUT")"
        mkdir -p "$conf_dir"
        tmp_f="${CONF_OUT}.tmp.$$"
        printf 'torch_dual_cct_verified=0\nled_polarity=0\n' > "$tmp_f"
        chmod 0644 "$tmp_f"
        mv -f "$tmp_f" "$CONF_OUT"
        echo "[CIT] wrote unverified default to ${CONF_OUT}"
    fi
    exit 0
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] would write torch_dual_cct_verified=1 led_polarity=${POLARITY} to ${CONF_OUT}"
    exit 0
fi

conf_dir="$(dirname "$CONF_OUT")"
mkdir -p "$conf_dir"
tmp_f="${CONF_OUT}.tmp.$$"
printf 'torch_dual_cct_verified=1\nled_polarity=%s\n' "$POLARITY" > "$tmp_f"
chmod 0644 "$tmp_f"
mv -f "$tmp_f" "$CONF_OUT"
echo "[CIT] CONFIRMED: wrote torch_dual_cct_verified=1 led_polarity=${POLARITY} to ${CONF_OUT}"
exit 0
