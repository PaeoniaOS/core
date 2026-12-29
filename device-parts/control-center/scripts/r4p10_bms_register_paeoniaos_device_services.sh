#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Zero-side-effect preserve-/data upgrade helper for PaeoniaOSDeviceServices.hap (R4P10-r5)
#
# Purpose:
#   On preserve-/data upgrades from older builds carrying com.dijun.control, BMS may
#   retain the legacy bundle registration instead of auto-scanning the renamed prebuilt
#   /system/app/PaeoniaOSDeviceServices/PaeoniaOSDeviceServices.hap.
#   This helper runs strictly on-demand in a live maintenance window (NEVER during clean
#   wipe OOBE), unregisters legacy com.dijun.control only after verifying the new HAP
#   exists on disk, and registers org.paeoniaos.device.services via standard `bm` commands.
#
# Usage (on device as root/shell):
#   sh r4p10_bms_register_paeoniaos_device_services.sh --dry-run
#   sh r4p10_bms_register_paeoniaos_device_services.sh --apply
#   sh r4p10_bms_register_paeoniaos_device_services.sh --verify-only

set -eu

MODE="dry-run"
BM_BIN="bm"
HAP_PATH="/system/app/PaeoniaOSDeviceServices/PaeoniaOSDeviceServices.hap"
OLD_BUNDLE="com.dijun.control"
NEW_BUNDLE="org.paeoniaos.device.services"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)     MODE="dry-run"; shift ;;
        --apply)       MODE="apply"; shift ;;
        --verify-only) MODE="verify-only"; shift ;;
        --bm)          BM_BIN="$2"; shift 2 ;;
        --hap)         HAP_PATH="$2"; shift 2 ;;
        -h|--help)
            printf 'Usage: %s [--dry-run|--apply|--verify-only] [--bm PATH] [--hap PATH]\n' "$0"
            exit 0
            ;;
        *)
            printf 'BMS_REGISTER_FAIL reason=unknown_arg arg=%s\n' "$1" >&2
            exit 2
            ;;
    esac
done

if [ ! -f "${HAP_PATH}" ] || [ ! -r "${HAP_PATH}" ]; then
    printf 'BMS_REGISTER_FAIL reason=hap_missing path=%s\n' "${HAP_PATH}"
    exit 1
fi

if ! command -v "${BM_BIN}" >/dev/null 2>&1; then
    printf 'BMS_REGISTER_FAIL reason=bm_missing bin=%s\n' "${BM_BIN}"
    exit 1
fi

if ! dump_all="$("${BM_BIN}" dump -a 2>&1)"; then
    printf '[BMS-HELPER] ERROR: %s dump -a failed: %s\n' "${BM_BIN}" "${dump_all}" >&2
    printf 'BMS_REGISTER_FAIL reason=bm_dump_failed stage=pre\n'
    exit 1
fi
has_old=0
has_new=0
if printf '%s\n' "${dump_all}" | grep -qE "(^|[[:space:]])${OLD_BUNDLE}([[:space:]]|$)"; then
    has_old=1
fi
if printf '%s\n' "${dump_all}" | grep -qE "(^|[[:space:]])${NEW_BUNDLE}([[:space:]]|$)"; then
    has_new=1
fi

printf '[BMS-HELPER] mode=%s hap=%s has_old=%d has_new=%d\n' \
    "${MODE}" "${HAP_PATH}" "${has_old}" "${has_new}"

if [ "${MODE}" = "dry-run" ]; then
    printf '[BMS-HELPER] dry-run plan: old_uninstall=%d new_install=%d (no state modified)\n' \
        "${has_old}" "$((1 - has_new))"
    printf 'BMS_REGISTER_DRYRUN_OK has_old=%d has_new=%d\n' "${has_old}" "${has_new}"
    exit 0
fi

if [ "${MODE}" = "verify-only" ]; then
    if [ "${has_old}" -eq 0 ] && [ "${has_new}" -eq 1 ]; then
        printf 'BMS_REGISTER_VERIFY_OK bundle=%s legacy_absent=1\n' "${NEW_BUNDLE}"
        exit 0
    fi
    printf 'BMS_REGISTER_VERIFY_FAIL has_old=%d has_new=%d\n' "${has_old}" "${has_new}"
    exit 1
fi

# --apply: strictly standard BMS IPC commands (zero direct DB mutation, zero clean-wipe impact)
legacy_uninstalled=0
if [ "${has_old}" -eq 1 ]; then
    printf '[BMS-HELPER] Uninstalling legacy %s ...\n' "${OLD_BUNDLE}"
    if "${BM_BIN}" uninstall -n "${OLD_BUNDLE}" >/dev/null 2>&1; then
        legacy_uninstalled=1
    else
        printf '[BMS-HELPER] WARN: uninstall %s returned non-zero; proceeding with install check\n' "${OLD_BUNDLE}" >&2
    fi
fi

if [ "${has_new}" -eq 0 ] || [ "${has_old}" -eq 1 ]; then
    printf '[BMS-HELPER] Registering %s from %s ...\n' "${NEW_BUNDLE}" "${HAP_PATH}"
    if ! "${BM_BIN}" install -p "${HAP_PATH}" -r; then
        if [ "${legacy_uninstalled}" -eq 1 ]; then
            printf '[BMS-HELPER] RECOVERY HINT: legacy %s was already uninstalled before install failed; %s remains on disk. Retry: %s install -p %s -r\n' \
                "${OLD_BUNDLE}" "${HAP_PATH}" "${BM_BIN}" "${HAP_PATH}" >&2
        fi
        printf 'BMS_REGISTER_FAIL reason=bm_install_failed legacy_uninstalled=%d\n' "${legacy_uninstalled}"
        exit 1
    fi
fi

if ! post_all="$("${BM_BIN}" dump -a 2>&1)"; then
    printf '[BMS-HELPER] ERROR: %s dump -a failed after install: %s\n' "${BM_BIN}" "${post_all}" >&2
    printf 'BMS_REGISTER_FAIL reason=bm_dump_failed stage=post\n'
    exit 1
fi
post_old=0
post_new=0
if printf '%s\n' "${post_all}" | grep -qE "(^|[[:space:]])${OLD_BUNDLE}([[:space:]]|$)"; then
    post_old=1
fi
if printf '%s\n' "${post_all}" | grep -qE "(^|[[:space:]])${NEW_BUNDLE}([[:space:]]|$)"; then
    post_new=1
fi

if [ "${post_old}" -eq 0 ] && [ "${post_new}" -eq 1 ]; then
    printf 'BMS_REGISTER_OK bundle=%s legacy_cleared=1\n' "${NEW_BUNDLE}"
    exit 0
fi

printf 'BMS_REGISTER_FAIL reason=post_verify_mismatch post_old=%d post_new=%d\n' "${post_old}" "${post_new}"
exit 1
