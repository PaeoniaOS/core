#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# P3-2C Open-Source GPU Triad SHA-256 verification and A/B guide helper.
# Strictly POSIX/toybox compatible (zero bashisms, zero recursive-remove, zero /vendor writes).
# No binary .so files are committed into Git; pass external artifact paths explicitly.
set -eu

CMD="${1:-ab-help}"
if [ "$CMD" = "-h" ] || [ "$CMD" = "--help" ]; then
    printf "Usage: %s [ab-help|verify <panvk_dir> [angle_dir]]\n" "$0"
    exit 0
fi

PANVK_NAME="libvulkan_panfrost.so"
PANVK_SIZE="14563264"
PANVK_SHA256="eab2c3276e98b6c9d920fc17f3c0638cf63f47b761ea66d7a3f6f3c7a5f9eacc"

EGL_NAME="libEGL_angle.so"
EGL_SIZE="38568"
EGL_SHA256="01db4dbbf97bc3b46198b6aab0bb25b02d16ceb8086c0a714555461e392b90f7"

GLES_NAME="libGLESv2_angle.so"
GLES_SIZE="6215752"
GLES_SHA256="cc3bbced41b56b8b93bdbc4fc174027b1167de8aabd1a55deb5e652394707f97"

log() {
    printf '[oss-gpu-triad] %s\n' "$*"
}

file_size_bytes() {
    wc -c < "$1" | tr -d ' \t\r\n'
}

file_sha256() {
    sha256sum -- "$1" | awk '{print $1}'
}

verify_one() {
    label="$1"
    path="$2"
    exp_size="$3"
    exp_sha="$4"

    if [ ! -f "$path" ] || [ -L "$path" ]; then
        log "FAIL missing or symlink: $label ($path)"
        return 1
    fi
    got_size="$(file_size_bytes "$path")"
    if [ "$got_size" != "$exp_size" ]; then
        log "FAIL size mismatch: $label got=$got_size exp=$exp_size"
        return 1
    fi
    got_sha="$(file_sha256 "$path")"
    if [ "$got_sha" != "$exp_sha" ]; then
        log "FAIL sha256 mismatch: $label got=$got_sha exp=$exp_sha"
        return 1
    fi
    log "PASS $label size=$got_size sha256=$got_sha"
    return 0
}

do_verify() {
    panvk_dir="${1:-}"
    angle_dir="${2:-$panvk_dir}"
    if [ -z "$panvk_dir" ]; then
        printf 'Usage: %s verify <panvk_dir> [angle_dir]\n' "$0" >&2
        exit 2
    fi
    rc=0
    verify_one "$PANVK_NAME" "$panvk_dir/$PANVK_NAME" "$PANVK_SIZE" "$PANVK_SHA256" || rc=1
    verify_one "$EGL_NAME" "$angle_dir/$EGL_NAME" "$EGL_SIZE" "$EGL_SHA256" || rc=1
    verify_one "$GLES_NAME" "$angle_dir/$GLES_NAME" "$GLES_SIZE" "$GLES_SHA256" || rc=1
    if [ "$rc" -eq 0 ]; then
        log "VERIFY_ALL=PASS (3/3 R2 SHA-256 + size matched)"
    else
        log "VERIFY_ALL=FAIL"
    fi
    return "$rc"
}

stage_one() {
    src="$1"
    dst="$2"
    mode="$3"
    tmp="${dst}.stage_tmp.$$"
    cp -- "$src" "$tmp"
    chmod "$mode" "$tmp"
    mv -- "$tmp" "$dst"
}

do_stage() {
    panvk_dir="${1:-}"
    angle_dir="${2:-}"
    dest_root="${3:-}"
    if [ -z "$panvk_dir" ] || [ -z "$angle_dir" ] || [ -z "$dest_root" ]; then
        printf 'Usage: %s stage <panvk_dir> <angle_dir> <offline_dest_root>\n' "$0" >&2
        exit 2
    fi
    case "$dest_root" in
        /vendor|/vendor/*|/system|/system/*|/)
            log "FAIL refusing live system/vendor destination: $dest_root"
            return 1
            ;;
        /*)
            ;;
        *)
            log "FAIL destination must be an absolute offline path: $dest_root"
            return 1
            ;;
    esac
    case "$dest_root" in
        */../*|*/..|*/./*|*/.|*//*)
            log "FAIL refusing unsafe destination path: $dest_root"
            return 1
            ;;
    esac
    do_verify "$panvk_dir" "$angle_dir" || return 1
    mkdir -p -- "$dest_root/mali_hybris/fallback" "$dest_root/angle"
    stage_one "$panvk_dir/$PANVK_NAME" "$dest_root/mali_hybris/fallback/libvulkan_panfrost_fallback.so" 0644 || {
        rm -f -- "$dest_root/mali_hybris/fallback/libvulkan_panfrost_fallback.so.stage_tmp.$$"
        return 1
    }
    stage_one "$angle_dir/$EGL_NAME" "$dest_root/angle/$EGL_NAME" 0644 || {
        rm -f -- "$dest_root/angle/$EGL_NAME.stage_tmp.$$"
        return 1
    }
    stage_one "$angle_dir/$GLES_NAME" "$dest_root/angle/$GLES_NAME" 0644 || {
        rm -f -- "$dest_root/angle/$GLES_NAME.stage_tmp.$$"
        return 1
    }
    log "STAGE_ALL=PASS dest=$dest_root (offline layout verified; /vendor/lib64/libvulkan_panfrost.so untouched)"
}

do_show_paths() {
    cat <<'EOF'
Target read-only install paths (recommended for empty-/data steady state):
  WARNING: /vendor/lib64/libvulkan_panfrost.so is the dual-engine router shell
           (libvulkan_dijun_dual.so) and MUST NOT be overwritten by PanVK ICD!
  libvulkan_panfrost.so  -> /vendor/lib64/mali_hybris/fallback/libvulkan_panfrost_fallback.so
  libEGL_angle.so        -> /vendor/lib64/angle/libEGL_angle.so
  libGLESv2_angle.so     -> /vendor/lib64/angle/libGLESv2_angle.so

Optional debug hotbind paths (active ONLY when DIJUN_MALI_ALLOW_HOTBIND=1 and X_OK):
  libvulkan_panfrost.so  -> /data/vendor/dijun/mali_hybris/fallback/libvulkan_panfrost_fallback.so
  libEGL_angle.so        -> /data/vendor/dijun/mali_hybris/angle/libEGL_angle.so
  libGLESv2_angle.so     -> /data/vendor/dijun/mali_hybris/angle/libGLESv2_angle.so
EOF
}

do_ab_help() {
    cat <<'EOF'
Default baseline (/vendor/etc/dijun/gpu_engine.conf, MUST remain unchanged):
  default=mali
  auto_fallback=0
  trace=0

Per-process A/B grayscale switch (/data/vendor/dijun/gpu_engine.conf, mode 0644):
  default=mali
  auto_fallback=1
  trace=0
  angle_proc=render_service
  angle_proc=com.ohos.browser*
  panvk_proc=vulkan_test_app
  proc=com.ohos.browser.legacy:mali

Strict Fail-Closed test (refuses Mali fallback if any open-source .so is missing):
  default=mali
  auto_fallback=0
  angle_proc=target_proc

Recommended environment variables when validating ANGLE-on-PanVK:
  DIJUN_ANGLE_DIRECT_PANVK=1
  DIJUN_ANGLE_VULKAN_LIB=/vendor/lib64/mali_hybris/fallback/libvulkan_panfrost_fallback.so
  DIJUN_PANVK_ALLOW_AFBC=1

Instant single-line rollback to closed-source Mali-Hybris:
  printf 'default=mali\nauto_fallback=0\ntrace=0\n' > /data/vendor/dijun/gpu_engine.conf
  chmod 0644 /data/vendor/dijun/gpu_engine.conf
EOF
}

case "$CMD" in
    verify)
        shift || true
        do_verify "$@"
        ;;
    stage)
        shift || true
        do_stage "$@"
        ;;
    show-paths)
        do_show_paths
        ;;
    ab-help)
        do_ab_help
        ;;
    *)
        printf 'Usage: %s {verify <panvk_dir> [angle_dir]|stage <panvk_dir> <angle_dir> <offline_dest_root>|show-paths|ab-help}\n' "$0" >&2
        exit 2
        ;;
esac
