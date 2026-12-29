#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Reversible hotbind deployment script for Mali-Hybris Dual-Engine GPU
# Strictly compatible with toybox/mksh/POSIX sh (no BRE pipe escape in grep, no bashisms, no recursive-remove).
# Safety: keeps Screen off (BRI=0) before/after operations; never writes to ro EROFS /vendor or super.
set -eu

CMD="${1:-status}"
if [ "$CMD" = "-h" ] || [ "$CMD" = "--help" ]; then
    printf "Usage: %s [status|apply|rollback|p3-apply|p3-rollback] [--dry-run]\n" "$0"
    exit 0
fi
DRY_RUN=0
for arg in "$@"; do
    if [ "$arg" = "--dry-run" ]; then
        DRY_RUN=1
    fi
done
if [ "$CMD" = "--dry-run" ]; then
    CMD="status"
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PKG_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
DEV_STAGE="/data/vendor/dijun/mali_hybris"
DEV_LIB="$DEV_STAGE/lib64"
DEV_OS4_LIB="$DEV_STAGE/os4_lib64"
DEV_ANGLE_DIR="$DEV_STAGE/angle"
DEV_FB_DIR="$DEV_STAGE/fallback"
DEV_SANDBOX_FB_DIR="/dev/dijun_gpu_fb"
DEV_SENTINEL_DIR="$DEV_STAGE/sentinels"
DEV_CONF="/data/vendor/dijun/gpu_engine.conf"
DEV_CONF_BAK="$DEV_STAGE/gpu_engine.conf.p3_backup"
DEV_CONF_ABSENT="$DEV_STAGE/gpu_engine.conf.p3_was_absent"
DEV_AUTOFB_LIST="/data/vendor/dijun/gpu_auto_fallback.list"
DEV_AUTOFB_BAK="$DEV_STAGE/gpu_auto_fallback.list.p3_backup"
DEV_AUTOFB_ABSENT="$DEV_STAGE/gpu_auto_fallback.list.p3_was_absent"
DEV_GRAYSCALE_CONF="$DEV_STAGE/configs/gpu_engine_p3_grayscale.conf"
DEV_P3_PROBE="$DEV_STAGE/dijun_mali_p3_dlopen_probe"

DEV_EGL="/vendor/lib64/passthrough/libEGL_impl.so"
DEV_EGL_FB="$DEV_FB_DIR/libEGL_panvk_fallback.so"
DEV_EGL_SB_FB="$DEV_SANDBOX_FB_DIR/libEGL_panvk_fallback.so"

DEV_GLESV2="/vendor/lib64/passthrough/libGLESv2_impl.so"
DEV_GLESV2_FB="$DEV_FB_DIR/libGLESv2_panvk_fallback.so"
DEV_GLESV2_SB_FB="$DEV_SANDBOX_FB_DIR/libGLESv2_panvk_fallback.so"

DEV_GLESV3="/vendor/lib64/passthrough/libGLESv3_impl.so"
DEV_GLESV3_FB="$DEV_FB_DIR/libGLESv3_panvk_fallback.so"
DEV_GLESV3_SB_FB="$DEV_SANDBOX_FB_DIR/libGLESv3_panvk_fallback.so"

DEV_VK_PANVK="/vendor/lib64/libvulkan_panfrost.so"
DEV_VK_FB="$DEV_FB_DIR/libvulkan_panfrost_fallback.so"
DEV_VK_SB_FB="$DEV_SANDBOX_FB_DIR/libvulkan_panfrost_fallback.so"

BRI_NODE="/sys/class/backlight/panel0-backlight/brightness"

log() {
    printf '[hotbind-mali-dual] %s\n' "$*"
}

run_cmd() {
    if [ "$DRY_RUN" = "1" ]; then
        printf '[DRY-RUN] %s\n' "$*"
        return 0
    fi
    eval "$@"
}

ensure_bri_zero() {
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: would enforce screen brightness 0 ($BRI_NODE)"
        return 0
    fi
    if [ -w "$BRI_NODE" ]; then
        printf '0' > "$BRI_NODE" 2>/dev/null || true
    fi
}

bind_with_backup() {
    stock_target="$1"
    fb_backup="$2"
    sb_backup="$3"
    dual_src="$4"
    if ! mount | grep -qaE " $fb_backup "; then
        touch "$fb_backup"
        mount -o bind "$stock_target" "$fb_backup"
    fi
    if ! mount | grep -qaE " $sb_backup "; then
        touch "$sb_backup"
        mount -o bind "$stock_target" "$sb_backup"
    fi
    if ! mount | grep -qaE " $stock_target "; then
        mount -o bind "$dual_src" "$stock_target"
    fi
}

clean_pending_sentinels() {
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: would clean *.pending sentinels under $DEV_SENTINEL_DIR"
        return 0
    fi
    if [ -d "$DEV_SENTINEL_DIR" ]; then
        for sf in "$DEV_SENTINEL_DIR"/*.pending; do
            if [ -f "$sf" ]; then
                rm -f "$sf"
            fi
        done
    fi
}

fix_stage_dac_perms() {
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: chmod 0755 /data/vendor/dijun $DEV_STAGE $DEV_LIB $DEV_OS4_LIB $DEV_ANGLE_DIR $DEV_FB_DIR $DEV_SENTINEL_DIR $DEV_STAGE/configs $DEV_STAGE/scripts $DEV_SANDBOX_FB_DIR"
        log "DRY-RUN: chmod 0755 $DEV_LIB/*.so $DEV_ANGLE_DIR/*.so, chmod 0644 $DEV_OS4_LIB/*.so $DEV_STAGE/configs/* $DEV_CONF, non-fatal chcon u:object_r:vendor_lib_file:s0"
        return 0
    fi
    chmod 0755 /data/vendor/dijun "$DEV_STAGE" "$DEV_LIB" "$DEV_OS4_LIB" "$DEV_FB_DIR" "$DEV_SENTINEL_DIR" 2>/dev/null || true
    for d in "$DEV_ANGLE_DIR" "$DEV_STAGE/configs" "$DEV_STAGE/scripts" "$DEV_SANDBOX_FB_DIR"; do
        if [ -d "$d" ]; then
            chmod 0755 "$d" 2>/dev/null || true
        fi
    done
    for f in "$DEV_LIB"/*.so; do
        if [ -f "$f" ]; then
            chmod 0755 "$f" 2>/dev/null || true
            chcon u:object_r:vendor_lib_file:s0 "$f" 2>/dev/null || true
        fi
    done
    if [ -d "$DEV_ANGLE_DIR" ]; then
        for f in "$DEV_ANGLE_DIR"/*.so; do
            if [ -f "$f" ]; then
                chmod 0755 "$f" 2>/dev/null || true
                chcon u:object_r:vendor_lib_file:s0 "$f" 2>/dev/null || true
            fi
        done
    fi
    for f in "$DEV_OS4_LIB"/*.so; do
        if [ -f "$f" ]; then
            chmod 0755 "$f" 2>/dev/null || true
            chcon u:object_r:vendor_lib_file:s0 "$f" 2>/dev/null || true
        fi
    done
    for f in "$DEV_STAGE/configs"/*; do
        if [ -f "$f" ]; then
            chmod 0644 "$f" 2>/dev/null || true
            chcon u:object_r:vendor_lib_file:s0 "$f" 2>/dev/null || true
        fi
    done
    if [ -f "$DEV_CONF" ]; then
        chmod 0644 "$DEV_CONF" 2>/dev/null || true
        chcon u:object_r:vendor_lib_file:s0 "$DEV_CONF" 2>/dev/null || true
    fi
}

save_router_state() {
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: would protect existing $DEV_CONF -> $DEV_CONF_BAK (or absent marker)"
        log "DRY-RUN: would protect existing $DEV_AUTOFB_LIST -> $DEV_AUTOFB_BAK (or absent marker)"
        return 0
    fi
    mkdir -p "$DEV_STAGE" /data/vendor/dijun
    if [ ! -f "$DEV_CONF_BAK" ] && [ ! -f "$DEV_CONF_ABSENT" ]; then
        if [ -f "$DEV_CONF" ]; then
            cp "$DEV_CONF" "$DEV_CONF_BAK"
        else
            : > "$DEV_CONF_ABSENT"
        fi
    fi
    if [ ! -f "$DEV_AUTOFB_BAK" ] && [ ! -f "$DEV_AUTOFB_ABSENT" ]; then
        if [ -f "$DEV_AUTOFB_LIST" ]; then
            cp "$DEV_AUTOFB_LIST" "$DEV_AUTOFB_BAK"
        else
            : > "$DEV_AUTOFB_ABSENT"
        fi
    fi
}

restore_router_state() {
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: would restore $DEV_CONF and $DEV_AUTOFB_LIST from P3 backup/absent markers"
        return 0
    fi
    if [ -f "$DEV_CONF_BAK" ]; then
        cp "$DEV_CONF_BAK" "$DEV_CONF"
        chmod 0644 "$DEV_CONF" 2>/dev/null || true
        chcon u:object_r:vendor_lib_file:s0 "$DEV_CONF" 2>/dev/null || true
        rm -f "$DEV_CONF_BAK" "$DEV_CONF_ABSENT"
    elif [ -f "$DEV_CONF_ABSENT" ]; then
        rm -f "$DEV_CONF" "$DEV_CONF_ABSENT"
    fi
    if [ -f "$DEV_AUTOFB_BAK" ]; then
        cp "$DEV_AUTOFB_BAK" "$DEV_AUTOFB_LIST"
        rm -f "$DEV_AUTOFB_BAK" "$DEV_AUTOFB_ABSENT"
    elif [ -f "$DEV_AUTOFB_ABSENT" ]; then
        rm -f "$DEV_AUTOFB_LIST" "$DEV_AUTOFB_ABSENT"
    fi
    clean_pending_sentinels
}

do_status() {
    log "mode=STATUS dry_run=$DRY_RUN"
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: stage_dir=$DEV_STAGE os4_lib=$DEV_OS4_LIB conf=$DEV_CONF autofb=$DEV_AUTOFB_LIST sandbox_fb=$DEV_SANDBOX_FB_DIR"
        log "DRY-RUN: targets=$DEV_EGL $DEV_GLESV2 $DEV_GLESV3 $DEV_VK_PANVK p3_probe=$DEV_P3_PROBE"
        return 0
    fi
    printf 'probe_bin=%s\n' "$(ls -l "$DEV_STAGE/dijun_mali_dual_probe" 2>/dev/null || echo missing)"
    printf 'probe_p2c_bin=%s\n' "$(ls -l "$DEV_STAGE/dijun_mali_p2c_probe" 2>/dev/null || echo missing)"
    printf 'probe_p3_bin=%s\n' "$(ls -l "$DEV_P3_PROBE" 2>/dev/null || echo missing)"
    printf 'mali_staged=%s\n' "$(ls -l "$DEV_OS4_LIB/libGLES_mali.so" 2>/dev/null || echo missing)"
    printf 'angle_egl=%s\n' "$(ls -l /vendor/lib64/angle/libEGL_angle.so "$DEV_ANGLE_DIR/libEGL_angle.so" 2>/dev/null || echo missing)"
    printf 'angle_gles=%s\n' "$(ls -l /vendor/lib64/angle/libGLESv2_angle.so "$DEV_ANGLE_DIR/libGLESv2_angle.so" 2>/dev/null || echo missing)"
    printf 'panvk_fb=%s\n' "$(ls -l /vendor/lib64/mali_hybris/fallback/libvulkan_panfrost_fallback.so "$DEV_FB_DIR/libvulkan_panfrost_fallback.so" 2>/dev/null || echo missing)"
    printf 'conf=%s\n' "$(cat "$DEV_CONF" 2>/dev/null | grep -qaE '^(default|auto_fallback|trace|fallback_proc|primary_proc|angle_proc|panvk_proc|mali_proc|proc)=' && grep -E '^(default|auto_fallback|trace|fallback_proc|primary_proc|angle_proc|panvk_proc|mali_proc|proc)=' "$DEV_CONF" || echo missing)"
    printf 'autofb_list=%s\n' "$(cat "$DEV_AUTOFB_LIST" 2>/dev/null || echo empty)"
    mount | grep -E 'libEGL_impl|libGLESv2_impl|libGLESv3_impl|libvulkan|mali_hybris|dijun_gpu_fb|mali_drv' || true
}

do_stage() {
    log "Staging layout & SHA-256 verification under $DEV_STAGE (zero /vendor modification)"
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: mkdir -p $DEV_LIB $DEV_OS4_LIB $DEV_FB_DIR $DEV_SENTINEL_DIR $DEV_STAGE/scripts $DEV_STAGE/configs"
        log "DRY-RUN: verify OS4 3-pack in $DEV_OS4_LIB or /vendor/lib64/mali_hybris"
        log "DRY-RUN: verify dual artifacts in $DEV_LIB and probes"
        fix_stage_dac_perms
        return 0
    fi
    mkdir -p "$DEV_LIB" "$DEV_OS4_LIB" "$DEV_FB_DIR" "$DEV_SENTINEL_DIR" "$DEV_STAGE/scripts" "$DEV_STAGE/configs"
    for req in \
        "$DEV_LIB/libdijun_mali_hybris.so" \
        "$DEV_LIB/libdijun_mali_bionic_shim.so" \
        "$DEV_LIB/libEGL_dijun_dual.so" \
        "$DEV_LIB/libGLESv2_dijun_dual.so" \
        "$DEV_LIB/libGLESv3_dijun_dual.so" \
        "$DEV_LIB/libvulkan_dijun_dual.so" \
        "$DEV_STAGE/dijun_mali_dual_probe" \
        "$DEV_P3_PROBE"
    do
        if [ ! -s "$req" ]; then
            log "ERROR: missing or empty staged artifact: $req"
            return 1
        fi
    done
    if [ ! -s "$DEV_OS4_LIB/libGLES_mali.so" ] && [ ! -s "/vendor/lib64/mali_hybris/libGLES_mali.so" ] && [ ! -s "/mnt/mali_drv/lib64/egl/libGLES_mali.so" ]; then
        log "ERROR: libGLES_mali.so not found in $DEV_OS4_LIB, /vendor/lib64/mali_hybris, or /mnt/mali_drv"
        return 1
    fi
    for dep in libz.so libc++.so; do
        if [ ! -s "$DEV_OS4_LIB/$dep" ] && [ ! -s "/vendor/lib64/mali_hybris/$dep" ] && [ ! -s "$DEV_LIB/$dep" ]; then
            log "ERROR: OS4 dependency $dep missing"
            return 1
        fi
    done
    if [ -f "$DEV_STAGE/SHA256SUMS" ]; then
        (cd "$DEV_STAGE" && sha256sum -c SHA256SUMS)
    fi
    chmod 0755 "$DEV_STAGE/dijun_mali_dual_probe" "$DEV_P3_PROBE"
    if [ -s "$DEV_STAGE/dijun_mali_p2c_probe" ]; then
        chmod 0755 "$DEV_STAGE/dijun_mali_p2c_probe"
    fi
    fix_stage_dac_perms
    log "Stage verification PASS"
}

do_probe() {
    ensure_bri_zero
    log "Stage P2-B zero-overwrite probe (no system .so replaced)"
    run_cmd "mkdir -p '$DEV_LIB' '$DEV_OS4_LIB' '$DEV_SENTINEL_DIR'"
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: would run $DEV_STAGE/dijun_mali_dual_probe --mode=all"
        return 0
    fi
    rc=0
    LD_LIBRARY_PATH="$DEV_LIB:/vendor/lib64/mali_hybris:/vendor/lib64:/system/lib64" \
        DIJUN_MALI_HYBRIS_DIR="$DEV_LIB" \
        DIJUN_MALI_OS4_DIR="$DEV_OS4_LIB" \
        "$DEV_STAGE/dijun_mali_dual_probe" --mode=all || rc=$?
    ensure_bri_zero
    return "$rc"
}

do_probe_p2c() {
    ensure_bri_zero
    log "Stage P2-C zero-overwrite WSI/DMA-BUF/Vulkan probe (no system .so replaced)"
    run_cmd "mkdir -p '$DEV_LIB' '$DEV_OS4_LIB' '$DEV_SENTINEL_DIR'"
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: would run $DEV_STAGE/dijun_mali_p2c_probe --mode=all (P2C-1..P2C-5 with BRI=0)"
        return 0
    fi
    if [ ! -s "$DEV_STAGE/dijun_mali_p2c_probe" ]; then
        log "ERROR: missing $DEV_STAGE/dijun_mali_p2c_probe"
        ensure_bri_zero
        return 1
    fi
    chmod 0755 "$DEV_STAGE/dijun_mali_p2c_probe"
    rc=0
    LD_LIBRARY_PATH="$DEV_LIB:/vendor/lib64/mali_hybris:/vendor/lib64:/system/lib64" \
        DIJUN_MALI_HYBRIS_DIR="$DEV_LIB" \
        DIJUN_MALI_OS4_DIR="$DEV_OS4_LIB" \
        "$DEV_STAGE/dijun_mali_p2c_probe" --mode=all || rc=$?
    ensure_bri_zero
    return "$rc"
}

do_apply() {
    ensure_bri_zero
    log "Preparing dual-engine MS_BIND overlays for EGL + GLESv2 + GLESv3 + Vulkan (reversible)"
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: mkdir -p $DEV_FB_DIR $DEV_SANDBOX_FB_DIR $DEV_SENTINEL_DIR"
        fix_stage_dac_perms
        log "DRY-RUN: bind $DEV_EGL -> $DEV_EGL_FB & $DEV_EGL_SB_FB && overlay $DEV_LIB/libEGL_dijun_dual.so -> $DEV_EGL"
        log "DRY-RUN: bind $DEV_GLESV2 -> $DEV_GLESV2_FB & $DEV_GLESV2_SB_FB && overlay $DEV_LIB/libGLESv2_dijun_dual.so -> $DEV_GLESV2"
        log "DRY-RUN: bind $DEV_GLESV3 -> $DEV_GLESV3_FB & $DEV_GLESV3_SB_FB && overlay $DEV_LIB/libGLESv3_dijun_dual.so -> $DEV_GLESV3"
        log "DRY-RUN: bind $DEV_VK_PANVK -> $DEV_VK_FB & $DEV_VK_SB_FB && overlay $DEV_LIB/libvulkan_dijun_dual.so -> $DEV_VK_PANVK"
        return 0
    fi
    for f in \
        "$DEV_LIB/libdijun_mali_hybris.so" \
        "$DEV_LIB/libdijun_mali_bionic_shim.so" \
        "$DEV_LIB/libEGL_dijun_dual.so" \
        "$DEV_LIB/libGLESv2_dijun_dual.so" \
        "$DEV_LIB/libGLESv3_dijun_dual.so" \
        "$DEV_LIB/libvulkan_dijun_dual.so"
    do
        if [ ! -s "$f" ]; then
            log "ERROR: required dual artifact missing: $f"
            return 1
        fi
    done
    mkdir -p "$DEV_LIB" "$DEV_OS4_LIB" "$DEV_FB_DIR" "$DEV_SANDBOX_FB_DIR" "$DEV_SENTINEL_DIR" /data/vendor/dijun
    if [ ! -f "$DEV_CONF" ]; then
        if [ -f "$DEV_STAGE/configs/gpu_engine.conf" ]; then
            cp "$DEV_STAGE/configs/gpu_engine.conf" "$DEV_CONF"
        elif [ -f "$PKG_DIR/configs/gpu_engine.conf" ]; then
            cp "$PKG_DIR/configs/gpu_engine.conf" "$DEV_CONF" 2>/dev/null || true
        fi
    fi
    fix_stage_dac_perms

    bind_with_backup "$DEV_EGL" "$DEV_EGL_FB" "$DEV_EGL_SB_FB" "$DEV_LIB/libEGL_dijun_dual.so"
    bind_with_backup "$DEV_GLESV2" "$DEV_GLESV2_FB" "$DEV_GLESV2_SB_FB" "$DEV_LIB/libGLESv2_dijun_dual.so"
    bind_with_backup "$DEV_GLESV3" "$DEV_GLESV3_FB" "$DEV_GLESV3_SB_FB" "$DEV_LIB/libGLESv3_dijun_dual.so"
    bind_with_backup "$DEV_VK_PANVK" "$DEV_VK_FB" "$DEV_VK_SB_FB" "$DEV_LIB/libvulkan_dijun_dual.so"

    ensure_bri_zero
    log "Dual-engine MS_BIND active (EGL + GLESv2 + GLESv3 + Vulkan); config=$DEV_CONF"
}

do_p3_grayscale() {
    ensure_bri_zero
    log "Stage P3 safe grayscale MS_BIND (default=panvk, auto_fallback=1, whitelist primary_proc, isolated_gpu /dev mirror)"
    if [ "$DRY_RUN" = "1" ]; then
        save_router_state
        log "DRY-RUN: atomic write $DEV_GRAYSCALE_CONF -> ${DEV_CONF}.p3_tmp -> $DEV_CONF"
        log "DRY-RUN: strictly verify ^default=panvk$, ^auto_fallback=1$, ^primary_proc=dijun_mali_p3_dlopen_probe$, and NO ^default=mali BEFORE any MS_BIND"
        fix_stage_dac_perms
        log "DRY-RUN: clean $DEV_AUTOFB_LIST & sentinels"
        log "DRY-RUN: bind $DEV_EGL -> $DEV_EGL_FB & $DEV_EGL_SB_FB && overlay $DEV_LIB/libEGL_dijun_dual.so -> $DEV_EGL"
        log "DRY-RUN: bind $DEV_GLESV2 -> $DEV_GLESV2_FB & $DEV_GLESV2_SB_FB && overlay $DEV_LIB/libGLESv2_dijun_dual.so -> $DEV_GLESV2"
        log "DRY-RUN: bind $DEV_GLESV3 -> $DEV_GLESV3_FB & $DEV_GLESV3_SB_FB && overlay $DEV_LIB/libGLESv3_dijun_dual.so -> $DEV_GLESV3"
        log "DRY-RUN: bind $DEV_VK_PANVK -> $DEV_VK_FB & $DEV_VK_SB_FB && overlay $DEV_LIB/libvulkan_dijun_dual.so -> $DEV_VK_PANVK"
        ensure_bri_zero
        return 0
    fi
    src_conf=""
    if [ -s "$DEV_GRAYSCALE_CONF" ]; then
        src_conf="$DEV_GRAYSCALE_CONF"
    elif [ -s "$PKG_DIR/configs/gpu_engine_p3_grayscale.conf" ]; then
        src_conf="$PKG_DIR/configs/gpu_engine_p3_grayscale.conf"
    else
        log "ERROR: missing gpu_engine_p3_grayscale.conf"
        return 1
    fi
    for f in \
        "$DEV_LIB/libdijun_mali_hybris.so" \
        "$DEV_LIB/libdijun_mali_bionic_shim.so" \
        "$DEV_LIB/libEGL_dijun_dual.so" \
        "$DEV_LIB/libGLESv2_dijun_dual.so" \
        "$DEV_LIB/libGLESv3_dijun_dual.so" \
        "$DEV_LIB/libvulkan_dijun_dual.so"
    do
        if [ ! -s "$f" ]; then
            log "ERROR: required dual artifact missing: $f"
            return 1
        fi
    done

    mkdir -p "$DEV_LIB" "$DEV_OS4_LIB" "$DEV_FB_DIR" "$DEV_SANDBOX_FB_DIR" "$DEV_SENTINEL_DIR" /data/vendor/dijun
    save_router_state

    tmp_conf="${DEV_CONF}.p3_tmp.$$"
    cp "$src_conf" "$tmp_conf"
    chmod 0644 "$tmp_conf"
    chcon u:object_r:vendor_lib_file:s0 "$tmp_conf" 2>/dev/null || true
    mv "$tmp_conf" "$DEV_CONF"

    if ! grep -qaE '^default=panvk$' "$DEV_CONF" || \
       ! grep -qaE '^auto_fallback=1$' "$DEV_CONF" || \
       ! grep -qaE '^primary_proc=dijun_mali_p3_dlopen_probe$' "$DEV_CONF" || \
       grep -qaE '^default=mali' "$DEV_CONF"; then
        log "ERROR: grayscale config verification failed ($DEV_CONF); refusing MS_BIND!"
        restore_router_state
        return 1
    fi

    fix_stage_dac_perms
    rm -f "$DEV_AUTOFB_LIST"
    clean_pending_sentinels

    bind_with_backup "$DEV_EGL" "$DEV_EGL_FB" "$DEV_EGL_SB_FB" "$DEV_LIB/libEGL_dijun_dual.so"
    bind_with_backup "$DEV_GLESV2" "$DEV_GLESV2_FB" "$DEV_GLESV2_SB_FB" "$DEV_LIB/libGLESv2_dijun_dual.so"
    bind_with_backup "$DEV_GLESV3" "$DEV_GLESV3_FB" "$DEV_GLESV3_SB_FB" "$DEV_LIB/libGLESv3_dijun_dual.so"
    bind_with_backup "$DEV_VK_PANVK" "$DEV_VK_FB" "$DEV_VK_SB_FB" "$DEV_LIB/libvulkan_dijun_dual.so"

    ensure_bri_zero
    log "Stage P3 grayscale MS_BIND active; config=$DEV_CONF"
}

do_p3_probe() {
    ensure_bri_zero
    log "Stage P3 pure zero-LD_LIBRARY_PATH dlopen probe"
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: would unset LD_LIBRARY_PATH and DIJUN_GPU_ENGINE, then run $DEV_P3_PROBE --mode=all"
        ensure_bri_zero
        return 0
    fi
    if [ ! -s "$DEV_P3_PROBE" ]; then
        log "ERROR: missing $DEV_P3_PROBE"
        ensure_bri_zero
        return 1
    fi
    chmod 0755 "$DEV_P3_PROBE"
    rc=0
    (
        unset LD_LIBRARY_PATH || true
        unset DIJUN_GPU_ENGINE || true
        "$DEV_P3_PROBE" --mode=all
    ) || rc=$?
    ensure_bri_zero
    return "$rc"
}

do_fallback() {
    ensure_bri_zero
    log "Switching router default to panvk fallback (zero unmount needed)"
    if [ "$DRY_RUN" = "1" ]; then
        log "DRY-RUN: would write default=panvk into $DEV_CONF"
        return 0
    fi
    mkdir -p /data/vendor/dijun
    tmp_fb="${DEV_CONF}.fb_tmp.$$"
    printf 'default=panvk\nauto_fallback=0\ntrace=0\n' > "$tmp_fb"
    chmod 0644 "$tmp_fb"
    chcon u:object_r:vendor_lib_file:s0 "$tmp_fb" 2>/dev/null || true
    mv "$tmp_fb" "$DEV_CONF"
    ensure_bri_zero
    log "Router updated: $(cat "$DEV_CONF")"
}

do_rollback() {
    log "Rolling back all Mali dual-engine MS_BIND overlays (vendor + fallback + isolated_gpu /dev mirror)"
    run_cmd "umount -l '$DEV_EGL' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_EGL_FB' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_EGL_SB_FB' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_GLESV2' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_GLESV2_FB' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_GLESV2_SB_FB' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_GLESV3' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_GLESV3_FB' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_GLESV3_SB_FB' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_VK_PANVK' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_VK_FB' 2>/dev/null || true"
    run_cmd "umount -l '$DEV_VK_SB_FB' 2>/dev/null || true"
    run_cmd "rm -f '$DEV_EGL_SB_FB' '$DEV_GLESV2_SB_FB' '$DEV_GLESV3_SB_FB' '$DEV_VK_SB_FB' 2>/dev/null || true"
    run_cmd "rmdir '$DEV_SANDBOX_FB_DIR' 2>/dev/null || true"
    if [ "$DRY_RUN" = "0" ]; then
        restore_router_state
    fi
    ensure_bri_zero
    log "Rollback complete"
}

do_p3_rollback() {
    log "Stage P3 full rollback"
    do_rollback
    if [ "$DRY_RUN" = "1" ]; then
        restore_router_state
    fi
    log "Stage P3 rollback complete"
}

do_p3_verify() {
    ensure_bri_zero
    log "Stage P3 end-to-end grayscale bind -> zero-LD_LIBRARY_PATH dlopen verify -> guaranteed full rollback"
    if [ "$DRY_RUN" = "1" ]; then
        do_p3_grayscale
        do_p3_probe
        do_p3_rollback
        log "DRY-RUN: would verify zero residual mali_hybris/dijun_gpu_fb/dual mounts and BRI=0"
        return 0
    fi
    if ! do_p3_grayscale; then
        log "ERROR: p3-grayscale failed, executing immediate rollback"
        do_p3_rollback
        return 1
    fi
    rc=0
    do_p3_probe || rc=$?
    do_p3_rollback
    if mount | grep -qaE 'mali_hybris|dijun_gpu_fb|libEGL_dijun_dual|libGLESv2_dijun_dual|libGLESv3_dijun_dual|libvulkan_dijun_dual'; then
        log "ERROR: residual Mali dual-engine mount detected after rollback!"
        mount | grep -E 'mali_hybris|dijun_gpu_fb|libEGL_dijun_dual|libGLESv2_dijun_dual|libGLESv3_dijun_dual|libvulkan_dijun_dual' || true
        rc=1
    else
        log "Post-rollback mount check PASS (ZERO_MALI_OVERLAY_MOUNTS)"
    fi
    ensure_bri_zero
    log "Stage P3 verify finished with rc=$rc"
    return "$rc"
}

case "$CMD" in
    status)       do_status ;;
    stage)        do_stage ;;
    probe)        do_probe ;;
    probe-p2c)    do_probe_p2c ;;
    p3-grayscale) do_p3_grayscale ;;
    p3-probe)     do_p3_probe ;;
    p3-verify)    do_p3_verify ;;
    p3-rollback)  do_p3_rollback ;;
    apply)        do_apply ;;
    fallback)     do_fallback ;;
    rollback)     do_rollback ;;
    *)
        printf 'Usage: %s {status|stage|probe|probe-p2c|p3-grayscale|p3-probe|p3-verify|p3-rollback|apply|fallback|rollback} [--dry-run]\n' "$0" >&2
        exit 2
        ;;
esac
