#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Idempotent patcher for system:/etc/sandbox/appdata-sandbox.json (DDGR runtime cache
RO bind-mount) and safe pruner for legacy 32-byte ddgr_* empty placeholder files.

Verified against HarmonyOS 7.0.0.130 SP10 libddgr.z.so & stock reference baseline:
  - Stock /chip_prod/etc/graphic/ contains NO 32-byte ddgr_* placeholder headers.
    --gen-presets is fail-closed (exit 2) so packaging cannot reintroduce fake 32B
    placeholder files. Use --prune-presets <dir> to safely delete legacy 32B
    count==0 DDGRK2HS/DDGRH2SS empty headers only.
  - Targets only com.ohos.sceneboard (and its "common" extension sharing
    /mnt/sandbox/100/com.ohos.sceneboard) with a read-only bind-mount of:
      /data/service/el0/render_service (runtime ShaderCache.ddgr + real driver cache)
  - Removes legacy redundant /chip_prod/etc/graphic bind-mount if present
    (system-sandbox.json already mounts /chip_prod and system_basic_hap_attr already
    grants RO on chip_prod_file).
  - Empirically aligned with .130 SP10 libappspawn_sandbox.z.so::OHOS::AppSpawn::
    SandboxCommon::GetMountFlagsFromConfig (@0x28288, 26 supported flag strings):
    uses "rdonly" (MS_RDONLY=0x1) instead of unsupported "ro".
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import struct
import sys
from pathlib import Path
from typing import Any

DDGR_K2H_MAGIC = 0x5348324B52474444
DDGR_K2H_VERSION = 0x0006545A564A9559
DDGR_K2H_EMPTY_SUM = 0x554D97C3EFABA9B2

DDGR_H2S_MAGIC = 0x5353324852474444
DDGR_H2S_VERSION = 5
DDGR_H2S_EMPTY_SUM = 0x08328307B4EB676E

DDGR_FNV1A64_BASIS = 0xCBF29CE484222325
DDGR_FNV1A64_PRIME = 0x00000100000001B3
MASK64 = (1 << 64) - 1

LEGACY_PLACEHOLDER_SPECS: tuple[tuple[str, int, int, int], ...] = (
    ("ddgr_k2h_cache_render_service", DDGR_K2H_MAGIC, DDGR_K2H_VERSION, DDGR_K2H_EMPTY_SUM),
    ("ddgr_h2s_cache_render_service", DDGR_H2S_MAGIC, DDGR_H2S_VERSION, DDGR_H2S_EMPTY_SUM),
    ("ddgr_k2h_cache_com.ohos.sceneboard", DDGR_K2H_MAGIC, DDGR_K2H_VERSION, DDGR_K2H_EMPTY_SUM),
    ("ddgr_h2s_cache_com.ohos.sceneboard", DDGR_H2S_MAGIC, DDGR_H2S_VERSION, DDGR_H2S_EMPTY_SUM),
    ("ddgr_k2h_cache_common", DDGR_K2H_MAGIC, DDGR_K2H_VERSION, DDGR_K2H_EMPTY_SUM),
    ("ddgr_h2s_cache_common", DDGR_H2S_MAGIC, DDGR_H2S_VERSION, DDGR_H2S_EMPTY_SUM),
)

# Exact 5 /data/*/shader_cache SELinux file_contexts entries shared by .130 SP10
# (system_file_contexts:434-438, vendor_file_contexts:17-21) and stock reference baseline.
EXPECTED_SHADER_CACHE_FILE_CONTEXTS: tuple[tuple[str, str], ...] = (
    ("/data/local/shader_cache(/.*)?", "u:object_r:data_local_shadercache:s0"),
    ("/data/app/el1/public/shader_cache(/.*)?", "u:object_r:data_app_el1_shadercache:s0"),
    ("/data/app/el1/[0-9]+/shader_cache(/.*)?", "u:object_r:data_app_el1_shadercache:s0"),
    ("/data/app/el1/[0-9]+/system_optimize/.+/shader_cache(/.*)?", "u:object_r:data_app_el1_shadercache:s0"),
    ("/data/service/el1/public/shader_cache(/.*)?", "u:object_r:data_service_el1_shadercache:s0"),
)

# Exact 26 sandbox-flags strings decoded from .130 SP10 libappspawn_sandbox.z.so
# OHOS::AppSpawn::SandboxCommon::GetMountFlagsFromConfig (@0x28288). Note "ro" is NOT supported.
OHOS_130_SUPPORTED_SANDBOX_FLAGS: frozenset[str] = frozenset({
    "rec", "MS_REC",
    "bind", "MS_BIND",
    "move", "MS_MOVE",
    "slave", "MS_SLAVE",
    "rdonly", "MS_RDONLY",
    "shared", "MS_SHARED",
    "unbindable", "MS_UNBINDABLE",
    "remount", "MS_REMOUNT",
    "nosuid", "MS_NOSUID",
    "nodev", "MS_NODEV",
    "noexec", "MS_NOEXEC",
    "noatime", "MS_NOATIME",
    "lazytime", "MS_LAZYTIME",
})

SCENEBOARD_DDGR_MOUNTS: tuple[dict[str, Any], ...] = (
    {
        "src-path": "/data/service/el0/render_service",
        "sandbox-path": "/data/service/el0/render_service",
        "sandbox-flags": ["bind", "rec", "rdonly"],
        "check-action-status": "false",
    },
)

LEGACY_REMOVED_SANDBOX_PATHS: frozenset[str] = frozenset({
    "/chip_prod/etc/graphic",
})


def fnv1a64_empty_hdr(count: int, version: int) -> int:
    h = DDGR_FNV1A64_BASIS
    h = ((h ^ count) * DDGR_FNV1A64_PRIME) & MASK64
    h = ((h ^ version) * DDGR_FNV1A64_PRIME) & MASK64
    return h


def is_legacy_empty_placeholder(blob: bytes, exp_magic: int, exp_ver: int, exp_sum: int) -> bool:
    if len(blob) != 32:
        return False
    magic, cnt, ver, csum = struct.unpack("<QQQQ", blob)
    calc = fnv1a64_empty_hdr(0, exp_ver)
    return magic == exp_magic and cnt == 0 and ver == exp_ver and csum == exp_sum == calc


def prune_legacy_presets_dir(target_dir: Path) -> tuple[list[Path], list[Path]]:
    """Safely remove only legacy 32-byte count==0 DDGRK2HS/DDGRH2SS placeholders."""
    if target_dir.is_symlink():
        raise ValueError(f"Refusing symlink directory target: {target_dir}")
    if not target_dir.exists():
        return [], []
    if not target_dir.is_dir():
        raise ValueError(f"Refusing non-directory target: {target_dir}")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    dir_fd = os.open(str(target_dir), dir_flags)
    removed: list[Path] = []
    kept: list[Path] = []
    try:
        file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        for fname, magic, ver, exp_sum in LEGACY_PLACEHOLDER_SPECS:
            p = target_dir / fname
            try:
                lst = os.lstat(fname, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(lst.st_mode):
                raise ValueError(f"Refusing symlink or non-regular file: {p}")
            if lst.st_size != 32:
                kept.append(p)
                continue
            fd = os.open(fname, file_flags, dir_fd=dir_fd)
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode):
                    raise ValueError(f"Refusing non-regular file after open: {p}")
                if fst.st_dev != lst.st_dev or fst.st_ino != lst.st_ino or fst.st_size != 32:
                    kept.append(p)
                    continue
                buf = bytearray()
                while True:
                    chunk = os.read(fd, 33 - len(buf))
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if len(buf) > 32:
                        break
            finally:
                os.close(fd)
            if len(buf) != 32 or not is_legacy_empty_placeholder(bytes(buf), magic, ver, exp_sum):
                kept.append(p)
                continue
            os.unlink(fname, dir_fd=dir_fd)
            removed.append(p)
    finally:
        os.close(dir_fd)
    return removed, kept


def patch_appdata_sandbox_dict(doc: dict[str, Any]) -> tuple[dict[str, Any], int]:
    indiv = doc.get("individual")
    if not isinstance(indiv, list):
        raise ValueError("appdata-sandbox.json missing top-level 'individual' list")
    target_entries: list[dict[str, Any]] | None = None
    for block in indiv:
        if isinstance(block, dict) and "com.ohos.sceneboard" in block:
            cand = block["com.ohos.sceneboard"]
            if isinstance(cand, list) and cand and isinstance(cand[0], dict):
                target_entries = cand
                break
    if target_entries is None:
        raise ValueError("com.ohos.sceneboard entry not found in appdata-sandbox.json")

    sb_cfg = target_entries[0]
    mpaths = sb_cfg.setdefault("mount-paths", [])
    if not isinstance(mpaths, list):
        raise ValueError("com.ohos.sceneboard mount-paths is not a list")

    changed = 0
    filtered_mpaths: list[dict[str, Any]] = []
    for item in mpaths:
        if isinstance(item, dict):
            src = str(item.get("src-path", "")).rstrip("/")
            dst = str(item.get("sandbox-path", "")).rstrip("/")
            if src in LEGACY_REMOVED_SANDBOX_PATHS or dst in LEGACY_REMOVED_SANDBOX_PATHS:
                changed += 1
                continue
        filtered_mpaths.append(item)
    sb_cfg["mount-paths"] = filtered_mpaths
    mpaths = filtered_mpaths

    existing_by_dst: dict[str, dict[str, Any]] = {
        str(item.get("sandbox-path", "")).rstrip("/"): item
        for item in mpaths
        if isinstance(item, dict)
    }
    for mount_spec in SCENEBOARD_DDGR_MOUNTS:
        for fl in mount_spec["sandbox-flags"]:
            if fl not in OHOS_130_SUPPORTED_SANDBOX_FLAGS:
                raise ValueError(f"Unsupported .130 sandbox-flag: {fl!r}")
        norm_dst = mount_spec["sandbox-path"].rstrip("/")
        if norm_dst not in existing_by_dst:
            entry = {
                "src-path": mount_spec["src-path"],
                "sandbox-path": mount_spec["sandbox-path"],
                "sandbox-flags": list(mount_spec["sandbox-flags"]),
                "check-action-status": mount_spec["check-action-status"],
            }
            mpaths.append(entry)
            existing_by_dst[norm_dst] = entry
            changed += 1
        else:
            existing = existing_by_dst[norm_dst]
            want_flags = list(mount_spec["sandbox-flags"])
            if (
                existing.get("src-path") != mount_spec["src-path"]
                or existing.get("sandbox-flags") != want_flags
                or existing.get("check-action-status") != mount_spec["check-action-status"]
            ):
                existing["src-path"] = mount_spec["src-path"]
                existing["sandbox-flags"] = want_flags
                existing["check-action-status"] = mount_spec["check-action-status"]
                changed += 1
    return doc, changed


def main() -> int:
    ap = argparse.ArgumentParser(description="DDGR appdata-sandbox patcher & legacy 32B placeholder pruner")
    ap.add_argument("--gen-presets", type=Path, default=None,
                    help="Disabled (fail-closed exit 2): 32B ddgr_* placeholders are forbidden")
    ap.add_argument("--prune-presets", type=Path, default=None,
                    help="Safely remove legacy 32B count==0 ddgr_* empty placeholder files from dir")
    ap.add_argument("--sandbox-in", type=Path, default=None,
                    help="Input appdata-sandbox.json path")
    ap.add_argument("--sandbox-out", type=Path, default=None,
                    help="Output patched appdata-sandbox.json path")
    args = ap.parse_args()

    if args.gen_presets is not None:
        print(
            "ERROR: --gen-presets is disabled: 32-byte ddgr_* placeholder headers "
            "are forbidden in /chip_prod/etc/graphic/ (Stage 1E / stock reference baseline parity).",
            file=sys.stderr,
        )
        return 2

    if args.prune_presets is None and args.sandbox_in is None:
        ap.error("Specify --prune-presets and/or --sandbox-in")

    if args.prune_presets is not None:
        removed, kept = prune_legacy_presets_dir(args.prune_presets)
        print(f"pruned_legacy_placeholders={len(removed)} kept={len(kept)} dir={args.prune_presets}")

    if args.sandbox_in is not None:
        if args.sandbox_out is None:
            ap.error("--sandbox-out is required with --sandbox-in")
        raw = json.loads(args.sandbox_in.read_text(encoding="utf-8"))
        patched, changed = patch_appdata_sandbox_dict(raw)
        args.sandbox_out.parent.mkdir(parents=True, exist_ok=True)
        args.sandbox_out.write_text(
            json.dumps(patched, indent=4, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"sandbox_patched changed={changed} out={args.sandbox_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
