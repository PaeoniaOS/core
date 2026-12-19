#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Idempotent patcher for system:/etc/sandbox/appdata-sandbox.json (DDGR cache RO bind-mounts)
and build-time generator for chip_prod:/etc/graphic/ empty DDGR PersistentCache presets.

Targets only com.ohos.sceneboard (and its "common" extension sharing the same sandbox
/mnt/sandbox/100/com.ohos.sceneboard) with read-only bind-mounts of:
  1. /data/service/el0/render_service (runtime ShaderCache.ddgr + ddgr_{k2h,h2s}_cache_*)
  2. /chip_prod/etc/graphic           (read-only preset fallback ddgr_{k2h,h2s}_cache_*)

Uses check-action-status="false" so sandbox setup never aborts if a directory is absent.
Empirically aligned with .130 SP10 libappspawn_sandbox.z.so::OHOS::AppSpawn::SandboxCommon::
GetMountFlagsFromConfig (@0x28288, 26 supported flag strings): uses "rdonly" (MS_RDONLY=0x1)
instead of unsupported "ro". Runtime read-only enforcement is guaranteed by
selinux_delta_r8r10_ddgr_cache.cil MAC policy and read-only /chip_prod EROFS.
"""
from __future__ import annotations

import argparse
import json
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

PRESET_SPECS = (
    ("ddgr_k2h_cache_render_service", DDGR_K2H_MAGIC, DDGR_K2H_VERSION, DDGR_K2H_EMPTY_SUM),
    ("ddgr_h2s_cache_render_service", DDGR_H2S_MAGIC, DDGR_H2S_VERSION, DDGR_H2S_EMPTY_SUM),
    ("ddgr_k2h_cache_com.ohos.sceneboard", DDGR_K2H_MAGIC, DDGR_K2H_VERSION, DDGR_K2H_EMPTY_SUM),
    ("ddgr_h2s_cache_com.ohos.sceneboard", DDGR_H2S_MAGIC, DDGR_H2S_VERSION, DDGR_H2S_EMPTY_SUM),
    ("ddgr_k2h_cache_common", DDGR_K2H_MAGIC, DDGR_K2H_VERSION, DDGR_K2H_EMPTY_SUM),
    ("ddgr_h2s_cache_common", DDGR_H2S_MAGIC, DDGR_H2S_VERSION, DDGR_H2S_EMPTY_SUM),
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
    {
        "src-path": "/chip_prod/etc/graphic",
        "sandbox-path": "/chip_prod/etc/graphic",
        "sandbox-flags": ["bind", "rec", "rdonly"],
        "check-action-status": "false",
    },
)


def fnv1a64_empty_hdr(count: int, version: int) -> int:
    h = DDGR_FNV1A64_BASIS
    h = ((h ^ count) * DDGR_FNV1A64_PRIME) & MASK64
    h = ((h ^ version) * DDGR_FNV1A64_PRIME) & MASK64
    return h


def build_empty_header(magic: int, version: int, expected_sum: int) -> bytes:
    calc = fnv1a64_empty_hdr(0, version)
    if calc != expected_sum:
        raise ValueError(f"FNV-1a-64 mismatch: {hex(calc)} != {hex(expected_sum)}")
    return struct.pack("<QQQQ", magic, 0, version, calc)


def generate_preset_dir(out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for fname, magic, ver, exp_sum in PRESET_SPECS:
        blob = build_empty_header(magic, ver, exp_sum)
        dst = out_dir / fname
        dst.write_bytes(blob)
        dst.chmod(0o644)
        written.append(dst)
    return written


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

    existing_by_dst: dict[str, dict[str, Any]] = {
        str(item.get("sandbox-path", "")).rstrip("/"): item
        for item in mpaths
        if isinstance(item, dict)
    }
    added = 0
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
            added += 1
        else:
            existing = existing_by_dst[norm_dst]
            if existing.get("sandbox-flags") != list(mount_spec["sandbox-flags"]):
                existing["sandbox-flags"] = list(mount_spec["sandbox-flags"])
                added += 1
    return doc, added


def main() -> int:
    ap = argparse.ArgumentParser(description="DDGR cache preset generator & appdata-sandbox patcher")
    ap.add_argument("--gen-presets", type=Path, default=None,
                    help="Generate 6 read-only 32B DDGR PersistentCache presets in directory")
    ap.add_argument("--sandbox-in", type=Path, default=None,
                    help="Input appdata-sandbox.json path")
    ap.add_argument("--sandbox-out", type=Path, default=None,
                    help="Output patched appdata-sandbox.json path")
    args = ap.parse_args()

    if args.gen_presets is None and args.sandbox_in is None:
        ap.error("Specify --gen-presets and/or --sandbox-in")

    if args.gen_presets is not None:
        files = generate_preset_dir(args.gen_presets)
        print(f"generated_presets={len(files)} dir={args.gen_presets}")

    if args.sandbox_in is not None:
        if args.sandbox_out is None:
            ap.error("--sandbox-out is required with --sandbox-in")
        raw = json.loads(args.sandbox_in.read_text(encoding="utf-8"))
        patched, added = patch_appdata_sandbox_dict(raw)
        args.sandbox_out.parent.mkdir(parents=True, exist_ok=True)
        args.sandbox_out.write_text(
            json.dumps(patched, indent=4, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"sandbox_patched added={added} out={args.sandbox_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
