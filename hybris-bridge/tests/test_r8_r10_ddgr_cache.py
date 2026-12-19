#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
PlanC-2 / R8-r10 Stage 1E (P0-3 / T27) offline verification suite for DDGR
runtime cache initialization, legacy 32B placeholder rejection/pruning,
appdata-sandbox.json patching, ARM64 R1 == R2 cross-compilation, 5-entry
/data/*/shader_cache file_contexts parity, strict secilc35 -O -v NO-N
neverallow gating, and avtab_query verification.

All build/test scratch files are written strictly under NVMe cache (never /tmp
or /dev/shm). Zero device commands.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True

PKG_ROOT = Path(__file__).resolve().parent.parent
DDGR_DIR = PKG_ROOT / "ddgr-cache"
SELINUX_CIL = PKG_ROOT / "selinux/selinux_delta_r8r10_ddgr_cache.cil"
SEEDER_C = DDGR_DIR / "dijun_ddgr_cache_seed.c"
INIT_CFG = DDGR_DIR / "init.dijun.ddgr_cache.cfg"
PATCHER_PY = DDGR_DIR / "appdata_sandbox_ddgr_patch.py"

HOME_DIR = Path.home()


def resolve_ws_root() -> Path:
    env_ws = os.environ.get("UNIOHOS_WORKSPACE")
    if env_ws:
        return Path(env_ws)
    for anc in PKG_ROOT.parents:
        if (anc / "AGENTS.md").is_file() and (anc / "local-build").is_dir():
            return anc
    # <ws>/src/xiaomi-dijun-bsp/bsp/mali-hybris-loader -> parents[3] is <ws>
    return PKG_ROOT.parents[3] if len(PKG_ROOT.parents) > 3 else PKG_ROOT.parents[-1]


WS_ROOT = resolve_ws_root()
SCRATCH_ROOT = Path(
    os.environ.get(
        "DIJUN_DDGR_TEST_SCRATCH",
        str(HOME_DIR / ".cache/paeonia-tmp/plan-c2-ddgr-cache/test"),
    )
)
DEFAULT_OUT_DIR = Path(
    os.environ.get(
        "DIJUN_DDGR_OUT_DIR",
        str(HOME_DIR / ".cache/paeonia-tmp/plan-c2-ddgr-cache/out"),
    )
)

DEFAULT_UNIOHOS_LLVM_BIN = HOME_DIR / "paeonia-toolchains/llvm/bin"
OHOS_INC = str(
    HOME_DIR
    / "uniohos-sdk/openharmony/native/sysroot/usr/include"
)
OHOS_ARCH_INC = f"{OHOS_INC}/aarch64-linux-ohos"
OHOS_LIBC = str(
    HOME_DIR
    / "uniohos-sdk/openharmony/native/sysroot/usr/lib/aarch64-linux-ohos/libc.so"
)

EXPECTED_K2H_MAGIC = 0x5348324B52474444
EXPECTED_K2H_VER = 0x0006545A564A9559
EXPECTED_K2H_SUM = 0x554D97C3EFABA9B2

EXPECTED_H2S_MAGIC = 0x5353324852474444
EXPECTED_H2S_VER = 5
EXPECTED_H2S_SUM = 0x08328307B4EB676E

EXPECTED_PROCS = [
    "render_service",
    "com.ohos.sceneboard",
    "common",
]

EXPECTED_SHADER_CACHE_CONTEXTS = [
    ("/data/local/shader_cache(/.*)?", "u:object_r:data_local_shadercache:s0"),
    ("/data/app/el1/public/shader_cache(/.*)?", "u:object_r:data_app_el1_shadercache:s0"),
    ("/data/app/el1/[0-9]+/shader_cache(/.*)?", "u:object_r:data_app_el1_shadercache:s0"),
    ("/data/app/el1/[0-9]+/system_optimize/.+/shader_cache(/.*)?", "u:object_r:data_app_el1_shadercache:s0"),
    ("/data/service/el1/public/shader_cache(/.*)?", "u:object_r:data_service_el1_shadercache:s0"),
]

RETAIL_CIL_NAMES = [
    "system.cil",
    "system_common.cil",
    "compatible_40.cil",
    "public.cil",
    "public_common.cil",
    "vendor.cil",
    "vendor_common.cil",
]
DEV_CIL_NAMES = [
    "system_common.cil",
    "system_developer.cil",
    "compatible_dev_40.cil",
    "public.cil",
    "public_common.cil",
    "public_developer.cil",
    "vendor.cil",
    "vendor_developer.cil",
    "vendor_common.cil",
]


def safe_clean_dir(target: Path) -> None:
    if not target.exists():
        return
    for p in sorted(target.rglob("*"), reverse=True):
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    target.rmdir()


def make_legacy_32b_placeholder(magic: int, ver: int, csum: int) -> bytes:
    return struct.pack("<QQQQ", magic, 0, ver, csum)


def write_all_6_legacy_placeholders(target_dir: Path) -> list[Path]:
    target_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for proc in EXPECTED_PROCS:
        kp = target_dir / f"ddgr_k2h_cache_{proc}"
        hp = target_dir / f"ddgr_h2s_cache_{proc}"
        kp.write_bytes(make_legacy_32b_placeholder(EXPECTED_K2H_MAGIC, EXPECTED_K2H_VER, EXPECTED_K2H_SUM))
        hp.write_bytes(make_legacy_32b_placeholder(EXPECTED_H2S_MAGIC, EXPECTED_H2S_VER, EXPECTED_H2S_SUM))
        paths.extend([kp, hp])
    return paths


def resolve_arm64_toolchain() -> tuple[str, str, str, str, list[str]] | None:
    if (DEFAULT_UNIOHOS_LLVM_BIN / "clang").is_file() and Path(OHOS_LIBC).is_file():
        clang_inc = str(HOME_DIR / "paeonia-toolchains/llvm/lib/clang/18/include")
        return (
            str(DEFAULT_UNIOHOS_LLVM_BIN / "clang"),
            str(DEFAULT_UNIOHOS_LLVM_BIN / "llvm-readelf"),
            str(DEFAULT_UNIOHOS_LLVM_BIN / "llvm-nm"),
            clang_inc,
            ["-fuse-ld=lld"],
        )
    sys_clang = Path(shutil.which("clang") or "/usr/bin/clang")
    lld_which = shutil.which("ld.lld")
    lld_candidates = [Path(lld_which)] if lld_which else []
    lld_candidates.extend(sorted(Path("/usr/lib").glob("llvm*/bin/ld.lld"), reverse=True))
    sys_lld = next((p for p in lld_candidates if p.is_file()), None)
    sys_readelf = Path(shutil.which("llvm-readelf") or "/usr/bin/llvm-readelf")
    sys_nm = Path(shutil.which("llvm-nm") or "/usr/bin/llvm-nm")
    clang_inc_candidates = sorted(Path("/usr/lib/clang").glob("*/include"))
    if (
        sys_clang.is_file()
        and sys_lld is not None
        and sys_readelf.is_file()
        and sys_nm.is_file()
        and clang_inc_candidates
        and Path(OHOS_LIBC).is_file()
    ):
        return (
            str(sys_clang),
            str(sys_readelf),
            str(sys_nm),
            str(clang_inc_candidates[-1]),
            [f"-fuse-ld={sys_lld}"],
        )
    return None


def run(
    cmd: list[str],
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, env=env, text=True, capture_output=True, check=check, timeout=timeout)


def _extract_cil_allow_perms(cil_rules: str, subject: str) -> set[str]:
    perms: set[str] = set()
    pat = re.compile(rf"\(allowx?\s+{re.escape(subject)}\s+\S+\s+\(\S+\s+\(([^)]+)\)\)\)")
    for m in pat.finditer(cil_rules):
        perms.update(m.group(1).split())
    return perms


def test_static_init_cfg_and_cil_hygiene() -> None:
    cfg = json.loads(INIT_CFG.read_text(encoding="utf-8"))
    svcs = cfg["services"]
    assert len(svcs) == 1
    svc = svcs[0]
    assert svc["name"] == "dijun_ddgr_cache_seed"
    assert svc["path"] == ["/vendor/bin/dijun_ddgr_cache_seed", "--dir", "/data/service/el0/render_service"]
    assert svc["uid"] == "graphics"
    assert svc["gid"] == ["graphics"]
    assert svc["once"] == 1
    assert svc["secon"] == "u:r:dijun_ddgr_seed:s0"
    cfg_raw = INIT_CFG.read_text(encoding="utf-8")
    assert "/bin/sh" not in cfg_raw and "sh_exec" not in cfg_raw
    assert "restorecon" not in cfg_raw, "chipset_init init.dijun.ddgr_cache.cfg must not run cross-domain restorecon"
    assert "mkdir /data/service/el0/render_service 0711 graphics graphics" in cfg_raw
    assert "\u00b7" not in cfg_raw and "\u30fb" not in cfg_raw

    cil_raw = SELINUX_CIL.read_text(encoding="utf-8")
    cil_rules = "\n".join(
        ln for ln in cil_raw.splitlines() if ln.strip() and not ln.lstrip().startswith(";")
    )
    assert "sh_exec" not in cil_rules
    assert "capability" not in cil_rules
    assert "chip_prod_file" not in cil_rules, "unused chip_prod_file grant must be removed from CIL rules"
    assert "chipset_init" not in cil_rules, "must not widen chipset_init domain"
    assert "(allow appspawn_40 data_service_el0_file_40 (dir (getattr mounton search)))" in cil_rules
    assert "(allow sceneboard_hap_40 data_service_el0_file_40 (dir (getattr search)))" in cil_rules
    assert "(allow sceneboard_hap_40 data_service_el0_file_40 (file (getattr map open read)))" in cil_rules

    sb_perms = _extract_cil_allow_perms(cil_rules, "sceneboard_hap_40")
    sb_forbidden = {
        "write", "create", "unlink", "rename", "setattr",
        "add_name", "remove_name", "rmdir", "relabelfrom", "relabelto", "append",
    }
    assert not (sb_perms & sb_forbidden), f"sceneboard_hap_40 has forbidden perms: {sb_perms & sb_forbidden}"

    ap_perms = _extract_cil_allow_perms(cil_rules, "appspawn_40")
    ap_forbidden = {
        "write", "create", "open", "read", "unlink", "rename", "setattr",
        "add_name", "remove_name", "rmdir", "relabelfrom", "relabelto", "append",
    }
    assert not (ap_perms & ap_forbidden), f"appspawn_40 has forbidden perms: {ap_perms & ap_forbidden}"
    assert ap_perms == {"getattr", "mounton", "search"}, f"unexpected appspawn_40 perms: {ap_perms}"

    assert "\u00b7" not in cil_raw and "\u30fb" not in cil_raw
    print("[PASS] T1: static init cfg (no cross-domain restorecon) & CIL least-privilege invariants")


def test_seeder_3mode_host(work: Path) -> None:
    modes = [
        ("normal", []),
        ("asan_ubsan_lsan", ["-fsanitize=address,undefined,leak"]),
        ("tsan", ["-fsanitize=thread"]),
    ]
    for mode, san in modes:
        mdir = work / f"host_{mode}"
        mdir.mkdir(parents=True, exist_ok=True)
        exe = mdir / f"dijun_ddgr_cache_seed_{mode}"
        run([
            "clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fno-omit-frame-pointer", *san,
            str(SEEDER_C), "-o", str(exe),
        ])

        # 1. Cold seed into fresh directory: creates ONLY 0-byte ShaderCache.ddgr, ZERO 32B ddgr_* placeholders
        tdir = mdir / "el0_rs"
        cp = run([str(exe), "--dir", str(tdir)])
        assert cp.returncode == 0, cp.stderr
        assert (tdir / "ShaderCache.ddgr").stat().st_size == 0
        assert stat.S_IMODE((tdir / "ShaderCache.ddgr").stat().st_mode) == 0o644
        assert list(tdir.glob("ddgr_*")) == [], f"must NOT emit 32B ddgr_* placeholders: {list(tdir.glob('ddgr_*'))}"
        assert run([str(exe), "--dir", str(tdir), "--verify"]).returncode == 0

        # 2. Idempotency: populated real caches & edge 32B files MUST NOT be overwritten or removed
        pop_k2h = tdir / "ddgr_k2h_cache_render_service"
        pop_sc = tdir / "ShaderCache.ddgr"
        k2h_payload = struct.pack("<QQQQ", EXPECTED_K2H_MAGIC, 1, EXPECTED_K2H_VER, 0x123456789ABCDEF0) + b"LIVE_ENTRY_DATA"
        sc_payload = b"LIVE_VK_PIPELINE_CACHE_BYTES_1234567890"
        pop_k2h.write_bytes(k2h_payload)
        pop_sc.write_bytes(sc_payload)

        unrelated_32 = tdir / "ddgr_h2s_cache_common"
        unrelated_32.write_bytes(b"X" * 32)
        count1_32 = tdir / "ddgr_k2h_cache_com.ohos.sceneboard"
        count1_32_blob = struct.pack("<QQQQ", EXPECTED_K2H_MAGIC, 1, EXPECTED_K2H_VER, EXPECTED_K2H_SUM)
        count1_32.write_bytes(count1_32_blob)
        badver_32 = tdir / "ddgr_h2s_cache_com.ohos.sceneboard"
        badver_32_blob = struct.pack("<QQQQ", EXPECTED_H2S_MAGIC, 0, EXPECTED_H2S_VER + 1, EXPECTED_H2S_SUM)
        badver_32.write_bytes(badver_32_blob)

        cp2 = run([str(exe), "--dir", str(tdir)])
        assert cp2.returncode == 0
        assert pop_k2h.read_bytes() == k2h_payload, "populated k2h cache was overwritten/removed!"
        assert pop_sc.read_bytes() == sc_payload, "populated ShaderCache.ddgr was overwritten!"
        assert unrelated_32.read_bytes() == b"X" * 32, "unrelated 32B file was wrongly removed!"
        assert count1_32.read_bytes() == count1_32_blob, "32B DDGR count==1 file was wrongly removed!"
        assert badver_32.read_bytes() == badver_32_blob, "32B count==0 wrong-version file was wrongly removed!"
        count1_32.unlink()
        badver_32.unlink()

        # 3. Legacy 32B count==0 placeholder pruning + --verify negative check
        prune_dir = mdir / "prune_legacy"
        legacy_files = write_all_6_legacy_placeholders(prune_dir)
        real_k2h = prune_dir / "ddgr_k2h_cache_render_service"
        real_k2h.write_bytes(k2h_payload)
        assert run([str(exe), "--dir", str(prune_dir), "--verify"], check=False).returncode != 0
        cp_p = run([str(exe), "--dir", str(prune_dir)])
        assert cp_p.returncode == 0, cp_p.stderr
        assert "pruned=5" in cp_p.stdout, cp_p.stdout
        assert real_k2h.read_bytes() == k2h_payload
        assert (prune_dir / "ShaderCache.ddgr").stat().st_size == 0
        for lf in legacy_files:
            if lf != real_k2h:
                assert not lf.exists(), f"legacy 32B placeholder not pruned: {lf}"
        assert run([str(exe), "--dir", str(prune_dir), "--verify"]).returncode == 0

        (prune_dir / "ddgr_h2s_cache_common").write_bytes(
            make_legacy_32b_placeholder(EXPECTED_H2S_MAGIC, EXPECTED_H2S_VER, EXPECTED_H2S_SUM)
        )
        assert run([str(exe), "--dir", str(prune_dir), "--verify"], check=False).returncode != 0
        assert run([str(exe), "--dir", str(prune_dir)]).returncode == 0
        assert not (prune_dir / "ddgr_h2s_cache_common").exists()

        # 4. Symlink attack rejections (victim, external 32B placeholder, symlink --dir, dangling --dir)
        victim = mdir / "outside_victim.txt"
        victim.write_text("DO_NOT_TOUCH", encoding="utf-8")
        sym_target = tdir / "ddgr_k2h_cache_com.ohos.sceneboard"
        sym_target.symlink_to(victim)
        assert run([str(exe), "--dir", str(tdir)], check=False).returncode != 0
        assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH"
        sym_target.unlink()

        ext_32 = mdir / "outside_legacy_32b"
        ext_32_blob = make_legacy_32b_placeholder(EXPECTED_K2H_MAGIC, EXPECTED_K2H_VER, EXPECTED_K2H_SUM)
        ext_32.write_bytes(ext_32_blob)
        sym_32 = tdir / "ddgr_k2h_cache_com.ohos.sceneboard"
        sym_32.symlink_to(ext_32)
        assert run([str(exe), "--dir", str(tdir)], check=False).returncode != 0
        assert ext_32.exists() and ext_32.read_bytes() == ext_32_blob
        sym_32.unlink()

        sym_dir_target = mdir / "real_dir_for_sym"
        sym_dir_target.mkdir(parents=True, exist_ok=True)
        sym_dir = mdir / "symlink_dir"
        sym_dir.symlink_to(sym_dir_target)
        assert run([str(exe), "--dir", str(sym_dir)], check=False).returncode != 0
        assert not (sym_dir_target / "ShaderCache.ddgr").exists()
        sym_dir.unlink()

        dangling_dir = mdir / "dangling_sym_dir"
        dangling_dir.symlink_to(mdir / "does_not_exist_target")
        assert run([str(exe), "--dir", str(dangling_dir)], check=False).returncode != 0
        dangling_dir.unlink()

        sym_sc = mdir / "sym_sc_dir"
        sym_sc.mkdir(parents=True, exist_ok=True)
        (sym_sc / "ShaderCache.ddgr").symlink_to(victim)
        assert run([str(exe), "--dir", str(sym_sc)], check=False).returncode != 0
        assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH"

        # 5. Negative regression: --preset MUST fail closed (exit 2) and write ZERO files
        pdir = mdir / "presets_forbidden"
        cp_preset = run([str(exe), "--dir", str(pdir), "--preset"], check=False)
        assert cp_preset.returncode == 2, f"expected exit 2 for --preset, got {cp_preset.returncode}"
        assert not pdir.exists(), "--preset must not create directory or files!"

        # 6. --verify fails on missing ShaderCache.ddgr
        (tdir / "ShaderCache.ddgr").unlink()
        assert run([str(exe), "--dir", str(tdir), "--verify"], check=False).returncode != 0

        print(f"[PASS] T2 ({mode}): zero-32B cold-seed, idempotency, edge-32B-keep, legacy-prune, symlink-reject, --preset fail-closed, verify")


def test_sandbox_patcher(work: Path) -> None:
    sdir = work / "sandbox"
    sdir.mkdir(parents=True, exist_ok=True)

    # Negative regression: --gen-presets MUST fail closed (exit 2) and emit ZERO files
    pdir = sdir / "chip_prod_graphic"
    cp_gen = run(["python3", "-B", str(PATCHER_PY), "--gen-presets", str(pdir)], check=False)
    assert cp_gen.returncode == 2, f"expected exit 2 for --gen-presets, got {cp_gen.returncode}"
    assert not pdir.exists(), "--gen-presets must not emit 32B placeholder files!"

    # --prune-presets removes only exact legacy 32B count==0 placeholders, preserves real/edge 32B files
    legacy_dir = sdir / "legacy_presets"
    write_all_6_legacy_placeholders(legacy_dir)
    real_file = legacy_dir / "ddgr_k2h_cache_render_service"
    real_blob = struct.pack("<QQQQ", EXPECTED_K2H_MAGIC, 2, EXPECTED_K2H_VER, 0xCAFEBABE) + b"REAL"
    real_file.write_bytes(real_blob)
    other_32 = legacy_dir / "ddgr_h2s_cache_common"
    other_32.write_bytes(b"Z" * 32)
    count1_32 = legacy_dir / "ddgr_k2h_cache_com.ohos.sceneboard"
    count1_32_blob = struct.pack("<QQQQ", EXPECTED_K2H_MAGIC, 1, EXPECTED_K2H_VER, EXPECTED_K2H_SUM)
    count1_32.write_bytes(count1_32_blob)
    badver_32 = legacy_dir / "ddgr_h2s_cache_com.ohos.sceneboard"
    badver_32_blob = struct.pack("<QQQQ", EXPECTED_H2S_MAGIC, 0, EXPECTED_H2S_VER + 1, EXPECTED_H2S_SUM)
    badver_32.write_bytes(badver_32_blob)
    cp_pr = run(["python3", "-B", str(PATCHER_PY), "--prune-presets", str(legacy_dir)])
    assert cp_pr.returncode == 0, cp_pr.stderr
    assert "pruned_legacy_placeholders=2 kept=4" in cp_pr.stdout, cp_pr.stdout
    assert real_file.read_bytes() == real_blob
    assert other_32.read_bytes() == b"Z" * 32
    assert count1_32.read_bytes() == count1_32_blob
    assert badver_32.read_bytes() == badver_32_blob

    # Negative regression: --prune-presets rejects symlink file and dangling symlink dir
    ext_placeholder = sdir / "ext_legacy_32"
    ext_blob = make_legacy_32b_placeholder(EXPECTED_K2H_MAGIC, EXPECTED_K2H_VER, EXPECTED_K2H_SUM)
    ext_placeholder.write_bytes(ext_blob)
    sym_file_dir = sdir / "sym_file_dir"
    sym_file_dir.mkdir(parents=True, exist_ok=True)
    (sym_file_dir / "ddgr_k2h_cache_common").symlink_to(ext_placeholder)
    assert run(["python3", "-B", str(PATCHER_PY), "--prune-presets", str(sym_file_dir)], check=False).returncode != 0
    assert ext_placeholder.exists() and ext_placeholder.read_bytes() == ext_blob

    dangling_pdir = sdir / "dangling_prune_dir"
    dangling_pdir.symlink_to(sdir / "nonexistent_dir_target")
    assert run(["python3", "-B", str(PATCHER_PY), "--prune-presets", str(dangling_pdir)], check=False).returncode != 0
    dangling_pdir.unlink()

    sample = {
        "common": [{"top-sandbox-switch": "ON"}],
        "individual": [
            {
                "com.ohos.sceneboard": [
                    {
                        "mount-paths": [
                            {
                                "src-path": "/data/service/el1/public/themes",
                                "sandbox-path": "/data/themes",
                                "sandbox-flags": ["bind", "rec"],
                                "check-action-status": "false",
                            },
                            {
                                "src-path": "/chip_prod/etc/graphic",
                                "sandbox-path": "/chip_prod/etc/graphic",
                                "sandbox-flags": ["bind", "rec", "rdonly"],
                                "check-action-status": "false",
                            },
                        ]
                    }
                ]
            },
            {
                "com.ohos.settings": [
                    {
                        "mount-paths": [
                            {
                                "src-path": "/data/service/el1/public/settings",
                                "sandbox-path": "/data/settings",
                                "sandbox-flags": ["bind", "rec"],
                                "check-action-status": "false",
                            }
                        ]
                    }
                ]
            },
        ],
    }
    in_json = sdir / "appdata-sandbox.in.json"
    out_json = sdir / "appdata-sandbox.out.json"
    out_json2 = sdir / "appdata-sandbox.out2.json"
    in_json.write_text(json.dumps(sample, indent=4), encoding="utf-8")

    run(["python3", "-B", str(PATCHER_PY), "--sandbox-in", str(in_json), "--sandbox-out", str(out_json)])
    run(["python3", "-B", str(PATCHER_PY), "--sandbox-in", str(out_json), "--sandbox-out", str(out_json2)])
    assert out_json.read_bytes() == out_json2.read_bytes(), "sandbox patcher not idempotent!"

    patched = json.loads(out_json.read_text(encoding="utf-8"))
    sb_mounts = patched["individual"][0]["com.ohos.sceneboard"][0]["mount-paths"]
    srcs = [m["src-path"] for m in sb_mounts]
    assert "/data/service/el0/render_service" in srcs
    assert "/chip_prod/etc/graphic" not in srcs, "legacy /chip_prod/etc/graphic mount must be removed!"
    ohos_130_flags = {
        "rec", "MS_REC", "bind", "MS_BIND", "move", "MS_MOVE", "slave", "MS_SLAVE",
        "rdonly", "MS_RDONLY", "shared", "MS_SHARED", "unbindable", "MS_UNBINDABLE",
        "remount", "MS_REMOUNT", "nosuid", "MS_NOSUID", "nodev", "MS_NODEV",
        "noexec", "MS_NOEXEC", "noatime", "MS_NOATIME", "lazytime", "MS_LAZYTIME",
    }
    for m in sb_mounts:
        if m["src-path"] == "/data/service/el0/render_service":
            flags = m["sandbox-flags"]
            assert "ro" not in flags
            assert flags == ["bind", "rec", "rdonly"]
            assert all(f in ohos_130_flags for f in flags)
            assert m["check-action-status"] == "false"

    legacy_json = sdir / "appdata-sandbox.legacy.json"
    legacy_out = sdir / "appdata-sandbox.legacy.out.json"
    legacy_doc = json.loads(json.dumps(sample))
    legacy_doc["individual"][0]["com.ohos.sceneboard"][0]["mount-paths"].append({
        "src-path": "/chip_prod/etc/graphic",
        "sandbox-path": "/data/legacy_graphic_alias",
        "sandbox-flags": ["bind", "rec", "rdonly"],
        "check-action-status": "false",
    })
    legacy_doc["individual"][0]["com.ohos.sceneboard"][0]["mount-paths"].append({
        "src-path": "/wrong/source",
        "sandbox-path": "/data/service/el0/render_service",
        "sandbox-flags": ["bind", "rec", "ro"],
        "check-action-status": "true",
    })
    legacy_json.write_text(json.dumps(legacy_doc, indent=4), encoding="utf-8")
    run(["python3", "-B", str(PATCHER_PY), "--sandbox-in", str(legacy_json), "--sandbox-out", str(legacy_out)])
    leg_mounts = json.loads(legacy_out.read_text(encoding="utf-8"))["individual"][0]["com.ohos.sceneboard"][0]["mount-paths"]
    assert all(m["src-path"] != "/chip_prod/etc/graphic" and m["sandbox-path"] != "/chip_prod/etc/graphic" for m in leg_mounts)
    for m in leg_mounts:
        if m["sandbox-path"] == "/data/service/el0/render_service":
            assert m["src-path"] == "/data/service/el0/render_service"
            assert m["sandbox-flags"] == ["bind", "rec", "rdonly"]
            assert m["check-action-status"] == "false"
    assert patched["individual"][1]["com.ohos.settings"] == sample["individual"][1]["com.ohos.settings"]
    print("[PASS] T3: appdata_sandbox_ddgr_patch.py --gen-presets fail-closed, --prune-presets, symlink-reject, .130 rdonly patch")


def test_seeder_arm64_r1_r2(
    work: Path,
    export_dir: Path | None,
    allow_skip_offline: bool,
    skipped: list[str],
) -> None:
    tc = resolve_arm64_toolchain()
    if tc is None:
        if allow_skip_offline:
            skipped.append("T4")
            print("[SKIP] T4: OHOS ARM64 toolchain unavailable (--allow-skip-offline)")
            return
        raise RuntimeError("T4 FAIL-CLOSED: OHOS ARM64 toolchain unavailable (pass --allow-skip-offline to skip)")
    clang_bin, llvm_readelf, llvm_nm, clang_inc, ld_flags = tc

    crt1_c = PKG_ROOT / "src/router/dijun_ohos_crt1.c"
    assert crt1_c.is_file(), f"missing {crt1_c}"

    def compile_one(tag: str, tz: str) -> Path:
        rdir = work / f"arm64_{tag}"
        rdir.mkdir(parents=True, exist_ok=True)
        out_bin = rdir / "dijun_ddgr_cache_seed"
        crt_o = rdir / "dijun_ohos_crt1.o"
        seed_o = rdir / "dijun_ddgr_cache_seed.o"
        env = dict(os.environ, LC_ALL="C", LANG="C", TZ=tz, SOURCE_DATE_EPOCH="1764201600", TMPDIR=str(rdir))
        prefix_maps = [
            f"-fdebug-prefix-map={rdir}=/r",
            f"-ffile-prefix-map={rdir}=/r",
            f"-fdebug-prefix-map={PKG_ROOT}=.",
            f"-ffile-prefix-map={PKG_ROOT}=.",
            f"-fdebug-prefix-map={HOME_DIR}=/build",
            f"-ffile-prefix-map={HOME_DIR}=/build",
        ]
        cflags = [
            "--target=aarch64-linux-ohos",
            "-std=c11", "-O2", "-fPIE", "-fno-plt",
            "-mbranch-protection=standard", "-fno-emulated-tls", "-fno-stack-protector",
            "-Wall", "-Wextra", "-Werror",
            *prefix_maps,
            "-nostdinc",
            "-isystem", OHOS_ARCH_INC,
            "-isystem", OHOS_INC,
            "-isystem", clang_inc,
        ]
        run([clang_bin, *cflags, "-c", str(crt1_c), "-o", str(crt_o)], env=env)
        run([clang_bin, *cflags, "-c", str(SEEDER_C), "-o", str(seed_o)], env=env)
        run([
            clang_bin,
            "--target=aarch64-linux-ohos",
            *ld_flags, "-pie", "-nostdlib",
            "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
            "-Wl,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--build-id=none",
            str(crt_o), str(seed_o), OHOS_LIBC,
            "-o", str(out_bin),
        ], env=env)
        return out_bin

    b1 = compile_one("r1_short", "UTC")
    b2 = compile_one("r2_long_different_tz_path", "Asia/Shanghai")
    h1 = hashlib.sha256(b1.read_bytes()).hexdigest()
    h2 = hashlib.sha256(b2.read_bytes()).hexdigest()
    assert h1 == h2, f"ARM64 seeder R1 != R2: {h1} != {h2}"

    dyn = run([llvm_readelf, "-d", str(b1)]).stdout
    ph = run([llvm_readelf, "-l", str(b1)]).stdout
    notes = run([llvm_readelf, "-n", str(b1)]).stdout
    undef = {ln.strip().split()[-1].split("@")[0] for ln in run([llvm_nm, "-Du", str(b1)]).stdout.splitlines() if ln.strip()}
    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    assert needed == ["libc.so"], f"unexpected DT_NEEDED={needed}"
    assert "BTI" in notes and "PAC" in notes, f"missing BTI+PAC note:\n{notes}"
    assert "GNU_RELRO" in ph and ("BIND_NOW" in dyn or "NOW" in dyn)
    assert "RWE" not in ph
    forbidden = {"system", "popen", "execve", "chmod", "fchmod", "chown", "fchown", "abort", "link", "linkat"}
    assert not (undef & forbidden), f"forbidden UND syms: {undef & forbidden}"

    if export_dir is not None:
        export_dir.mkdir(parents=True, exist_ok=True)
        dst = export_dir / "dijun_ddgr_cache_seed"
        dst.write_bytes(b1.read_bytes())
        dst.chmod(0o755)
        assert hashlib.sha256(dst.read_bytes()).hexdigest() == h1
        print(f"[PASS] T4: ARM64 dijun_ddgr_cache_seed R1==R2 sha256={h1} size={b1.stat().st_size} DT_NEEDED={needed} exported={dst}")
    else:
        print(f"[PASS] T4: ARM64 dijun_ddgr_cache_seed R1==R2 sha256={h1} size={b1.stat().st_size} DT_NEEDED={needed} (no export)")


def parse_neverallow_verbose(output: str) -> dict:
    hdrs: list[str] = []
    blocks: list[tuple[str, str, list[str]]] = []
    cur_hdr: str | None = None
    cur_rule = ""
    cur_allows: list[str] = []
    lines = output.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        s = ln.strip()
        if s.startswith(("neverallow check failed", "neverallowx check failed")):
            if cur_hdr is not None:
                blocks.append((cur_hdr, cur_rule, sorted(cur_allows)))
            m = re.match(r"^(neverallowx? check failed at ).*/([^/]+:\d+)(.*)$", s)
            cur_hdr = (m.group(1) + m.group(2) + m.group(3)) if m else s
            hdrs.append(cur_hdr)
            cur_rule = ""
            cur_allows = []
            if i + 1 < len(lines) and lines[i + 1].lstrip().startswith("(neverallow"):
                cur_rule = lines[i + 1].strip()
                i += 1
        elif cur_hdr is not None and re.match(r"^\s+allowx?\s+at\s+", ln):
            m = re.match(r"^\s+(allowx?\s+at\s+).*/([^/]+:\d+)(.*)$", ln)
            loc = (m.group(1) + m.group(2) + m.group(3)) if m else s
            rule_txt = ""
            if i + 1 < len(lines) and lines[i + 1].lstrip().startswith("(allow"):
                rule_txt = lines[i + 1].strip()
                i += 1
            cur_allows.append(f"{loc} :: {rule_txt}")
        i += 1
    if cur_hdr is not None:
        blocks.append((cur_hdr, cur_rule, sorted(cur_allows)))
    norm_full = "\n".join(
        f"{h}\n  {r}\n" + "\n".join(f"    {a}" for a in als)
        for h, r, als in blocks
    )
    na = sum(1 for h in hdrs if h.startswith("neverallow check failed"))
    nx = sum(1 for h in hdrs if h.startswith("neverallowx check failed"))
    return {
        "na": na,
        "nx": nx,
        "blocks": blocks,
        "headers_sha256": hashlib.sha256("\n".join(hdrs).encode("utf-8")).hexdigest(),
        "verbose_allow_hits": sum(len(b[2]) for b in blocks),
        "verbose_full_sha256": hashlib.sha256(norm_full.encode("utf-8")).hexdigest(),
    }


def test_file_contexts_and_selinux_strict_gate(
    work: Path,
    allow_skip_offline: bool,
    skipped: list[str],
) -> None:
    cil_base_env = os.environ.get("DIJUN_DDGR_CIL_BASE")
    cil_candidates = [
        Path(cil_base_env) if cil_base_env else None,
        HOME_DIR / ".cache/paeonia-tmp/r8_r10_1bde/gfx_vpu/ro_extract/cils",
        HOME_DIR / ".cache/paeonia-tmp/r8-r10-b000019/selinux_work/base",
    ]
    cil_base = next((p for p in cil_candidates if p is not None and p.is_dir()), None)
    secilc = Path(os.environ.get("SECILC_BIN", str(HOME_DIR / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35")))
    if cil_base is None or not secilc.is_file():
        if allow_skip_offline:
            skipped.append("T5")
            print("[SKIP] T5: offline secilc35 / CIL base not present (--allow-skip-offline)")
            return
        raise RuntimeError("T5 FAIL-CLOSED: offline secilc35 or CIL base missing (pass --allow-skip-offline to skip)")

    # 1. Verify all 5 exact /data/*/shader_cache file_contexts entries in both system and vendor contexts
    for ctx_name in ("system_file_contexts", "vendor_file_contexts"):
        ctx_path = cil_base / ctx_name
        assert ctx_path.is_file(), f"missing {ctx_path}"
        entries = set()
        for ln in ctx_path.read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split()
            if len(parts) >= 2:
                entries.add((parts[0], parts[1]))
        for want_path, want_ctx in EXPECTED_SHADER_CACHE_CONTEXTS:
            assert (want_path, want_ctx) in entries, f"{ctx_name} missing {(want_path, want_ctx)}"

    def resolve_cils(names: list[str]) -> list[Path]:
        out: list[Path] = []
        for n in names:
            p = cil_base / n
            if not p.is_file() and n.startswith("compatible_"):
                p = cil_base / n.replace("compatible_", "compat_")
            assert p.is_file(), f"missing base CIL {p}"
            out.append(p)
        return out

    ret_base = resolve_cils(RETAIL_CIL_NAMES)
    dev_base = resolve_cils(DEV_CIL_NAMES)

    sc_txt = (cil_base / "system_common.cil").read_text(encoding="utf-8")
    for req_rule in (
        "(allow init data_local_shadercache (dir (add_name create getattr open read relabelto search setattr write)))",
        "(allow init data_app_el1_shadercache (dir (add_name create getattr open read relabelto search setattr write)))",
        "(allow init data_service_el1_shadercache (dir (add_name create getattr open read relabelto search setattr write)))",
        "(allow appspawn data_local_shadercache (dir (getattr mounton search)))",
        "(allow appspawn data_app_el1_shadercache (dir (getattr mounton search)))",
        "(allow appspawn data_service_el1_shadercache (dir (getattr mounton search)))",
        "(allow render_service data_local_shadercache (file (create getattr map open read rename setattr unlink write)))",
        "(allow render_service data_service_el1_shadercache (file (create getattr map open read rename setattr unlink write)))",
        "(allow render_service data_app_el1_shadercache (file (getattr map open read)))",
    ):
        assert req_rule in sc_txt, f"base system_common.cil missing {req_rule}"

    # 2. Strict NO-N secilc35 -O -v neverallow delta == 0 check (combined stdout + stderr)
    swork = work / "selinux"
    swork.mkdir(parents=True, exist_ok=True)
    tmpd = swork / "tmp"
    tmpd.mkdir(exist_ok=True)
    env_r1 = dict(os.environ, LC_ALL="C", LANG="C", TZ="UTC", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1764201600")
    env_r2 = dict(os.environ, LC_ALL="C", LANG="C", TZ="Asia/Shanghai", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1764201600")

    fatals = (
        "Failed to parse",
        "Failed to resolve",
        "Failed to compile",
        "Invalid statement",
        "Unknown symbol",
        "Duplicate declaration",
    )

    def _run_no_n(job: tuple[str, list[Path]]) -> tuple[str, dict]:
        tag, cils = job
        cp = run(
            [
                str(secilc), "-m", "-M", "true", "-G", "-O", "-v", "-c", "31",
                "-U", "deny", "-f", "/dev/null", "-o", str(swork / f"{tag}_non.pol"),
            ] + [str(c) for c in cils],
            env=env_r1, check=False, timeout=240,
        )
        comb = cp.stdout + "\n" + cp.stderr
        assert cp.returncode >= 0, f"secilc35 terminated by signal rc={cp.returncode} on {tag}"
        for fatal in fatals:
            assert fatal not in comb, f"secilc35 fatal ({fatal}) on {tag}: {comb[-600:]}"
        parsed = parse_neverallow_verbose(comb)
        if cp.returncode != 0 and parsed["na"] == 0 and parsed["nx"] == 0:
            raise RuntimeError(f"secilc35 failed rc={cp.returncode} on {tag}: {comb[-600:]}")
        return tag, parsed

    jobs = [
        ("pre_retail", ret_base),
        ("post_retail", ret_base + [SELINUX_CIL]),
        ("pre_dev", dev_base),
        ("post_dev", dev_base + [SELINUX_CIL]),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        sres = dict(ex.map(_run_no_n, jobs))

    for flv, k0, k1 in (("retail", "pre_retail", "post_retail"), ("dev", "pre_dev", "post_dev")):
        r0, r1 = sres[k0], sres[k1]
        assert r0["na"] > 0, f"{flv} baseline reported na=0 (refusing false PASS)"
        assert r1["na"] == r0["na"] and r1["nx"] == r0["nx"], (
            f"{flv} neverallow delta nonzero: {(r0['na'], r0['nx'])} -> {(r1['na'], r1['nx'])}"
        )
        assert r1["headers_sha256"] == r0["headers_sha256"], f"{flv} neverallow headers changed"
        assert r1["verbose_allow_hits"] == r0["verbose_allow_hits"], (
            f"{flv} verbose allow hit delta: {r0['verbose_allow_hits']} -> {r1['verbose_allow_hits']}"
        )
        assert r1["blocks"] == r0["blocks"], f"{flv} verbose allow/allowx violation blocks differ"
        assert r1["verbose_full_sha256"] == r0["verbose_full_sha256"], f"{flv} verbose_full_sha256 changed"

        # R1 == R2 deterministic binary compile check (-N -c 31)
        p1 = swork / f"{flv}_r1.31"
        p2 = swork / f"{flv}_r2.31"
        cils = ret_base + [SELINUX_CIL] if flv == "retail" else dev_base + [SELINUX_CIL]
        run([str(secilc), "-m", "-M", "true", "-G", "-N", "-c", "31", "-U", "deny", "-f", "/dev/null", "-o", str(p1)] + [str(c) for c in cils], env=env_r1, timeout=240)
        run([str(secilc), "-m", "-M", "true", "-G", "-N", "-c", "31", "-U", "deny", "-f", "/dev/null", "-o", str(p2)] + [str(c) for c in cils], env=env_r2, timeout=240)
        ph1 = hashlib.sha256(p1.read_bytes()).hexdigest()
        ph2 = hashlib.sha256(p2.read_bytes()).hexdigest()
        assert ph1 == ph2, f"{flv} policy R1 != R2"
        print(
            f"[PASS] T5 ({flv}): 5/5 shader_cache fc, strict NO-N -O -v "
            f"na={r0['na']}->{r1['na']} nx={r0['nx']}->{r1['nx']} "
            f"hits={r0['verbose_allow_hits']}->{r1['verbose_allow_hits']} "
            f"hdr_eq=True full_eq=True, R1==R2 sha256={ph1[:16]}..."
        )

    # Full avtab_query verification (fail-closed unless --allow-skip-offline)
    hm_dir = WS_ROOT / "local-build"
    avtab = hm_dir / "fix-r3-selinux-day0-enforcing-nosuid-avc-20261207/out/avtab_query"
    q0b_dir = hm_dir / "fx-beta-m4-q0b-uasp-gate-l-and-phase2-avc-delta-20261210/scripts"
    if not (avtab.is_file() and q0b_dir.is_dir()):
        if allow_skip_offline:
            skipped.append("T5b")
            print("[SKIP] T5b: avtab_query / q0b helper unavailable (--allow-skip-offline)")
            return
        raise RuntimeError(
            f"T5b FAIL-CLOSED: avtab_query or q0b scripts missing under WS_ROOT={WS_ROOT} "
            "(set UNIOHOS_WORKSPACE or pass --allow-skip-offline)"
        )
    sys.path.insert(0, str(q0b_dir))
    import verify_m4_q0b_selinux_stack as q0b  # type: ignore
    pre478, _, _, _, _ = q0b._load_shared_modules(WS_ROOT)
    for flv in ("retail", "dev"):
        p1 = swork / f"{flv}_r1.31"
        pos_qs = [
            ("init", "dijun_ddgr_seed_exec", "file", "execute", ""),
            ("init", "dijun_ddgr_seed", "process", "transition", ""),
            ("dijun_ddgr_seed", "dijun_ddgr_seed_exec", "file", "entrypoint", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "dir", "add_name", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "file", "create", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "file", "write", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "file", "unlink", ""),
            ("appspawn", "data_service_el0_file", "dir", "getattr", ""),
            ("appspawn", "data_service_el0_file", "dir", "search", ""),
            ("appspawn", "data_service_el0_file", "dir", "mounton", ""),
            ("sceneboard_hap", "data_service_el0_file", "dir", "search", ""),
            ("sceneboard_hap", "data_service_el0_file", "file", "open", ""),
            ("sceneboard_hap", "data_service_el0_file", "file", "read", ""),
            ("sceneboard_hap", "data_service_el0_file", "file", "map", ""),
            ("render_service", "data_service_el0_file", "file", "write", ""),
        ]
        neg_qs = [
            ("dijun_ddgr_seed", "sh_exec", "file", "execute", ""),
            ("dijun_ddgr_seed", "chip_prod_file", "file", "read", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "file", "link", ""),
            ("dijun_ddgr_seed", "data_file", "dir", "write", ""),
            ("dijun_ddgr_seed", "dijun_ddgr_seed", "capability", "chown", ""),
            ("dijun_ddgr_seed", "dijun_ddgr_seed", "capability", "dac_override", ""),
            ("appspawn", "data_service_el0_file", "dir", "write", ""),
            ("sceneboard_hap", "data_service_el0_file", "file", "write", ""),
            ("sceneboard_hap", "data_service_el0_file", "dir", "add_name", ""),
        ]
        pres = q0b.avtab_batch(avtab, p1, pos_qs, env=env_r1, pre478=pre478)
        nres = q0b.avtab_batch(avtab, p1, neg_qs, env=env_r1, pre478=pre478)
        assert all(r.startswith("ALLOW ") for r in pres), pres
        assert all(r.startswith(("DENY ", "XDENY ")) for r in nres), nres
        print(f"[PASS] T5b ({flv}): avtab_query POS={len(pos_qs)}/{len(pos_qs)} NEG={len(neg_qs)}/{len(neg_qs)}")


def main() -> int:
    ap = argparse.ArgumentParser(description="DDGR cache & SELinux offline verification suite")
    ap.add_argument(
        "--allow-skip-offline",
        action="store_true",
        help="Allow skipping T4/T5/T5b when external toolchains or avtab_query are absent",
    )
    ap.add_argument(
        "--export-bin",
        nargs="?",
        const=str(DEFAULT_OUT_DIR),
        default=None,
        help="Explicitly export verified ARM64 dijun_ddgr_cache_seed to PATH (default: $DIJUN_DDGR_OUT_DIR)",
    )
    args = ap.parse_args()
    export_dir = Path(args.export_bin) if args.export_bin is not None else None
    skipped: list[str] = []

    if SCRATCH_ROOT.exists():
        safe_clean_dir(SCRATCH_ROOT)
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    test_static_init_cfg_and_cil_hygiene()
    test_seeder_3mode_host(SCRATCH_ROOT)
    test_sandbox_patcher(SCRATCH_ROOT)
    test_seeder_arm64_r1_r2(SCRATCH_ROOT, export_dir, args.allow_skip_offline, skipped)
    test_file_contexts_and_selinux_strict_gate(SCRATCH_ROOT, args.allow_skip_offline, skipped)
    if skipped:
        print(f"TEST_R8_R10_DDGR_CACHE=PASS_WITH_SKIPS skipped={skipped}")
    else:
        print("TEST_R8_R10_DDGR_CACHE=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
