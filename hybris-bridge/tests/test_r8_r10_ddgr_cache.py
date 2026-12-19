#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
R8-r10 Stage 1E (R10-P0-4) offline verification suite for DDGR persistent cache
seeding, appdata-sandbox.json patching, ARM64 R1 == R2 cross-compilation, and
strict secilc35 NO-N neverallow + avtab_query SELinux gating.

All build/test scratch files are written strictly under NVMe cache (never /tmp
or /dev/shm). Zero device commands.
"""
from __future__ import annotations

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
WS_ROOT = Path(os.environ.get("UNIOHOS_WORKSPACE", "${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}"))
SCRATCH_ROOT = Path(
    os.environ.get(
        "DIJUN_DDGR_TEST_SCRATCH",
        str(HOME_DIR / ".cache/paeonia-tmp/r8_r10_1bde/gfx_vpu/ddgr_cache_test"),
    )
)

UNIOHOS_LLVM_BIN = HOME_DIR / "paeonia-toolchains/llvm/bin"
OHOS_CLANG = str(UNIOHOS_LLVM_BIN / "clang")
LLVM_READELF = str(UNIOHOS_LLVM_BIN / "llvm-readelf")
LLVM_NM = str(UNIOHOS_LLVM_BIN / "llvm-nm")
OHOS_INC = str(HOME_DIR / "uniohos-sdk/openharmony/native/sysroot/usr/include")
OHOS_ARCH_INC = f"{OHOS_INC}/aarch64-linux-ohos"
OHOS_LIBC = str(HOME_DIR / "uniohos-sdk/openharmony/native/sysroot/usr/lib/aarch64-linux-ohos/libc.so")
CLANG_INC = str(HOME_DIR / "paeonia-toolchains/llvm/lib/clang/18/include")
OHOS_CRT_DIR = str(HOME_DIR / "uniohos-sdk/openharmony/native/sysroot/usr/lib/aarch64-linux-ohos")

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


def safe_clean_dir(target: Path) -> None:
    if not target.exists():
        return
    for p in sorted(target.rglob("*"), reverse=True):
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    target.rmdir()


def ddgr_hash64_words(item_count: int, version: int) -> int:
    # Exact match to libddgr.z.so LoadFromFile @0x3ccc90..0x3cccb4:
    # Hash64State(0xcbf29ce484222325) fed 64-bit words (item_count, version).
    h = 0xCBF29CE484222325
    for w in (item_count, version):
        h ^= w
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def verify_ddgr_header(path: Path, exp_magic: int, exp_ver: int, exp_sum: int) -> None:
    raw = path.read_bytes()
    assert len(raw) == 32, f"{path}: expected 32B, got {len(raw)}"
    magic, cnt, ver, csum = struct.unpack("<QQQQ", raw)
    assert magic == exp_magic, f"{path}: magic={hex(magic)} != {hex(exp_magic)}"
    assert cnt == 0, f"{path}: count={cnt} != 0"
    assert ver == exp_ver, f"{path}: ver={hex(ver)} != {hex(exp_ver)}"
    assert csum == exp_sum, f"{path}: sum={hex(csum)} != {hex(exp_sum)}"
    assert ddgr_hash64_words(cnt, ver) == csum, f"{path}: word-wise FNV-1a-64 mismatch"


def run(cmd: list[str], env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, env=env, text=True, capture_output=True, check=check)


def test_static_init_cfg_and_cil_hygiene() -> None:
    cfg = json.loads(INIT_CFG.read_text(encoding="utf-8"))
    svcs = cfg["services"]
    assert len(svcs) == 1
    svc = svcs[0]
    assert svc["name"] == "dijun_ddgr_cache_seed"
    assert svc["path"][0] == "/vendor/bin/dijun_ddgr_cache_seed"
    assert svc["uid"] == "graphics"
    assert svc["gid"] == ["graphics"]
    assert svc["once"] == 1
    assert svc["secon"] == "u:r:dijun_ddgr_seed:s0"
    cfg_raw = INIT_CFG.read_text(encoding="utf-8")
    assert "/bin/sh" not in cfg_raw and "sh_exec" not in cfg_raw
    assert "\u00b7" not in cfg_raw and "\u30fb" not in cfg_raw

    cil_raw = SELINUX_CIL.read_text(encoding="utf-8")
    cil_rules = "\n".join(
        ln for ln in cil_raw.splitlines() if ln.strip() and not ln.lstrip().startswith(";")
    )
    assert "sh_exec" not in cil_rules
    assert "capability" not in cil_rules
    assert "(allow sceneboard_hap_40 data_service_el0_file_40 (file (getattr map open read)))" in cil_rules
    assert "\u00b7" not in cil_raw and "\u30fb" not in cil_raw
    print("[PASS] T1: static init cfg & CIL security invariants")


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

        # 1. Cold seed into fresh directory
        tdir = mdir / "el0_rs"
        cp = run([str(exe), "--dir", str(tdir)])
        assert cp.returncode == 0, cp.stderr
        assert (tdir / "ShaderCache.ddgr").stat().st_size == 0
        assert stat.S_IMODE((tdir / "ShaderCache.ddgr").stat().st_mode) == 0o644
        for proc in EXPECTED_PROCS:
            verify_ddgr_header(tdir / f"ddgr_k2h_cache_{proc}", EXPECTED_K2H_MAGIC, EXPECTED_K2H_VER, EXPECTED_K2H_SUM)
            verify_ddgr_header(tdir / f"ddgr_h2s_cache_{proc}", EXPECTED_H2S_MAGIC, EXPECTED_H2S_VER, EXPECTED_H2S_SUM)

        # --verify passes
        cp_v = run([str(exe), "--dir", str(tdir), "--verify"])
        assert cp_v.returncode == 0, cp_v.stderr

        # 2. Idempotency: populated caches MUST NOT be overwritten
        pop_k2h = tdir / "ddgr_k2h_cache_render_service"
        pop_sc = tdir / "ShaderCache.ddgr"
        k2h_payload = struct.pack("<QQQQ", EXPECTED_K2H_MAGIC, 1, EXPECTED_K2H_VER, 0x123456789ABCDEF0) + b"LIVE_ENTRY_DATA"
        sc_payload = b"LIVE_VK_PIPELINE_CACHE_BYTES_1234567890"
        pop_k2h.write_bytes(k2h_payload)
        pop_sc.write_bytes(sc_payload)

        cp2 = run([str(exe), "--dir", str(tdir)])
        assert cp2.returncode == 0
        assert pop_k2h.read_bytes() == k2h_payload, "populated k2h cache was overwritten!"
        assert pop_sc.read_bytes() == sc_payload, "populated ShaderCache.ddgr was overwritten!"

        # 3. Truncated 0-byte k2h file gets healed while populated stays intact
        trunc_h2s = tdir / "ddgr_h2s_cache_com.ohos.sceneboard"
        trunc_h2s.write_bytes(b"")
        cp3 = run([str(exe), "--dir", str(tdir)])
        assert cp3.returncode == 0
        verify_ddgr_header(trunc_h2s, EXPECTED_H2S_MAGIC, EXPECTED_H2S_VER, EXPECTED_H2S_SUM)
        assert pop_k2h.read_bytes() == k2h_payload

        # 4. Symlink attack rejection: never overwrite external file via symlink
        victim = mdir / "outside_victim.txt"
        victim.write_text("DO_NOT_TOUCH", encoding="utf-8")
        sym_target = tdir / "ddgr_k2h_cache_com.ohos.sceneboard"
        sym_target.unlink()
        sym_target.symlink_to(victim)
        cp4 = run([str(exe), "--dir", str(tdir)], check=False)
        assert cp4.returncode != 0, "seeder should fail closed on symlink target!"
        assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH", "symlink victim was modified!"
        sym_target.unlink()
        cp5 = run([str(exe), "--dir", str(tdir)])
        assert cp5.returncode == 0

        # 5. Preset mode (--preset: creates 6 k2h/h2s files without ShaderCache.ddgr)
        pdir = mdir / "presets_c"
        cp6 = run([str(exe), "--dir", str(pdir), "--preset"])
        assert cp6.returncode == 0
        assert not (pdir / "ShaderCache.ddgr").exists()
        for proc in EXPECTED_PROCS:
            verify_ddgr_header(pdir / f"ddgr_k2h_cache_{proc}", EXPECTED_K2H_MAGIC, EXPECTED_K2H_VER, EXPECTED_K2H_SUM)
            verify_ddgr_header(pdir / f"ddgr_h2s_cache_{proc}", EXPECTED_H2S_MAGIC, EXPECTED_H2S_VER, EXPECTED_H2S_SUM)
        cp6v = run([str(exe), "--dir", str(pdir), "--preset", "--verify"])
        assert cp6v.returncode == 0

        # 6. --verify fails on missing file
        (tdir / "ShaderCache.ddgr").unlink()
        cp7 = run([str(exe), "--dir", str(tdir), "--verify"], check=False)
        assert cp7.returncode != 0

        print(f"[PASS] T2 ({mode}): seeder cold-seed, idempotency, heal, symlink-reject, preset, verify")


def test_sandbox_patcher(work: Path) -> None:
    sdir = work / "sandbox"
    sdir.mkdir(parents=True, exist_ok=True)
    pdir = sdir / "chip_prod_graphic"
    run(["python3", "-B", str(PATCHER_PY), "--gen-presets", str(pdir)])
    assert len(list(pdir.glob("ddgr_*_cache_*"))) == 6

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
                            }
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
    assert "/chip_prod/etc/graphic" in srcs
    # P1-4: Empirical 26-string allowlist from .130 libappspawn_sandbox.z.so::GetMountFlagsFromConfig @0x28288
    ohos_130_flags = {
        "rec", "MS_REC", "bind", "MS_BIND", "move", "MS_MOVE", "slave", "MS_SLAVE",
        "rdonly", "MS_RDONLY", "shared", "MS_SHARED", "unbindable", "MS_UNBINDABLE",
        "remount", "MS_REMOUNT", "nosuid", "MS_NOSUID", "nodev", "MS_NODEV",
        "noexec", "MS_NOEXEC", "noatime", "MS_NOATIME", "lazytime", "MS_LAZYTIME",
    }
    for m in sb_mounts:
        if m["src-path"] in ("/data/service/el0/render_service", "/chip_prod/etc/graphic"):
            flags = m["sandbox-flags"]
            assert "ro" not in flags, "unsupported .130 flag 'ro' must not be emitted"
            assert flags == ["bind", "rec", "rdonly"], f"unexpected sandbox-flags: {flags}"
            assert all(f in ohos_130_flags for f in flags), f"invalid .130 flag in {flags}"
            assert m["check-action-status"] == "false"
    # Verify legacy "ro" entry gets normalized to ["bind", "rec", "rdonly"] cleanly
    legacy_json = sdir / "appdata-sandbox.legacy.json"
    legacy_out = sdir / "appdata-sandbox.legacy.out.json"
    legacy_doc = json.loads(json.dumps(sample))
    legacy_doc["individual"][0]["com.ohos.sceneboard"][0]["mount-paths"].append({
        "src-path": "/data/service/el0/render_service",
        "sandbox-path": "/data/service/el0/render_service",
        "sandbox-flags": ["bind", "rec", "ro"],
        "check-action-status": "false",
    })
    legacy_json.write_text(json.dumps(legacy_doc, indent=4), encoding="utf-8")
    run(["python3", "-B", str(PATCHER_PY), "--sandbox-in", str(legacy_json), "--sandbox-out", str(legacy_out)])
    leg_mounts = json.loads(legacy_out.read_text(encoding="utf-8"))["individual"][0]["com.ohos.sceneboard"][0]["mount-paths"]
    for m in leg_mounts:
        if m["src-path"] == "/data/service/el0/render_service":
            assert m["sandbox-flags"] == ["bind", "rec", "rdonly"]
    # Unrelated package must remain untouched
    assert patched["individual"][1]["com.ohos.settings"] == sample["individual"][1]["com.ohos.settings"]
    print("[PASS] T3: appdata_sandbox_ddgr_patch.py presets + .130-verified rdonly bind-mount patch")


def test_seeder_arm64_r1_r2(work: Path) -> None:
    if not Path(OHOS_CLANG).is_file() or not Path(OHOS_LIBC).is_file():
        print("[SKIP] T4: OHOS ARM64 toolchain unavailable")
        return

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
            "-isystem", CLANG_INC,
        ]
        run([OHOS_CLANG, *cflags, "-c", str(crt1_c), "-o", str(crt_o)], env=env)
        run([OHOS_CLANG, *cflags, "-c", str(SEEDER_C), "-o", str(seed_o)], env=env)
        run([
            OHOS_CLANG,
            "--target=aarch64-linux-ohos",
            "-fuse-ld=lld", "-pie", "-nostdlib",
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

    dyn = run([LLVM_READELF, "-d", str(b1)]).stdout
    ph = run([LLVM_READELF, "-l", str(b1)]).stdout
    notes = run([LLVM_READELF, "-n", str(b1)]).stdout
    undef = {ln.strip().split()[-1].split("@")[0] for ln in run([LLVM_NM, "-Du", str(b1)]).stdout.splitlines() if ln.strip()}
    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    assert needed == ["libc.so"], f"unexpected DT_NEEDED={needed}"
    assert "BTI" in notes and "PAC" in notes, f"missing BTI+PAC note:\n{notes}"
    assert "GNU_RELRO" in ph and ("BIND_NOW" in dyn or "NOW" in dyn)
    assert "RWE" not in ph
    forbidden = {"system", "popen", "execve", "chmod", "fchmod", "chown", "fchown", "abort", "link", "linkat"}
    assert not (undef & forbidden), f"forbidden UND syms: {undef & forbidden}"
    print(f"[PASS] T4: ARM64 dijun_ddgr_cache_seed R1==R2 sha256={h1} size={b1.stat().st_size} DT_NEEDED={needed}")


def test_selinux_strict_gate(work: Path) -> None:
    hm_dir = WS_ROOT / "local-build"
    secilc = Path(os.environ.get("SECILC_BIN", str(HOME_DIR / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35")))
    avtab = hm_dir / "fix-r3-selinux-day0-enforcing-nosuid-avc-20261207/out/avtab_query"
    cil_base = Path(os.environ.get("DIJUN_DDGR_CIL_BASE", str(HOME_DIR / ".cache/paeonia-tmp/r8_r10_1bde/gfx_vpu/ro_extract/cils")))
    q0b_dir = hm_dir / "fx-beta-m4-q0b-uasp-gate-l-and-phase2-avc-delta-20261210/scripts"

    if not (secilc.is_file() and avtab.is_file() and cil_base.is_dir() and q0b_dir.is_dir()):
        print("[SKIP] T5: offline secilc35 / CIL base not present")
        return

    sys.path.insert(0, str(q0b_dir))
    import verify_m4_q0b_selinux_stack as q0b  # type: ignore

    pre478, d130_s2, _, _, _ = q0b._load_shared_modules(WS_ROOT)
    swork = work / "selinux"
    swork.mkdir(parents=True, exist_ok=True)
    tmpd = swork / "tmp"
    tmpd.mkdir(exist_ok=True)
    env_r1 = dict(os.environ, LC_ALL="C", LANG="C", TZ="UTC", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1764201600")
    env_r2 = dict(os.environ, LC_ALL="C", LANG="C", TZ="Asia/Shanghai", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1764201600")

    ret_base = [cil_base / n for n in d130_s2.RETAIL_CIL_NAMES]
    dev_base = [cil_base / n for n in d130_s2.DEV_CIL_NAMES_STRICT]
    jobs = [
        ("pre_retail", ret_base, q0b.EXP_RETAIL_NA, q0b.EXP_RETAIL_NX),
        ("post_retail", ret_base + [SELINUX_CIL], q0b.EXP_RETAIL_NA, q0b.EXP_RETAIL_NX),
        ("pre_dev", dev_base, q0b.EXP_DEV_NA, q0b.EXP_DEV_NX),
        ("post_dev", dev_base + [SELINUX_CIL], q0b.EXP_DEV_NA, q0b.EXP_DEV_NX),
    ]

    def _run_strict(job: tuple[str, list[Path], int, int]) -> tuple[str, dict]:
        tag, cils, mna, mnx = job
        return tag, q0b.run_strict_secilc_verbose_no_n_gate(
            secilc, cils, swork / f"{tag}.pol",
            env=env_r1, pre478=pre478, max_na=mna, max_nx=mnx,
        )

    with ThreadPoolExecutor(max_workers=4) as ex:
        sres = dict(ex.map(_run_strict, jobs))

    for flv, k0, k1 in (("retail", "pre_retail", "post_retail"), ("dev", "pre_dev", "post_dev")):
        r0, r1 = sres[k0], sres[k1]
        assert r1["na"] == r0["na"] and r1["nx"] == r0["nx"]
        assert r1["verbose_allow_hits"] == r0["verbose_allow_hits"]
        assert r1["headers_sha256"] == r0["headers_sha256"]
        assert r1["verbose_full_sha256"] == r0["verbose_full_sha256"]

    def _compile_pol(cils: list[Path], outp: Path, env: dict[str, str]) -> str:
        run([str(secilc), "-m", "-M", "true", "-G", "-N", "-c", "31", "-U", "deny", "-f", "/dev/null", "-o", str(outp)] + [str(c) for c in cils], env=env)
        return hashlib.sha256(outp.read_bytes()).hexdigest()

    for flv, cils in (("retail", ret_base + [SELINUX_CIL]), ("dev", dev_base + [SELINUX_CIL])):
        p1 = swork / f"{flv}_r1.31"
        p2 = swork / f"{flv}_r2.31"
        h1 = _compile_pol(cils, p1, env_r1)
        h2 = _compile_pol(cils, p2, env_r2)
        assert h1 == h2, f"{flv} policy R1 != R2"

        pos_qs = [
            ("init", "dijun_ddgr_seed_exec", "file", "execute", ""),
            ("init", "dijun_ddgr_seed", "process", "transition", ""),
            ("dijun_ddgr_seed", "dijun_ddgr_seed_exec", "file", "entrypoint", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "dir", "add_name", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "file", "create", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "file", "write", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "file", "rename", ""),
            ("dijun_ddgr_seed", "chip_prod_file", "file", "read", ""),
            ("dijun_ddgr_seed", "dev_file", "dir", "search", ""),
            ("dijun_ddgr_seed", "dev_parameters_file", "dir", "search", ""),
            ("dijun_ddgr_seed", "dev_parameters_file", "file", "open", ""),
            ("dijun_ddgr_seed", "dev_parameters_file", "file", "read", ""),
            ("dijun_ddgr_seed", "dev_parameters_file", "file", "map", ""),
            ("dijun_ddgr_seed", "musl_param", "file", "open", ""),
            ("dijun_ddgr_seed", "musl_param", "file", "read", ""),
            ("dijun_ddgr_seed", "musl_param", "file", "map", ""),
            ("sceneboard_hap", "data_service_el0_file", "dir", "search", ""),
            ("sceneboard_hap", "data_service_el0_file", "file", "open", ""),
            ("sceneboard_hap", "data_service_el0_file", "file", "read", ""),
            ("sceneboard_hap", "data_service_el0_file", "file", "map", ""),
            ("sceneboard_hap", "chip_prod_file", "file", "read", ""),
            ("render_service", "data_service_el0_file", "file", "write", ""),
        ]
        neg_qs = [
            ("dijun_ddgr_seed", "sh_exec", "file", "execute", ""),
            ("dijun_ddgr_seed", "data_service_el0_file", "file", "link", ""),
            ("dijun_ddgr_seed", "data_file", "dir", "write", ""),
            ("dijun_ddgr_seed", "data_file", "file", "write", ""),
            ("dijun_ddgr_seed", "dev_parameters_file", "file", "write", ""),
            ("dijun_ddgr_seed", "dev_parameters_file", "file", "link", ""),
            ("dijun_ddgr_seed", "musl_param", "file", "write", ""),
            ("dijun_ddgr_seed", "musl_param", "file", "link", ""),
            ("dijun_ddgr_seed", "dijun_ddgr_seed", "capability", "chown", ""),
            ("dijun_ddgr_seed", "dijun_ddgr_seed", "capability", "dac_override", ""),
            ("sceneboard_hap", "data_service_el0_file", "file", "write", ""),
            ("sceneboard_hap", "data_service_el0_file", "file", "create", ""),
            ("sceneboard_hap", "data_service_el0_file", "dir", "add_name", ""),
        ]
        pres = q0b.avtab_batch(avtab, p1, pos_qs, env=env_r1, pre478=pre478)
        nres = q0b.avtab_batch(avtab, p1, neg_qs, env=env_r1, pre478=pre478)
        assert all(r.startswith("ALLOW ") for r in pres), pres
        assert all(r.startswith(("DENY ", "XDENY ")) for r in nres), nres
        print(f"[PASS] T5 ({flv}): strict NO-N delta==0, R1==R2 sha256={h1[:16]}..., POS={len(pos_qs)}/{len(pos_qs)} NEG={len(neg_qs)}/{len(neg_qs)}")


def main() -> int:
    if SCRATCH_ROOT.exists():
        safe_clean_dir(SCRATCH_ROOT)
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    test_static_init_cfg_and_cil_hygiene()
    test_seeder_3mode_host(SCRATCH_ROOT)
    test_sandbox_patcher(SCRATCH_ROOT)
    test_seeder_arm64_r1_r2(SCRATCH_ROOT)
    test_selinux_strict_gate(SCRATCH_ROOT)
    print("TEST_R8_R10_DDGR_CACHE=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
