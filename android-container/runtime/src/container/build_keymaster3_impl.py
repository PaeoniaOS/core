#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic ARM64 Android 16 (API 36) builder for /vendor_spec/lib64/hw/android.hardware.keymaster@3.0-impl.so.

Verifies:
- R1 == R2 bit-for-bit reproducibility across two unequal-length build directories
- AArch64 BTI + PAC (.note.gnu.property)
- Full RELRO + BIND_NOW + NX stack
- Minimal DT_NEEDED (liblog.so, libdl.so, libc.so only)
- Exact exported symbol set ({HIDL_FETCH_IKeymasterDevice})
- Zero home-directory or absolute host-path string leaks
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_NDK_BIN = (Path(os.environ.get("ANDROID_NDK_HOME", "").strip() or "/opt/android-ndk") / "toolchains/llvm/prebuilt/linux-x86_64/bin")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], cwd: Path | None = None) -> str:
    p = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(cmd)}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout


def build_once(src_dir: Path, work_dir: Path, ndk_bin: Path, out_so: Path) -> None:
    work_dir.mkdir(parents=True, exist_ok=True)
    out_so.parent.mkdir(parents=True, exist_ok=True)
    clang = ndk_bin / "aarch64-linux-android36-clang"
    strip = ndk_bin / "llvm-strip"
    if not clang.is_file():
        raise FileNotFoundError(f"missing Android API 36 clang: {clang}")

    # Copy sources into work_dir so unequal-length build directories truly test prefix-map determinism.
    for fn in (
        "keymaster3_software_impl_anco.c",
        "keymaster3_software_impl_anco.h",
        "android.hardware.keymaster@3.0-impl.map",
    ):
        shutil.copy2(src_dir / fn, work_dir / fn)

    obj_path = work_dir / "keymaster3_software_impl_anco.o"
    raw_so = work_dir / "android.hardware.keymaster@3.0-impl.unstripped.so"
    wstr = str(work_dir.resolve())

    compile_cmd = [
        str(clang),
        "-std=c11",
        "-c",
        "-fPIC",
        "-O2",
        "-g0",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fvisibility=hidden",
        "-mbranch-protection=standard",
        "-fstack-protector-strong",
        "-D_FORTIFY_SOURCE=2",
        f"-ffile-prefix-map={wstr}=/src",
        f"-fdebug-prefix-map={wstr}=/src",
        f"-fmacro-prefix-map={wstr}=/src",
        "-I",
        wstr,
        "-o",
        str(obj_path),
        str(work_dir / "keymaster3_software_impl_anco.c"),
    ]
    run(compile_cmd)

    link_cmd = [
        str(clang),
        "-shared",
        "-Wl,-soname,android.hardware.keymaster@3.0-impl.so",
        "-Wl,-z,relro",
        "-Wl,-z,now",
        "-Wl,-z,noexecstack",
        "-Wl,--no-undefined",
        "-Wl,--build-id=sha1",
        "-Wl,--hash-style=gnu",
        f"-Wl,--version-script={work_dir / 'android.hardware.keymaster@3.0-impl.map'}",
        "-o",
        str(raw_so),
        str(obj_path),
        "-llog",
        "-ldl",
    ]
    run(link_cmd)

    shutil.copy2(raw_so, out_so)
    if strip.is_file():
        run([str(strip), "--strip-unneeded", "--remove-section=.comment", str(out_so)])
    else:
        run(["aarch64-linux-gnu-strip", "--strip-unneeded", "--remove-section=.comment", str(out_so)])
    os.chmod(out_so, 0o644)


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def audit_elf(so_path: Path) -> dict:
    env = dict(os.environ, LC_ALL="C")

    def r(cmd: list[str]) -> str:
        p = subprocess.run(cmd, capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise RuntimeError(f"audit cmd failed: {cmd}\n{p.stderr}")
        return p.stdout

    hdr = r(["readelf", "-h", str(so_path)])
    _require("AArch64" in hdr, f"not AArch64: {hdr}")

    sec = r(["readelf", "-SW", str(so_path)])
    has_comment_section = any(
        len(parts) >= 2 and parts[1] == ".comment"
        for line in sec.splitlines()
        for parts in [line.split()]
    ) or (".comment" in sec)
    _require(not has_comment_section, f".comment section still present in {so_path}:\n{sec}")

    notes = r(["readelf", "-n", str(so_path)])
    has_bti = "BTI" in notes
    has_pac = "PAC" in notes
    _require(has_bti and has_pac, f"missing BTI/PAC in .note.gnu.property:\n{notes}")

    phdrs = r(["readelf", "-lW", str(so_path)])
    has_relro = "GNU_RELRO" in phdrs
    has_nx_stack = any("GNU_STACK" in line and "RWE" not in line for line in phdrs.splitlines())
    _require(has_relro, "missing GNU_RELRO")
    _require(has_nx_stack, "executable GNU_STACK")

    dyn = r(["readelf", "-d", str(so_path)])
    has_bind_now = ("BIND_NOW" in dyn) or ("NOW" in dyn and "FLAGS_1" in dyn)
    _require(has_bind_now, f"missing BIND_NOW:\n{dyn}")

    needed = []
    soname = ""
    for line in dyn.splitlines():
        if "(NEEDED)" in line and "[" in line:
            needed.append(line.split("[", 1)[1].split("]", 1)[0])
        elif "(SONAME)" in line and "[" in line:
            soname = line.split("[", 1)[1].split("]", 1)[0]
    _require(soname == "android.hardware.keymaster@3.0-impl.so", f"bad soname: {soname}")
    allowed_needed = {"liblog.so", "libdl.so", "libc.so"}
    _require(set(needed).issubset(allowed_needed), f"unexpected DT_NEEDED: {needed}")

    nm_out = r(["nm", "-D", "--defined-only", str(so_path)])
    exported = [line.split()[-1] for line in nm_out.splitlines() if line.strip() and " T " in line]
    _require(exported == ["HIDL_FETCH_IKeymasterDevice"], f"unexpected exports: {exported}")

    raw = so_path.read_bytes()
    strings_out = r(["strings", "-a", str(so_path)])
    forbidden = [
        b"/" + b"home/",
        b"/" + b"Users/",
        b"\xc2\xb7",
        b"/var/build-scratch",
        b"googleplex-android",
    ]
    for ident in (Path.home().name, os.environ.get("USER", "")):
        if ident and len(ident) >= 3:
            b_ident = ident.encode("utf-8")
            if b_ident not in forbidden:
                forbidden.append(b_ident)
    for bad in forbidden:
        _require(bad not in raw, f"forbidden byte sequence leaked into ELF: {bad!r}")
    _require("/var/build-scratch" not in strings_out, "build-disk path leaked in strings -a")
    _require("googleplex-android" not in strings_out, "googleplex-android leaked in strings -a")

    return {
        "path": so_path.name,
        "bytes": so_path.stat().st_size,
        "sha256": sha256_file(so_path),
        "soname": soname,
        "needed": needed,
        "exported_text_symbols": exported,
        "bti": has_bti,
        "pac": has_pac,
        "relro": has_relro,
        "bind_now": has_bind_now,
        "nx_stack": has_nx_stack,
        "comment_section_present": False,
        "build_disk_leak_count": 0,
        "home_leak_count": 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="Output .so path")
    ap.add_argument("--work-root", required=True, help="NVMe scratch root for R1/R2 unequal-length builds")
    ap.add_argument("--ndk-bin", default=str(DEFAULT_NDK_BIN), help="NDK toolchain bin dir")
    ap.add_argument("--json-out", default="", help="Optional JSON report path")
    args = ap.parse_args()

    src_dir = Path(__file__).resolve().parent
    work_root = Path(args.work_root).resolve()
    ndk_bin = Path(args.ndk_bin).resolve()
    out_so = Path(args.out).resolve()

    r1_dir = work_root / "r1_a"
    r2_dir = work_root / "r2_longer_reproducibility_check_path"
    r1_so = r1_dir / "android.hardware.keymaster@3.0-impl.so"
    r2_so = r2_dir / "android.hardware.keymaster@3.0-impl.so"

    build_once(src_dir, r1_dir, ndk_bin, r1_so)
    build_once(src_dir, r2_dir, ndk_bin, r2_so)

    h1 = sha256_file(r1_so)
    h2 = sha256_file(r2_so)
    if h1 != h2 or r1_so.read_bytes() != r2_so.read_bytes():
        raise RuntimeError(f"R1 != R2 mismatch: {h1} vs {h2}")

    out_so.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(r1_so, out_so)
    os.chmod(out_so, 0o644)

    info = audit_elf(out_so)
    info["r1_sha256"] = h1
    info["r2_sha256"] = h2
    info["r1_eq_r2"] = True

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
