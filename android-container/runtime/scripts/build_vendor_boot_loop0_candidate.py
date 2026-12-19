#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic single-variable builder & cold-diff auditor for vendor_boot_b_loop0_candidate.img.

Transforms ONLY `loop.max_part=7` -> `loop.max_part=0` in the vendor_boot v4 cmdline
of immutable baseline vendor_boot_b_r110_v3.img (SHA-256 836c1a75...), keeping all
ramdisk/DTB/bootconfig/header/padding bytes 100% identical.

Pure offline tool: never invokes fastboot/adb/hdc or touches any device.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import struct
import subprocess
import sys
from pathlib import Path

BASELINE_SHA256 = "836c1a75c65a88f6ec421e425b8c2794b5ff27519dc30bdd0b3ce884b5bea45e"
EXPECTED_SIZE = 100663296  # 96 MiB exact partition size
EXPECTED_HEADER_VERSION = 4
EXPECTED_HEADER_SIZE = 2128
EXPECTED_PAGE_SIZE = 4096


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str]) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"cmd failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout


def parse_vboot_v4_header(img_path: Path) -> dict:
    raw = img_path.read_bytes()
    size = len(raw)
    magic = raw[0:8]
    if magic != b"VNDRBOOT":
        raise ValueError(f"bad magic {magic!r}")
    (
        header_version,
        page_size,
        kernel_addr,
        ramdisk_addr,
        vendor_ramdisk_size,
    ) = struct.unpack_from("<IIIII", raw, 8)
    cmdline_raw = raw[28 : 28 + 2048]
    cmdline = cmdline_raw.split(b"\x00", 1)[0].decode("ascii")
    tags_addr = struct.unpack_from("<I", raw, 2076)[0]
    name = raw[2080 : 2080 + 16].split(b"\x00", 1)[0].decode("ascii")
    header_size, dtb_size = struct.unpack_from("<II", raw, 2096)
    dtb_addr = struct.unpack_from("<Q", raw, 2104)[0]
    table_size, table_entry_num, table_entry_size, bootconfig_size = struct.unpack_from("<IIII", raw, 2112)

    def align_up(v: int, p: int) -> int:
        return ((v + p - 1) // p) * p

    payload_end = (
        align_up(header_size, page_size)
        + align_up(vendor_ramdisk_size, page_size)
        + align_up(dtb_size, page_size)
        + align_up(table_size, page_size)
        + align_up(bootconfig_size, page_size)
    )
    tail = raw[payload_end:]
    tail_all_zero = all(b == 0 for b in tail)
    avb_footer_present = raw[-64:-60] == b"AVBf"
    return {
        "size": size,
        "magic": magic.decode("ascii"),
        "header_version": header_version,
        "header_size": header_size,
        "page_size": page_size,
        "kernel_addr": f"0x{kernel_addr:08x}",
        "ramdisk_addr": f"0x{ramdisk_addr:08x}",
        "tags_addr": f"0x{tags_addr:08x}",
        "dtb_addr": f"0x{dtb_addr:016x}",
        "vendor_ramdisk_size": vendor_ramdisk_size,
        "dtb_size": dtb_size,
        "table_size": table_size,
        "table_entry_num": table_entry_num,
        "table_entry_size": table_entry_size,
        "bootconfig_size": bootconfig_size,
        "name": name,
        "cmdline": cmdline,
        "payload_end": payload_end,
        "tail_bytes": len(tail),
        "tail_all_zero": tail_all_zero,
        "avb_footer_present": avb_footer_present,
    }


def build_vboot_from_unpacked(unpack_dir: Path, mkargs_str: str, new_cmdline: str, out_img: Path, target_size: int) -> None:
    tokens = shlex.split(mkargs_str)
    out_tokens: list[str] = []
    replaced = False
    i = 0
    while i < len(tokens):
        if tokens[i] == "--vendor_cmdline" and i + 1 < len(tokens):
            out_tokens.extend(["--vendor_cmdline", new_cmdline])
            replaced = True
            i += 2
            continue
        out_tokens.append(tokens[i])
        i += 1
    if not replaced:
        raise RuntimeError("--vendor_cmdline not found in unpack_bootimg mkbootimg args")

    raw_out = out_img.with_suffix(".unpadded.img")
    cmd = ["mkbootimg", *out_tokens, "--vendor_boot", str(raw_out)]
    run(cmd)

    data = raw_out.read_bytes()
    if len(data) > target_size:
        raise RuntimeError(f"repacked vendor_boot ({len(data)}) exceeds partition size ({target_size})")
    out_img.parent.mkdir(parents=True, exist_ok=True)
    with out_img.open("wb") as f:
        f.write(data)
        if len(data) < target_size:
            f.write(b"\x00" * (target_size - len(data)))
    raw_out.unlink()
    os.chmod(out_img, 0o644)


def unpack_to(img_path: Path, out_dir: Path) -> tuple[str, str]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    info = run(["unpack_bootimg", "--boot_img", str(img_path), "--out", str(out_dir)])
    mkargs = run(["unpack_bootimg", "--boot_img", str(img_path), "--out", str(out_dir), "--format=mkbootimg"]).strip()
    return info, mkargs


def build_and_verify(baseline_img: Path, out_img: Path, work_root: Path, skip_baseline_sha_check: bool = False) -> dict:
    base_sha = sha256_file(baseline_img)
    if not skip_baseline_sha_check and base_sha != BASELINE_SHA256:
        raise RuntimeError(f"baseline SHA-256 mismatch: got {base_sha}, expected {BASELINE_SHA256}")

    base_hdr = parse_vboot_v4_header(baseline_img)
    if base_hdr["header_version"] != EXPECTED_HEADER_VERSION:
        raise RuntimeError(f"unexpected baseline header_version: {base_hdr['header_version']}")
    if base_hdr["header_size"] != EXPECTED_HEADER_SIZE:
        raise RuntimeError(f"unexpected baseline header_size: {base_hdr['header_size']}")
    if base_hdr["page_size"] != EXPECTED_PAGE_SIZE:
        raise RuntimeError(f"unexpected baseline page_size: {base_hdr['page_size']}")
    if base_hdr["size"] != EXPECTED_SIZE:
        raise RuntimeError(f"unexpected baseline size: {base_hdr['size']}")
    if base_hdr["tail_all_zero"] is not True:
        raise RuntimeError("baseline tail padding is not all-zero")
    if base_hdr["avb_footer_present"] is not False:
        raise RuntimeError("unexpected AVB footer in baseline vendor_boot")
    if "loop.max_part=7" not in base_hdr["cmdline"]:
        raise RuntimeError(f"baseline cmdline missing loop.max_part=7: {base_hdr['cmdline']}")
    if base_hdr["cmdline"].count("loop.max_part=") != 1:
        raise RuntimeError(f"unexpected loop.max_part count in baseline cmdline: {base_hdr['cmdline']}")

    # 1. Calibration build (unmodified cmdline MUST reproduce baseline bit-for-bit)
    cal_unpack = work_root / "cal_unp"
    _, cal_mkargs = unpack_to(baseline_img, cal_unpack)
    cal_img = work_root / "cal_rebuilt.img"
    build_vboot_from_unpacked(cal_unpack, cal_mkargs, base_hdr["cmdline"], cal_img, base_hdr["size"])
    cal_sha = sha256_file(cal_img)
    if cal_sha != base_sha:
        raise RuntimeError(f"calibration rebuild drifted: {cal_sha} != {base_sha}")

    # 2. Candidate builds in two unequal-length directories (R1 == R2)
    new_cmdline = base_hdr["cmdline"].replace("loop.max_part=7", "loop.max_part=0", 1)
    if "loop.max_part=0" not in new_cmdline or "loop.max_part=7" in new_cmdline:
        raise RuntimeError(f"failed to replace loop.max_part=7 -> 0 in cmdline: {new_cmdline}")

    r1_dir = work_root / "r1_a"
    r2_dir = work_root / "r2_longer_reproducibility_check_dir"
    _, mk1 = unpack_to(baseline_img, r1_dir / "unp")
    _, mk2 = unpack_to(baseline_img, r2_dir / "unp")
    cand1 = r1_dir / "vendor_boot_b_loop0_candidate.img"
    cand2 = r2_dir / "vendor_boot_b_loop0_candidate.img"
    build_vboot_from_unpacked(r1_dir / "unp", mk1, new_cmdline, cand1, base_hdr["size"])
    build_vboot_from_unpacked(r2_dir / "unp", mk2, new_cmdline, cand2, base_hdr["size"])

    h1 = sha256_file(cand1)
    h2 = sha256_file(cand2)
    if h1 != h2:
        raise RuntimeError(f"R1 != R2 mismatch: {h1} != {h2}")

    out_img.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(cand1, out_img)
    os.chmod(out_img, 0o644)

    # 3. Cold-unpack candidate & verify every component byte-identical except cmdline
    cand_unpack = work_root / "cand_unp"
    unpack_to(out_img, cand_unpack)
    cand_hdr = parse_vboot_v4_header(out_img)
    if cand_hdr["magic"] != "VNDRBOOT":
        raise RuntimeError(f"unexpected candidate magic: {cand_hdr['magic']}")
    if cand_hdr["header_version"] != EXPECTED_HEADER_VERSION:
        raise RuntimeError(f"unexpected candidate header_version: {cand_hdr['header_version']}")
    if cand_hdr["header_size"] != EXPECTED_HEADER_SIZE:
        raise RuntimeError(f"unexpected candidate header_size: {cand_hdr['header_size']}")
    if cand_hdr["page_size"] != EXPECTED_PAGE_SIZE:
        raise RuntimeError(f"unexpected candidate page_size: {cand_hdr['page_size']}")
    if cand_hdr["size"] != base_hdr["size"]:
        raise RuntimeError(f"unexpected candidate size: {cand_hdr['size']} != {base_hdr['size']}")
    if cand_hdr["tail_all_zero"] is not True:
        raise RuntimeError("candidate tail padding is not all-zero")
    if cand_hdr["avb_footer_present"] is not False:
        raise RuntimeError("unexpected AVB footer in candidate vendor_boot")
    if cand_hdr["cmdline"] != new_cmdline:
        raise RuntimeError(f"candidate cmdline mismatch: {cand_hdr['cmdline']} != {new_cmdline}")

    components = {}
    for comp in ("vendor_ramdisk00", "dtb", "bootconfig"):
        orig_c = sha256_file(cal_unpack / comp)
        cand_c = sha256_file(cand_unpack / comp)
        if orig_c != cand_c:
            raise RuntimeError(f"component {comp} drifted: {orig_c} != {cand_c}")
        components[comp] = {"orig_sha256": orig_c, "cand_sha256": cand_c, "byte_identical": True}

    # Verify bootconfig does not carry loop.max_part
    bc_text = (cand_unpack / "bootconfig").read_text(encoding="utf-8", errors="replace")
    if "loop.max_part" in bc_text:
        raise RuntimeError("bootconfig unexpectedly contains loop.max_part")

    # 4. Full byte-by-byte diff across entire 96 MiB image
    b_orig = baseline_img.read_bytes()
    b_cand = out_img.read_bytes()
    if len(b_orig) != len(b_cand):
        raise RuntimeError(f"byte length mismatch: {len(b_orig)} != {len(b_cand)}")
    diffs = []
    for idx in range(len(b_orig)):
        if b_orig[idx] != b_cand[idx]:
            diffs.append({
                "offset": idx,
                "offset_hex": f"0x{idx:08x}",
                "orig_byte": f"0x{b_orig[idx]:02x}",
                "cand_byte": f"0x{b_cand[idx]:02x}",
                "orig_char": chr(b_orig[idx]) if 32 <= b_orig[idx] < 127 else "?",
                "cand_char": chr(b_cand[idx]) if 32 <= b_cand[idx] < 127 else "?",
            })
    if len(diffs) != 1 or diffs[0]["orig_byte"] != "0x37" or diffs[0]["cand_byte"] != "0x30":
        raise RuntimeError(f"unexpected byte diff count/values: {diffs[:10]}")
    if not (28 <= diffs[0]["offset"] < 28 + 2048):
        raise RuntimeError(f"diff offset 0x{diffs[0]['offset']:08x} outside vendor_cmdline header field [28, {28 + 2048})")

    return {
        "baseline_sha256": base_sha,
        "calibration_rebuilt_sha256": cal_sha,
        "calibration_exact_match": True,
        "candidate_sha256": h1,
        "r1_sha256": h1,
        "r2_sha256": h2,
        "r1_eq_r2": True,
        "image_bytes": cand_hdr["size"],
        "header_version": cand_hdr["header_version"],
        "header_size": cand_hdr["header_size"],
        "page_size": cand_hdr["page_size"],
        "tail_all_zero": cand_hdr["tail_all_zero"],
        "avb_footer_present": cand_hdr["avb_footer_present"],
        "orig_cmdline": base_hdr["cmdline"],
        "cand_cmdline": cand_hdr["cmdline"],
        "bootconfig_has_loop_max_part": False,
        "components": components,
        "full_image_diff_byte_count": len(diffs),
        "full_image_diffs": diffs,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", required=True, help="Immutable baseline vendor_boot_b_r110_v3.img")
    ap.add_argument("--out", required=True, help="Output vendor_boot_b_loop0_candidate.img")
    ap.add_argument("--work-root", required=True, help="NVMe scratch root")
    ap.add_argument("--json-out", default="", help="Optional JSON audit report path")
    args = ap.parse_args()

    report = build_and_verify(Path(args.baseline).resolve(), Path(args.out).resolve(), Path(args.work_root).resolve())
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
