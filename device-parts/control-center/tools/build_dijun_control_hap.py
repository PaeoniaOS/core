#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic offline builder, v3.2 signer, and raw Panda .abc slash-descriptor
gate for PaeoniaOSDeviceServices.hap (org.paeoniaos.device.services).

Hard gates enforced:
  1. bundleName MUST be "org.paeoniaos.device.services" (zero legacy bundleName leak).
  2. ZERO desktop launcher icon (entity.system.home & ohos.want.action.home forbidden).
  3. Slash-separated Ark12 module descriptors (Lorg.paeoniaos.device.services/entry/ets/...;)
     verified directly on raw ets/modules.abc bytes (0 dot descriptors).
  4. Zero U+00B7 / U+30FB / forbidden legacy aliases in ets/modules.abc & resources.index.
  5. 4 KiB ZIP alignment (ABC, SO, resources.index and PNG), R1==R2 bit-identical
     determinism, v3.2 signing (owner_id=5978396612949849338), and 3/3 + sigblock tamper reject.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

sys.dont_write_bytecode = True

EXPECTED_BUNDLE_NAME = "org.paeoniaos.device.services"
EXPECTED_OS_OWNER_ID = "5978396612949849338"
DEFAULT_SIGN_TIME = "261214020000Z"
ZIP_FIXED_DT = (2026, 12, 14, 2, 0, 0)
FORBIDDEN_TEXT_BYTES = [
    "\u00b7".encode("utf-8"),
    "\u30fb".encode("utf-8"),
    "\u5b89\u53ef".encode("utf-8"),
    "\u5353\u6613".encode("utf-8"),
    "\u5b89\u58f3".encode("utf-8"),
    b"com." + b"dijun." + b"control",
    b"dijun_anco_native_ctl",
]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str | Path], *, env: dict[str, str] | None = None,
            allow_rc: tuple[int, ...] = (0,), timeout: int = 180) -> subprocess.CompletedProcess[str]:
    argv = [str(x) for x in cmd]
    proc = subprocess.run(
        argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=timeout,
    )
    if proc.returncode not in allow_rc:
        raise RuntimeError(f"CMD FAILED (rc={proc.returncode}): {' '.join(argv)}\n{proc.stdout}")
    return proc


def det_env(tmp_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    e = dict(os.environ)
    e.update({
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
        "TMPDIR": str(tmp_dir),
        "ZERO_AR_DATE": "1",
        "SOURCE_DATE_EPOCH": "1765677600",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    if extra:
        e.update(extra)
    return e


def generate_deterministic_icon_png(dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    w, h = 192, 192
    rows = bytearray()
    for y in range(h):
        rows.append(0)
        for x in range(w):
            dx, dy = x - 96, y - 96
            if dx * dx + dy * dy <= 72 * 72:
                rows.extend((10, 89, 247, 255))
            else:
                rows.extend((241, 243, 245, 255))

    def png_chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), 9)
    png = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")
    dst.write_bytes(png)


def normalize_zip_deterministic(src_zip: Path, dst_zip: Path) -> None:
    entries: list[tuple[str, bytes, int]] = []
    with zipfile.ZipFile(src_zip, "r") as zin:
        for zi in sorted(zin.infolist(), key=lambda x: x.filename):
            if zi.is_dir():
                continue
            entries.append((zi.filename, zin.read(zi.filename), zi.compress_type))
    with zipfile.ZipFile(dst_zip, "w") as zout:
        for fname, data, ctype in entries:
            zi = zipfile.ZipInfo(fname, date_time=ZIP_FIXED_DT)
            zi.external_attr = 0o100644 << 16
            if fname in ("resources.index", "ets/modules.abc") or fname.endswith((".so", ".png")):
                zi.compress_type = zipfile.ZIP_STORED
                align = 4096
                cur_pos = zout.fp.tell()
                hdr_len = 30 + len(fname.encode("utf-8"))
                pad = (align - ((cur_pos + hdr_len) % align)) % align
                if pad:
                    if pad < 4:
                        pad += align
                    zi.extra = struct.pack("<HH", 0xA11E, pad - 4) + bytes(pad - 4)
            else:
                zi.compress_type = ctype
            zout.writestr(zi, data)


def verify_zip_4k_alignment(hap_path: Path) -> dict[str, dict[str, int | str | bool]]:
    raw = hap_path.read_bytes()
    aligned: dict[str, dict[str, int | str | bool]] = {}
    with zipfile.ZipFile(hap_path, "r") as zf:
        for zi in zf.infolist():
            fn_len, ex_len = struct.unpack_from("<HH", raw, zi.header_offset + 26)
            data_off = zi.header_offset + 30 + fn_len + ex_len
            if zi.filename.endswith((".so", ".png")) or zi.filename in ("ets/modules.abc", "resources.index"):
                if zi.compress_type != zipfile.ZIP_STORED:
                    raise RuntimeError(f"{zi.filename} must be ZIP_STORED")
                if (data_off % 4096) != 0:
                    raise RuntimeError(f"{zi.filename} data_off={data_off} not 4096-aligned")
                aligned[zi.filename] = {
                    "header_offset": zi.header_offset,
                    "data_offset": data_off,
                    "size": zi.file_size,
                    "compress_type": zi.compress_type,
                    "expected_align_bytes": 4096,
                    "mod4096": data_off % 4096,
                    "mod4": data_off % 4,
                    "aligned_ok": True,
                }
    if ("ets/modules.abc" not in aligned or "resources.index" not in aligned or
            not any(k.startswith("libs/arm64-v8a/") and k.endswith(".so") for k in aligned) or
            not any(k.endswith(".png") for k in aligned)):
        raise RuntimeError("Missing required ABC, ARM64 SO, resources.index or PNG payload")
    return aligned


def discover_ets_entries(ets_root: Path, bundle_name: str, module_name: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for p in sorted(ets_root.rglob("*.ts")):
        if p.name.endswith(".d.ts"):
            continue
        rel = p.relative_to(ets_root).as_posix()
        stem = rel[:-3]
        record_name = f"{bundle_name}/{module_name}/ets/{stem}"
        found.append((rel, record_name))
    if not found:
        raise RuntimeError(f"No .ts files found under {ets_root}")
    return found


def verify_identity_and_no_launcher_icon(mod_json: dict, pack_info: dict) -> None:
    bundle = mod_json["app"]["bundleName"]
    if bundle != EXPECTED_BUNDLE_NAME:
        raise RuntimeError(f"Unexpected bundleName {bundle!r} != {EXPECTED_BUNDLE_NAME!r}")
    if pack_info["summary"]["app"]["bundleName"] != EXPECTED_BUNDLE_NAME:
        raise RuntimeError("pack.info bundleName mismatch")
    mod_txt = json.dumps(mod_json, ensure_ascii=False)
    for forbidden in ("entity.system.home", "ohos.want.action.home", "com." + "dijun." + "control"):
        if forbidden in mod_txt:
            raise RuntimeError(f"Forbidden token {forbidden!r} found in module.json")


def verify_raw_abc_and_imports(
    hap_path: Path,
    expected_records: list[str],
    mod_json: dict,
    main_pages: dict,
    ark_disasm: Path,
    work_dir: Path,
) -> dict:
    with zipfile.ZipFile(hap_path, "r") as zf:
        abc_bytes = zf.read("ets/modules.abc")
        res_index_bytes = zf.read("resources.index")
        hap_files = set(zf.namelist())
    if abc_bytes[:8] != b"PANDA\x00\x00\x00":
        raise RuntimeError("Invalid Panda .abc magic")
    stored_adler = struct.unpack_from("<I", abc_bytes, 8)[0]
    calc_adler = zlib.adler32(abc_bytes[12:]) & 0xFFFFFFFF
    if stored_adler != calc_adler:
        raise RuntimeError(f"Panda .abc Adler-32 mismatch: {stored_adler:#x} != {calc_adler:#x}")

    missing_slash: list[str] = []
    present_dot: list[str] = []
    for rec in expected_records:
        slash_desc = f"L{rec};".encode("utf-8")
        dot_desc = f"L{rec.replace('/', '.')};".encode("utf-8")
        if slash_desc not in abc_bytes:
            missing_slash.append(rec)
        if dot_desc in abc_bytes:
            present_dot.append(rec)
    if missing_slash:
        raise RuntimeError(f"RAW modules.abc missing slash descriptors: {missing_slash}")
    if present_dot:
        raise RuntimeError(f"RAW modules.abc contains forbidden dot descriptors: {present_dot}")

    bundle = mod_json["app"]["bundleName"]
    mname = mod_json["module"]["name"]
    declared_entries: list[str] = []
    for group in ("abilities", "extensionAbilities"):
        for item in mod_json["module"].get(group, []):
            se = item.get("srcEntry", "")
            norm = re.sub(r"^\./", "", se)
            norm = re.sub(r"\.(ets|ts|js)$", "", norm)
            declared_entries.append(f"{bundle}/{mname}/{norm}")
    for pg in main_pages.get("src", []):
        declared_entries.append(f"{bundle}/{mname}/ets/{pg}")
    missing_declared = [r for r in declared_entries if f"L{r};".encode("utf-8") not in abc_bytes]
    if missing_declared:
        raise RuntimeError(f"RAW modules.abc missing module.json/main_pages entry descriptors: {missing_declared}")

    for forb in FORBIDDEN_TEXT_BYTES:
        if forb in res_index_bytes:
            raise RuntimeError(f"Forbidden token {forb!r} found in resources.index")
        # Avoid 2-byte UTF-8 false positives (e.g. U+00B7 = 0xC2 0xB7 matching a
        # little-endian 32-bit Panda method_idx offset such as 0x0000B7C2); every
        # token including U+00B7 is verified on full ark_disasm UTF-8 output below
        # and on every compiled source .ts file before packing.
        if len(forb) >= 3 and forb in abc_bytes:
            raise RuntimeError(f"Forbidden token {forb!r} found in ets/modules.abc")
    if b"libhmos_fusion_client.z.so" in abc_bytes:
        raise RuntimeError("Forbidden libhmos_fusion_client.z.so dlopen token found in ets/modules.abc")

    abc_tmp = work_dir / "audit_modules.abc"
    pa_tmp = work_dir / "audit_modules.pa"
    abc_tmp.write_bytes(abc_bytes)
    run_cmd([ark_disasm, abc_tmp, pa_tmp])
    pa_bytes = pa_tmp.read_bytes()
    for forb in FORBIDDEN_TEXT_BYTES:
        if forb in pa_bytes:
            raise RuntimeError(f"Forbidden token {forb!r} found in disassembled ets/modules.abc")
    pa_txt = pa_bytes.decode("utf-8", errors="ignore")

    record_set_dot = {rec.replace("/", ".") for rec in expected_records}
    checked_internal = 0
    checked_napi = 0
    missing_imports: list[str] = []
    missing_napi: list[str] = []

    cur_rec: str | None = None
    lit_imports: dict[str, list[str]] = {}
    rec_to_lit: dict[str, str] = {}
    cur_lit: str | None = None
    section = ""
    for line in pa_txt.splitlines():
        s = line.strip()
        if s == "# LITERALS":
            section = "LITERALS"
            continue
        if s == "# RECORDS":
            section = "RECORDS"
            cur_lit = None
            continue
        if s.startswith("# "):
            section = ""
            cur_lit = None
            cur_rec = None
            continue
        if section == "LITERALS":
            mh = re.match(r"^\d+\s+(0x[0-9a-fA-F]+)\s+\{", s)
            if mh:
                cur_lit = hex(int(mh.group(1), 16))
                lit_imports[cur_lit] = []
            elif cur_lit is not None:
                mi = re.search(r"module_request:\s*([^;]+);", s)
                if mi:
                    lit_imports[cur_lit].append(mi.group(1).strip())
        elif section == "RECORDS":
            mr = re.match(r"^\.record\s+([^\s{]+)\s*\{", s)
            if mr:
                cur_rec = mr.group(1)
            elif cur_rec is not None:
                mx = re.search(r"moduleRecordIdx\s*=\s*(0x[0-9a-fA-F]+)", s)
                if mx:
                    rec_to_lit[cur_rec] = hex(int(mx.group(1), 16))
                elif s == "}":
                    cur_rec = None

    for rec_dot, lit_id in rec_to_lit.items():
        for req in lit_imports.get(lit_id, []):
            if req.startswith("@app:"):
                checked_napi += 1
                parts = req[5:].split("/")
                if len(parts) != 3 or not all(parts) or parts[0] != bundle:
                    missing_napi.append(f"malformed_or_wrong_bundle:{req}")
                else:
                    so_name = f"libs/arm64-v8a/lib{parts[2]}.so"
                    if so_name not in hap_files:
                        missing_napi.append(so_name)
            elif req.startswith(("@ohos:", "@system:", "@hms:", "@arkui-x:", "@native:")):
                continue
            elif req.startswith("./") or req.startswith("../"):
                checked_internal += 1
                clean = re.sub(r"\.(ets|ts|js)$", "", req)
                rec_slash = rec_dot
                for r in expected_records:
                    if r.replace("/", ".") == rec_dot:
                        rec_slash = r
                        break
                base_dir = "/" + posixpath.dirname(rec_slash)
                resolved = posixpath.normpath(base_dir + "/" + clean).lstrip("/")
                if resolved.replace("/", ".") not in record_set_dot:
                    missing_imports.append(f"{rec_slash} -> {req} (resolved={resolved})")
            elif req.startswith("@bundle:"):
                checked_internal += 1
                target = req[len("@bundle:"):].lstrip("/")
                if target.replace("/", ".") not in record_set_dot:
                    missing_imports.append(f"{rec_dot} -> {req} (resolved={target})")
            else:
                missing_imports.append(f"{rec_dot} -> unsupported_bare_import:{req}")

    if missing_imports:
        raise RuntimeError(f"Unresolved internal imports in modules.abc: {missing_imports}")
    if missing_napi:
        raise RuntimeError(f"Missing N-API shared libraries in HAP: {missing_napi}")

    return {
        "abc_bytes": len(abc_bytes),
        "abc_sha256": hashlib.sha256(abc_bytes).hexdigest(),
        "record_count": len(expected_records),
        "slash_descriptor_count": len(expected_records),
        "dot_descriptor_count": 0,
        "declared_entry_count": len(declared_entries),
        "checked_internal_imports": checked_internal,
        "checked_napi_imports": checked_napi,
        "missing_import_count": 0,
        "missing_napi_lib_count": 0,
        "records_slash": expected_records,
    }


def resolve_default_paths() -> dict[str, Path]:
    home = Path.home()
    ws = Path(__file__).resolve()
    hmos_base = None
    for anc in ws.parents:
        cand = anc / "local-build"
        if cand.is_dir():
            hmos_base = cand
            break
    if hmos_base is None:
        cand = home / "uniohos-workspace/local-build"
        if cand.is_dir():
            hmos_base = cand
    s7a = (hmos_base / "hotbind-s7a-hap-installer-20261121") if hmos_base else Path(".")
    sdk_ark = home / ".cache/cadence-ohos-sdk/command-line-tools/sdk/default/openharmony/toolchains/ark_disasm"
    emu_ark = home / ".cache/paeonia-tmp/emu107/sdk-tools/toolchains/ark_disasm"
    signer_cand = [
        home / ".cache/cadence-ohos-sdk/bin/dijun_hap_signer_v32_host",
        (hmos_base / "w41-sideload-dual-store-20261124/build_tmp/dijun_hap_signer_v32_host") if hmos_base else Path("."),
    ]
    return {
        "ohos_tools": s7a / "build_tmp/ohos_tools",
        "cert_dir": s7a / "certs",
        "signer": next((p for p in signer_cand if p.is_file()), signer_cand[0]),
        "ark_disasm": sdk_ark if sdk_ark.is_file() else emu_ark,
    }


def main() -> int:
    defaults = resolve_default_paths()
    ap = argparse.ArgumentParser(description="Deterministic PaeoniaOSDeviceServices.hap builder & slash-descriptor gate")
    ap.add_argument("--app-root", type=Path, default=Path(__file__).resolve().parent.parent / "app/hap")
    ap.add_argument("--napi-so", type=Path, required=True, help="Verified ARM64 libdijuncontrolnapi.so")
    ap.add_argument("--extra-so", type=Path, action="append", default=[], help="Optional extra ARM64 NAPI .so (e.g. libeuiccnapi.so)")
    ap.add_argument("--out", type=Path, required=True, help="Output signed PaeoniaOSDeviceServices.hap path")
    ap.add_argument("--audit-json", type=Path, default=None, help="Optional JSON audit report path")
    ap.add_argument("--ohos-tools", type=Path, default=defaults["ohos_tools"])
    ap.add_argument("--signer", type=Path, default=defaults["signer"])
    ap.add_argument("--cert-dir", type=Path, default=defaults["cert_dir"])
    ap.add_argument("--ark-disasm", type=Path, default=defaults["ark_disasm"])
    ap.add_argument("--signing-time", default=DEFAULT_SIGN_TIME)
    ap.add_argument("--work-dir", type=Path, default=None)
    ap.add_argument("--unsigned-only", action="store_true")
    args = ap.parse_args()

    app_root = args.app_root.resolve()
    napi_so = args.napi_so.resolve()
    extra_sos = [p.resolve() for p in args.extra_so]
    out_hap = args.out.resolve()
    out_hap.parent.mkdir(parents=True, exist_ok=True)
    assert app_root.is_dir(), f"Missing app-root: {app_root}"
    assert napi_so.is_file(), f"Missing napi-so: {napi_so}"
    seen_so_names = {"libdijuncontrolnapi.so"}
    for eso in extra_sos:
        assert eso.is_file(), f"Missing extra-so: {eso}"
        assert eso.name.endswith(".so"), f"extra-so must end with .so: {eso}"
        assert eso.name not in seen_so_names, f"Duplicate .so name: {eso.name}"
        seen_so_names.add(eso.name)

    tmp_ctx = None
    if args.work_dir is not None:
        work_tmp = args.work_dir.resolve()
        work_tmp.mkdir(parents=True, exist_ok=True)
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="paeoniaos_devsvc_hap_")
        work_tmp = Path(tmp_ctx.name)

    try:
        proj_dir = work_tmp / "hap_proj"
        if proj_dir.exists():
            shutil.rmtree(proj_dir)
        shutil.copytree(app_root, proj_dir)
        generate_deterministic_icon_png(proj_dir / "AppScope/resources/base/media/app_icon.png")
        generate_deterministic_icon_png(proj_dir / "entry/src/main/resources/base/media/app_icon.png")

        app_j = json.loads((proj_dir / "AppScope/app.json5").read_text(encoding="utf-8"))
        mod_j = json.loads((proj_dir / "entry/src/main/module.json5").read_text(encoding="utf-8"))
        pack_j = json.loads((proj_dir / "pack.info").read_text(encoding="utf-8"))
        main_pages = json.loads((proj_dir / "entry/src/main/resources/base/profile/main_pages.json").read_text(encoding="utf-8"))
        verify_identity_and_no_launcher_icon({"app": app_j["app"], "module": mod_j["module"]}, pack_j)

        bundle_name = app_j["app"]["bundleName"]
        module_name = mod_j["module"]["name"]
        ets_root = proj_dir / "entry/src/main/ets"
        ets_entries = discover_ets_entries(ets_root, bundle_name, module_name)
        for rel, _rec in ets_entries:
            src_bytes = (ets_root / rel).read_bytes()
            for forb in FORBIDDEN_TEXT_BYTES:
                if forb in src_bytes:
                    raise RuntimeError(f"Forbidden token {forb!r} found in source ets/{rel}")
        expected_records = [rec for _, rec in ets_entries]

        def build_unsigned(rtag: str) -> Path:
            rd = work_tmp / f"hap_{rtag}"
            if rd.exists():
                shutil.rmtree(rd)
            res_stage = rd / "res_out"
            ets_stage = rd / "ets"
            libs_stage = rd / "libs/arm64-v8a"
            for d in (res_stage, ets_stage, libs_stage):
                d.mkdir(parents=True, exist_ok=True)
            shutil.copy2(napi_so, libs_stage / "libdijuncontrolnapi.so")
            for eso in extra_sos:
                shutil.copy2(eso, libs_stage / eso.name)

            merged_json = rd / "module.json"
            merged_json.write_text(
                json.dumps({"app": app_j["app"], "module": mod_j["module"]}, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            env = det_env(rd / "tmp", {"LD_LIBRARY_PATH": str(args.ohos_tools)})
            run_cmd([
                args.ohos_tools / "restool", "-i", proj_dir / "entry/src/main",
                "-j", merged_json, "-p", bundle_name,
                "-o", res_stage, "-r", res_stage / "ResourceTable.txt",
                "-f", "--ids", res_stage,
            ], env=env)
            finfo = rd / "filesInfo.txt"
            finfo.write_text(
                "".join(
                    f"{ets_root / rel};{rec};module;{bundle_name}/{module_name};{module_name};ts\n"
                    for rel, rec in ets_entries
                ),
                encoding="utf-8",
            )
            run_cmd([
                args.ohos_tools / "es2abc", "--module", "--merge-abc",
                "--target-api-version", "12",
                "--output", ets_stage / "modules.abc", f"@{finfo}",
            ], env=env)
            raw_hap = rd / "raw.hap"
            run_cmd([
                "java", "-jar", args.ohos_tools / "app_packing_tool.jar",
                "--mode", "hap", "--json-path", res_stage / "module.json",
                "--resources-path", res_stage / "resources", "--ets-path", ets_stage,
                "--lib-path", rd / "libs", "--index-path", res_stage / "resources.index",
                "--pack-info-path", proj_dir / "pack.info", "--out-path", raw_hap, "--force", "true",
            ], env=env)
            u_out = rd / "unsigned.hap"
            normalize_zip_deterministic(raw_hap, u_out)
            return u_out

        u1 = build_unsigned("r1")
        u2 = build_unsigned("r2_unequal_len_check")
        uh1, uh2 = sha256_file(u1), sha256_file(u2)
        if uh1 != uh2:
            raise RuntimeError(f"Unsigned HAP R1 != R2: {uh1} != {uh2}")

        if args.unsigned_only:
            shutil.copy2(u1, out_hap)
            aligned = verify_zip_4k_alignment(out_hap)
            merged_mod = {"app": app_j["app"], "module": mod_j["module"]}
            abc_rep = verify_raw_abc_and_imports(out_hap, expected_records, merged_mod, main_pages, args.ark_disasm, work_tmp)
            rep = {
                "bundle_name": bundle_name,
                "unsigned_only": True,
                "bytes": out_hap.stat().st_size,
                "sha256": uh1,
                "unsigned_r1_eq_r2": True,
                "launcher_icon_removed": True,
                "aligned_4k": aligned,
                "abc_audit": abc_rep,
            }
            if args.audit_json:
                args.audit_json.parent.mkdir(parents=True, exist_ok=True)
                args.audit_json.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"[PASS] Unsigned PaeoniaOSDeviceServices.hap R1==R2 ({out_hap.stat().st_size} B, slash_records={abc_rep['slash_descriptor_count']})")
            return 0

        hap_r2 = work_tmp / "PaeoniaOSDeviceServices.r2.hap"
        for dst_p, u_in in ((out_hap, u1), (hap_r2, u2)):
            run_cmd([
                args.signer, "--in", u_in, "--out", dst_p, "--cert-dir", args.cert_dir,
                "--bundle-name", bundle_name, "--apl", "system_basic",
                "--profile-type", "release", "--dist-type", "os_integration",
                "--app-feature", "hos_system_app", "--signing-time", args.signing_time,
            ])
        sh1, sh2 = sha256_file(out_hap), sha256_file(hap_r2)
        if sh1 != sh2:
            raise RuntimeError(f"Signed HAP R1 != R2: {sh1} != {sh2}")

        run_cmd(["unzip", "-t", out_hap])
        aligned = verify_zip_4k_alignment(out_hap)

        ver_out = run_cmd([
            args.signer, "--verify-only", "--require-owner-id",
            "--in", out_hap, "--cert-dir", args.cert_dir,
        ]).stdout.strip()
        if "VERIFY_OK ver=3 blocks=3" not in ver_out or "codesign=1" not in ver_out:
            raise RuntimeError(f"Unexpected signer verify output: {ver_out}")
        if f"owner_id={EXPECTED_OS_OWNER_ID}" not in ver_out:
            raise RuntimeError(f"Unexpected owner_id in verify output: {ver_out}")

        with zipfile.ZipFile(out_hap, "r") as zf:
            mod_in_hap = json.loads(zf.read("module.json").decode("utf-8"))
            emb_so_bytes = zf.read("libs/arm64-v8a/libdijuncontrolnapi.so")
            emb_so_sha = hashlib.sha256(emb_so_bytes).hexdigest()
        if b"libhmos_fusion_client.z.so" in emb_so_bytes:
            raise RuntimeError("Forbidden libhmos_fusion_client.z.so reference found in libdijuncontrolnapi.so")
        verify_identity_and_no_launcher_icon(mod_in_hap, pack_j)
        napi_sha = sha256_file(napi_so)
        if emb_so_sha != napi_sha:
            raise RuntimeError(f"Embedded NAPI .so mismatch: {emb_so_sha} != {napi_sha}")
        extra_so_audits = {}
        with zipfile.ZipFile(out_hap, "r") as zf:
            for eso in extra_sos:
                eb = zf.read(f"libs/arm64-v8a/{eso.name}")
                if b"libhmos_fusion_client.z.so" in eb:
                    raise RuntimeError(f"Forbidden libhmos_fusion_client.z.so reference found in {eso.name}")
                esha_emb = hashlib.sha256(eb).hexdigest()
                esha_src = sha256_file(eso)
                if esha_emb != esha_src:
                    raise RuntimeError(f"Embedded {eso.name} mismatch: {esha_emb} != {esha_src}")
                extra_so_audits[eso.name] = {"bytes": len(eb), "sha256": esha_emb, "match": True}

        abc_rep = verify_raw_abc_and_imports(out_hap, expected_records, mod_in_hap, main_pages, args.ark_disasm, work_tmp)

        signed_raw = bytearray(out_hap.read_bytes())
        tamper_details = []
        with zipfile.ZipFile(out_hap, "r") as zf:
            for entry_name in ("ets/modules.abc", "libs/arm64-v8a/libdijuncontrolnapi.so", "module.json"):
                zi = zf.getinfo(entry_name)
                fn_len, ex_len = struct.unpack_from("<HH", signed_raw, zi.header_offset + 26)
                data_pos = zi.header_offset + 30 + fn_len + ex_len + 8
                tampered = bytearray(signed_raw)
                tampered[data_pos] ^= 0xFF
                tp = work_tmp / f"tamper_{Path(entry_name).name}.hap"
                tp.write_bytes(tampered)
                tr = run_cmd(
                    [args.signer, "--verify-only", "--in", tp, "--cert-dir", args.cert_dir],
                    allow_rc=(10,),
                )
                tamper_details.append({"target": entry_name, "flipped_offset": data_pos, "verify_rc": tr.returncode})

        eocd_off = signed_raw.rfind(b"PK\x05\x06")
        if eocd_off < 0:
            raise RuntimeError("ZIP EOCD not found in signed HAP")
        cd_off = struct.unpack_from("<I", signed_raw, eocd_off + 16)[0]
        if cd_off < 32 or bytes(signed_raw[cd_off - 20 : cd_off - 4]) != b"<hap sign block>":
            raise RuntimeError(f"OHOS v3.2 <hap sign block> magic not found before cd_off={cd_off}")
        sb_size = struct.unpack_from("<Q", signed_raw, cd_off - 28)[0]
        sb_start = cd_off - sb_size
        if not (0 < sb_start < cd_off - 32 and (sb_start + 64) < (cd_off - 32)):
            raise RuntimeError(f"Invalid OHOS signing block bounds: [{sb_start}, {cd_off})")
        sig_off = sb_start + 64
        tampered_sig = bytearray(signed_raw)
        tampered_sig[sig_off] ^= 0xFF
        tsig_p = work_tmp / "tamper_sigblock.hap"
        tsig_p.write_bytes(tampered_sig)
        tr_sig = run_cmd(
            [args.signer, "--verify-only", "--in", tsig_p, "--cert-dir", args.cert_dir],
            allow_rc=(10,),
        )
        tamper_details.append({
            "target": "sigblock",
            "sb_start": sb_start,
            "cd_off": cd_off,
            "flipped_offset": sig_off,
            "verify_rc": tr_sig.returncode,
        })

        rep = {
            "bundle_name": bundle_name,
            "hap_filename": out_hap.name,
            "bytes": out_hap.stat().st_size,
            "sha256": sh1,
            "version_code": mod_in_hap["app"].get("versionCode"),
            "version_name": mod_in_hap["app"].get("versionName"),
            "unsigned_r1_eq_r2": True,
            "signed_r1_eq_r2": True,
            "launcher_icon_removed": True,
            "embedded_napi_so_sha256": emb_so_sha,
            "embedded_napi_so_sha256_match": True,
            "embedded_extra_sos": extra_so_audits,
            "verify_only": ver_out,
            "alignment_policy": "ABC, ARM64 SO, resources.index and PNG require ZIP_STORED and data_offset % 4096 == 0",
            "aligned_4k": aligned,
            "abc_audit": abc_rep,
            "tamper_reject": "3/3",
            "tamper_sigblock_reject": True,
            "tamper_details": tamper_details,
            "abilities": sorted(a["name"] for a in mod_in_hap["module"].get("abilities", [])),
            "extension_abilities": sorted(e["name"] for e in mod_in_hap["module"].get("extensionAbilities", [])),
        }
        if args.audit_json:
            args.audit_json.parent.mkdir(parents=True, exist_ok=True)
            args.audit_json.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(
            f"[PASS] Signed {out_hap.name} ({bundle_name}) R1==R2 ({out_hap.stat().st_size} B, sha256={sh1[:16]}, "
            f"slash_records={abc_rep['slash_descriptor_count']}, dot_records=0, tamper=3/3+sigblock)"
        )
        return 0
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
