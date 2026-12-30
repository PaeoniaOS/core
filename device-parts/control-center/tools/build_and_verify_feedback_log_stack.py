#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""In-repo deterministic ARM64 offline builder & verification gate for the
PaeoniaOS / dijun Feedback & Diagnostic Log stack:
  1. dijun_log_collector_agent (static ARM64, BTI+PAC, R1==R2, 0 network syms, 0 fork/execv)
  2. libdijuncontrolnapi.so (OHOS musl ARM64, BTI+PAC, R1==R2, 0 fork/execv, new NAPI exports)
  3. PaeoniaOSDeviceServices.hap (via tools/build_dijun_control_hap.py: R1==R2, unzip -t,
     modules.abc 0 missing imports, 4K alignment, v3.2 owner_id + 3/3 + sigblock tamper reject)
  4. configs/init.dijun.log_agent.cfg Gate-V3 contract audit
  5. configs/selinux_delta_dijun_log_agent.cil strict NO-N secilc35 Normal 7-file &
     Developer 9-file -D dual matrix (neverallow delta == 0, R1 == R2)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

RETAIL_BASE_CILS = [
    "system.cil",
    "system_common.cil",
    "compat_40.cil",
    "public.cil",
    "public_common.cil",
    "vendor.cil",
    "vendor_common.cil",
]

DEV_BASE_CILS = [
    "system_common.cil",
    "system_developer.cil",
    "compat_dev_40.cil",
    "public.cil",
    "public_common.cil",
    "public_developer.cil",
    "vendor.cil",
    "vendor_developer.cil",
    "vendor_common.cil",
]

FORBIDDEN_NET_SYMS = {
    "getaddrinfo", "gethostbyname", "getnameinfo", "inet_aton", "inet_ntoa",
    "inet_pton", "inet_ntop", "res_query", "curl_easy_init", "SSL_connect",
}

FORBIDDEN_EXEC_SYMS = {
    "fork", "vfork", "execv", "execve", "execvp", "execvpe", "execl", "execlp",
    "posix_spawn", "posix_spawnp", "popen", "system",
}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    cmd: list[str | Path],
    *,
    env: dict[str, str] | None = None,
    allow_rc: tuple[int, ...] = (0,),
    timeout: int = 240,
) -> subprocess.CompletedProcess[str]:
    argv = [str(x) for x in cmd]
    r = subprocess.run(
        argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=timeout,
    )
    if r.returncode not in allow_rc:
        raise RuntimeError(f"CMD FAILED (rc={r.returncode}): {' '.join(argv)}\n{r.stdout[-1500:]}")
    return r


def det_env(tmp_dir: Path) -> dict[str, str]:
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
    return e


def default_toolchains() -> dict[str, Path]:
    home = Path.home()
    ndk_bin = (Path(os.environ.get("ANDROID_NDK_HOME", "").strip() or "/opt/android-ndk") / "toolchains/llvm/prebuilt/linux-x86_64/bin")
    clang18_root = Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")
    ohos_clang_bin = clang18_root / "bin"
    clang18_inc = clang18_root / "lib/clang/18/include"
    clang18_rt = clang18_root / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"
    r206_sysroot = home / "uniohos-sdk/openharmony/native/sysroot"
    cadence_sysroot = home / ".cache/cadence-ohos-sdk/command-line-tools/sdk/default/openharmony/native/sysroot"
    ohos_sysroot = r206_sysroot if r206_sysroot.is_dir() else cadence_sysroot
    secilc = home / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"
    merged_cil = home / ".cache/paeonia-tmp/b000031-gnss-seal/work/selinux/merged_28cil"
    return {
        "ndk_clang": ndk_bin / "aarch64-linux-android35-clang",
        "ndk_strip": ndk_bin / "llvm-strip",
        "ohos_clang": ohos_clang_bin / "clang",
        "ohos_clang_inc": clang18_inc,
        "ohos_clang_rt": clang18_rt,
        "ohos_readelf": ohos_clang_bin / "llvm-readelf",
        "ohos_nm": ohos_clang_bin / "llvm-nm",
        "ohos_strip": ohos_clang_bin / "llvm-strip",
        "ohos_sysroot": ohos_sysroot,
        "secilc35": secilc,
        "merged_cil_dir": merged_cil,
    }


def check_bti_pac_and_symbols(
    elf_path: Path,
    readelf_bin: Path,
    nm_bin: Path,
    *,
    is_shared: bool,
    forbid_net: bool,
) -> dict:
    notes = run_cmd([readelf_bin, "-n", elf_path]).stdout
    has_bti = "BTI" in notes
    has_pac = "PAC" in notes
    if not (has_bti and has_pac):
        raise RuntimeError(f"{elf_path.name} missing BTI/PAC GNU property note:\n{notes}")

    hdr = run_cmd([readelf_bin, "-h", elf_path]).stdout
    if "AArch64" not in hdr:
        raise RuntimeError(f"{elf_path.name} is not AArch64 ELF")

    dyn_txt = run_cmd([readelf_bin, "-d", elf_path]).stdout
    needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dyn_txt)

    nm_flag = "-D" if is_shared else "-u"
    nm_out = run_cmd([nm_bin, nm_flag, elf_path], allow_rc=(0, 1)).stdout
    sym_names = set()
    for ln in nm_out.splitlines():
        parts = ln.split()
        if parts:
            sym_names.add(parts[-1].split("@")[0])

    all_sym_out = run_cmd([readelf_bin, "-sW", elf_path], allow_rc=(0, 1)).stdout
    all_syms = set()
    for ln in all_sym_out.splitlines():
        parts = ln.split()
        if len(parts) >= 8:
            all_syms.add(parts[-1].split("@")[0])

    check_set = sym_names | all_syms
    bad_exec = sorted(FORBIDDEN_EXEC_SYMS & check_set)
    if bad_exec:
        raise RuntimeError(f"{elf_path.name} contains forbidden fork/exec symbols: {bad_exec}")

    bad_net = sorted(FORBIDDEN_NET_SYMS & check_set) if forbid_net else []
    if bad_net:
        raise RuntimeError(f"{elf_path.name} contains forbidden network symbols: {bad_net}")

    return {
        "bytes": elf_path.stat().st_size,
        "sha256": sha256_file(elf_path),
        "bti": has_bti,
        "pac": has_pac,
        "needed": needed,
        "forbidden_exec_count": 0,
        "forbidden_net_count": 0,
    }


def check_source_objects_clean(
    obj_paths: list[Path],
    readelf_bin: Path,
    nm_bin: Path,
) -> None:
    for obj in obj_paths:
        nm_u = run_cmd([nm_bin, "-u", obj], allow_rc=(0, 1)).stdout
        undefs = {ln.split()[-1].split("@")[0] for ln in nm_u.splitlines() if ln.split()}
        bad_e = sorted(FORBIDDEN_EXEC_SYMS & undefs)
        bad_n = sorted(FORBIDDEN_NET_SYMS & undefs)
        if bad_e:
            raise RuntimeError(f"{obj.name} references forbidden fork/exec symbols: {bad_e}")
        if bad_n:
            raise RuntimeError(f"{obj.name} references forbidden network symbols: {bad_n}")
        ro = run_cmd([readelf_bin, "-p", ".rodata", obj], allow_rc=(0, 1)).stdout
        for tok in ("http://", "https://"):
            if tok in ro:
                raise RuntimeError(f"{obj.name} .rodata contains forbidden URL literal: {tok!r}")


def build_log_agent_arm64(
    ctrl_root: Path,
    work_dir: Path,
    out_dir: Path,
    tc: dict[str, Path],
) -> dict:
    srcs = [
        ctrl_root / "log-agent/dijun_log_sanitizer.c",
        ctrl_root / "log-agent/dijun_log_collector.c",
        ctrl_root / "log-agent/dijun_log_agent_server.c",
        ctrl_root / "log-agent/dijun_log_agent_main.c",
    ]

    def build_one(tag: str) -> tuple[Path, list[Path]]:
        bd = work_dir / f"log_agent_{tag}"
        if bd.exists():
            shutil.rmtree(bd)
        bd.mkdir(parents=True, exist_ok=True)
        out_bin = bd / "dijun_log_collector_agent"
        env = det_env(bd / "tmp")
        objs: list[Path] = []
        for s in srcs:
            obj = bd / (s.stem + ".o")
            run_cmd([
                tc["ndk_clang"],
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-ffunction-sections", "-fdata-sections", "-fno-ident", "-fno-common",
                "-mbranch-protection=standard",
                "-ffile-prefix-map=" + str(ctrl_root) + "=/src",
                "-fdebug-prefix-map=" + str(ctrl_root) + "=/src",
                "-I" + str(ctrl_root / "log-agent"),
                "-c", s, "-o", obj,
            ], env=env)
            objs.append(obj)
        run_cmd([
            tc["ndk_clang"],
            "-static",
            "-mbranch-protection=standard",
            "-Wl,--gc-sections",
            "-Wl,-z,force-bti,-z,relro,-z,now,-z,noexecstack",
            "-Wl,-z,max-page-size=4096",
            "-Wl,--build-id=none",
            *objs,
            "-lz",
            "-o", out_bin,
        ], env=env)
        run_cmd([tc["ndk_strip"], "--strip-unneeded", out_bin], env=env)
        return out_bin, objs

    b1, objs1 = build_one("r1")
    b2, _ = build_one("r2_unequal_len_check")
    h1, h2 = sha256_file(b1), sha256_file(b2)
    if h1 != h2:
        raise RuntimeError(f"dijun_log_collector_agent R1 != R2: {h1} != {h2}")

    check_source_objects_clean(objs1, tc["ohos_readelf"], tc["ohos_nm"])
    final_bin = out_dir / "dijun_log_collector_agent"
    shutil.copy2(b1, final_bin)
    info = check_bti_pac_and_symbols(
        final_bin, tc["ohos_readelf"], tc["ohos_nm"],
        is_shared=False, forbid_net=True,
    )
    info["r1_eq_r2"] = True
    info["path"] = str(final_bin)
    return info


def build_napi_so_arm64(
    ctrl_root: Path,
    work_dir: Path,
    out_dir: Path,
    tc: dict[str, Path],
) -> dict:
    bsp_root = ctrl_root.parent
    srcs = [
        ctrl_root / "app/native/control_bridge.c",
        ctrl_root / "app/native/control_napi.c",
    ]
    sysroot = tc["ohos_sysroot"]
    ace_napi = tc["merged_cil_dir"] / "libace_napi.z.so"
    if not ace_napi.is_file():
        ace_napi = sysroot / "usr/lib/aarch64-linux-ohos/libace_napi.z.so"
    ohos_libc = sysroot / "usr/lib/aarch64-linux-ohos/libc.so"
    clang_inc = tc["ohos_clang_inc"]

    def build_one(tag: str) -> tuple[Path, list[Path]]:
        bd = work_dir / f"napi_{tag}"
        if bd.exists():
            shutil.rmtree(bd)
        bd.mkdir(parents=True, exist_ok=True)
        out_so = bd / "libdijuncontrolnapi.so"
        env = det_env(bd / "tmp")
        objs: list[Path] = []
        for s in srcs:
            obj = bd / (s.stem + ".o")
            run_cmd([
                tc["ohos_clang"],
                "--target=aarch64-linux-ohos",
                "-std=c11", "-O2", "-fPIC",
                "-Wall", "-Wextra", "-Werror",
                "-fno-stack-protector", "-ffunction-sections", "-fdata-sections",
                "-fno-ident", "-fno-common",
                "-mbranch-protection=standard",
                "-ffile-prefix-map=" + str(bsp_root) + "=/bsp",
                "-fdebug-prefix-map=" + str(bsp_root) + "=/bsp",
                "-I" + str(ctrl_root / "app/native"),
                "-I" + str(ctrl_root / "log-agent"),
                "-I" + str(ctrl_root / "common"),
                "-I" + str(bsp_root / "recovery-updater/common"),
                "-nostdinc",
                "-isystem", str(sysroot / "usr/include/aarch64-linux-ohos"),
                "-isystem", str(sysroot / "usr/include"),
                "-isystem", str(clang_inc),
                "-c", s, "-o", obj,
            ], env=env)
            objs.append(obj)
        link_cmd: list[str | Path] = [
            tc["ohos_clang"],
            "--target=aarch64-linux-ohos",
            "-fuse-ld=lld", "-nostdlib", "-shared",
            "-Wl,-soname,libdijuncontrolnapi.so",
            "-Wl,--gc-sections",
            "-Wl,-z,force-bti,-z,defs,-z,relro,-z,now,-z,noexecstack",
            "-Wl,-z,max-page-size=4096",
            "-Wl,--build-id=none",
            *objs,
            ace_napi,
            ohos_libc,
            "-o", out_so,
        ]
        run_cmd(link_cmd, env=env)
        run_cmd([tc["ohos_strip"], "--strip-unneeded", out_so], env=env)
        return out_so, objs

    s1, objs1 = build_one("r1")
    s2, _ = build_one("r2_unequal_len_check")
    h1, h2 = sha256_file(s1), sha256_file(s2)
    if h1 != h2:
        raise RuntimeError(f"libdijuncontrolnapi.so R1 != R2: {h1} != {h2}")

    check_source_objects_clean(objs1, tc["ohos_readelf"], tc["ohos_nm"])

    final_so = out_dir / "libdijuncontrolnapi.so"
    shutil.copy2(s1, final_so)
    info = check_bti_pac_and_symbols(
        final_so, tc["ohos_readelf"], tc["ohos_nm"],
        is_shared=True, forbid_net=True,
    )
    so_bytes = final_so.read_bytes()
    for req_js in (b"logHealthSummaryAsync", b"logListExportsAsync", b"logDeleteExportAsync"):
        if req_js not in so_bytes:
            raise RuntimeError(f"libdijuncontrolnapi.so missing exported NAPI method name {req_js!r}")
    info["r1_eq_r2"] = True
    info["path"] = str(final_so)
    return info


def audit_init_cfg_gate_v3(cfg_path: Path) -> dict:
    raw = cfg_path.read_text(encoding="utf-8")
    doc = json.loads(raw)
    svcs = doc.get("services", [])
    assert len(svcs) == 1, f"Expected 1 service, got {len(svcs)}"
    svc = svcs[0]
    assert svc["name"] == "dijun_log_collector_agent"
    assert svc.get("ondemand") is True, "ondemand MUST be true"
    assert svc.get("once") == 0, "once MUST be 0 (never 1)"
    assert svc.get("sandbox") == 0
    assert svc.get("secon") == "u:r:dijun_log_agent:s0"
    socks = svc.get("socket", [])
    assert len(socks) == 1
    sk = socks[0]
    assert sk["name"] == "dijun_log_agent"
    assert sk["family"] == "AF_UNIX" and sk["type"] == "SOCK_STREAM"
    assert sk["permissions"] == "0666"
    assert "SOCKET_OPTION_PASSCRED" in sk.get("option", [])
    for job in doc.get("jobs", []):
        for cmd in job.get("cmds", []):
            assert "start dijun_log_collector_agent" not in cmd, "Forbidden boot autostart"
    return {
        "cfg": str(cfg_path),
        "ondemand": True,
        "once": 0,
        "socket_permissions": sk["permissions"],
        "passcred": True,
        "boot_autostart": False,
    }


def parse_secilc_neverallow(output: str) -> tuple[int, int]:
    na = len(re.findall(r"neverallow check failed", output))
    nx = len(re.findall(r"neverallowxperm check failed", output))
    return na, nx


def verify_selinux_dual_matrix(
    cil_delta: Path,
    work_dir: Path,
    tc: dict[str, Path],
) -> dict:
    secilc = tc["secilc35"]
    base_dir = tc["merged_cil_dir"]
    assert secilc.is_file(), f"Missing secilc35: {secilc}"
    assert base_dir.is_dir(), f"Missing merged_28cil dir: {base_dir}"

    se_work = work_dir / "selinux_matrix"
    if se_work.exists():
        shutil.rmtree(se_work)
    se_work.mkdir(parents=True, exist_ok=True)
    env = det_env(se_work / "tmp")

    def run_strict_no_n(tag: str, cils: list[Path], extra_flags: list[str]) -> tuple[int, int]:
        out_bin = se_work / f"{tag}_strict.bin"
        r = run_cmd([
            secilc, "-m", "-M", "true", "-G", "-O", "-v", "-c", "31", "-U", "deny",
            *extra_flags,
            "-f", "/dev/null", "-o", out_bin, *cils,
        ], env=env, allow_rc=(0, 255, 1))
        if "Failed to build ast" in r.stdout or "Failed to resolve" in r.stdout or "Duplicate declaration" in r.stdout:
            raise RuntimeError(f"secilc35 fatal error ({tag}):\n{r.stdout[-1200:]}")
        return parse_secilc_neverallow(r.stdout)

    def build_det_bin(tag: str, cils: list[Path], extra_flags: list[str]) -> str:
        out_bin = se_work / f"{tag}.31"
        run_cmd([
            secilc, "-m", "-M", "true", "-G", "-O", "-N", "-c", "31", "-U", "deny",
            *extra_flags,
            "-f", "/dev/null", "-o", out_bin, *cils,
        ], env=env)
        return sha256_file(out_bin)

    retail_base = [base_dir / c for c in RETAIL_BASE_CILS]
    dev_base = [base_dir / c for c in DEV_BASE_CILS]

    r_base_na, r_base_nx = run_strict_no_n("retail_base", retail_base, [])
    r_post_na, r_post_nx = run_strict_no_n("retail_post", retail_base + [cil_delta], [])
    if r_post_na != r_base_na or r_post_nx != r_base_nx:
        raise RuntimeError(
            f"Retail neverallow delta non-zero: base={r_base_na}/{r_base_nx} post={r_post_na}/{r_post_nx}"
        )

    d_base_na, d_base_nx = run_strict_no_n("dev_base", dev_base, ["-D"])
    d_post_na, d_post_nx = run_strict_no_n("dev_post", dev_base + [cil_delta], ["-D"])
    if d_post_na != d_base_na or d_post_nx != d_base_nx:
        raise RuntimeError(
            f"Developer neverallow delta non-zero: base={d_base_na}/{d_base_nx} post={d_post_na}/{d_post_nx}"
        )

    r_h1 = build_det_bin("retail_r1", retail_base + [cil_delta], [])
    r_h2 = build_det_bin("retail_r2", retail_base + [cil_delta], [])
    d_h1 = build_det_bin("dev_r1", dev_base + [cil_delta], ["-D"])
    d_h2 = build_det_bin("dev_r2", dev_base + [cil_delta], ["-D"])
    if r_h1 != r_h2 or d_h1 != d_h2:
        raise RuntimeError("SELinux policy binary R1 != R2")

    return {
        "cil_delta": str(cil_delta),
        "cil_sha256": sha256_file(cil_delta),
        "retail_7file": {
            "base_na_nx": f"{r_base_na}/{r_base_nx}",
            "post_na_nx": f"{r_post_na}/{r_post_nx}",
            "delta_na": r_post_na - r_base_na,
            "delta_nx": r_post_nx - r_base_nx,
            "policy_sha256": r_h1,
            "r1_eq_r2": True,
        },
        "developer_9file_D": {
            "base_na_nx": f"{d_base_na}/{d_base_nx}",
            "post_na_nx": f"{d_post_na}/{d_post_nx}",
            "delta_na": d_post_na - d_base_na,
            "delta_nx": d_post_nx - d_base_nx,
            "policy_sha256": d_h1,
            "r1_eq_r2": True,
        },
    }


def main() -> int:
    ctrl_root = Path(__file__).resolve().parent.parent
    tc = default_toolchains()

    ap = argparse.ArgumentParser(description="Build & verify dijun feedback/log stack (ARM64 R1==R2 + SELinux dual matrix)")
    ap.add_argument("--work-dir", type=Path, default=Path.home() / ".cache/paeonia-tmp/feedback-log-track1/build_work")
    ap.add_argument("--out-dir", type=Path, default=Path.home() / ".cache/paeonia-tmp/feedback-log-track1/artifacts")
    ap.add_argument("--report-json", type=Path, default=None)
    ap.add_argument("--skip-selinux", action="store_true")
    args = ap.parse_args()

    work_dir = args.work_dir.resolve()
    out_dir = args.out_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    agent_rep = build_log_agent_arm64(ctrl_root, work_dir, out_dir, tc)
    napi_rep = build_napi_so_arm64(ctrl_root, work_dir, out_dir, tc)

    hap_out = out_dir / "PaeoniaOSDeviceServices.hap"
    hap_audit = out_dir / "PaeoniaOSDeviceServices.audit.json"
    run_cmd([
        sys.executable,
        ctrl_root / "tools/build_dijun_control_hap.py",
        "--napi-so", out_dir / "libdijuncontrolnapi.so",
        "--out", hap_out,
        "--audit-json", hap_audit,
        "--work-dir", work_dir / "hap_build",
    ])
    hap_rep = json.loads(hap_audit.read_text(encoding="utf-8"))

    cfg_rep = audit_init_cfg_gate_v3(ctrl_root / "configs/init.dijun.log_agent.cfg")

    se_rep = None
    if not args.skip_selinux:
        se_rep = verify_selinux_dual_matrix(
            ctrl_root / "configs/selinux_delta_dijun_log_agent.cil",
            work_dir,
            tc,
        )

    summary = {
        "dijun_log_collector_agent": agent_rep,
        "libdijuncontrolnapi_so": napi_rep,
        "PaeoniaOSDeviceServices_hap": {
            "path": str(hap_out),
            "bytes": hap_rep["bytes"],
            "sha256": hap_rep["sha256"],
            "unsigned_r1_eq_r2": hap_rep["unsigned_r1_eq_r2"],
            "signed_r1_eq_r2": hap_rep["signed_r1_eq_r2"],
            "slash_descriptor_count": hap_rep["abc_audit"]["slash_descriptor_count"],
            "dot_descriptor_count": hap_rep["abc_audit"]["dot_descriptor_count"],
            "missing_import_count": hap_rep["abc_audit"]["missing_import_count"],
            "tamper_reject": hap_rep["tamper_reject"],
            "tamper_sigblock_reject": hap_rep["tamper_sigblock_reject"],
        },
        "init_cfg_gate_v3": cfg_rep,
        "selinux_dual_matrix": se_rep,
    }
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        f"FEEDBACK_LOG_STACK_VERIFY ALL_PASS "
        f"agent={agent_rep['sha256'][:16]} napi={napi_rep['sha256'][:16]} "
        f"hap={hap_rep['sha256'][:16]} "
        f"se_retail_delta={se_rep['retail_7file']['delta_na'] if se_rep else 'skip'} "
        f"se_dev_delta={se_rep['developer_9file_D']['delta_na'] if se_rep else 'skip'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
