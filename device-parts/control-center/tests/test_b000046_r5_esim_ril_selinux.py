#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""b000046-r5 Track 3B (NEW-AR) independent SELinux regression & 4-variant NO-N gate
for bsp/security-codesign/enforcing-boot-guard/configs/b000046_r5_esim_ril_connectto_min1.cil.

Verifies:
  1. Static CIL hygiene: UTF-8 no BOM, zero middle dots, zero host absolute paths,
     exact 1-rule pure-allow contract, zero neverallow/dontaudit/permissive/capability/
     data_service_el1_file_40 widening, and source parity with dijun_euicc_bridge.c
     (SOCK_SEQPACKET -> /dev/unix/socket/dijun/ril.v1) & dijun_sidecar_init.c
     (u:r:dijun_sidecar_ril:s0).
  2. Full 4-variant strict NO-N secilc35 stacking on top of the current 43-CIL baseline
     (DELTA_CILS.json 42 repo deltas + 1 inline bootanim_audio_delta; read-only, never
     modifies DELTA_CILS.json):
       - retail, dev, retail_nodontaudit (-D), dev_nodontaudit (-D)
       - delta_na == 0, delta_nx == 0, delta_allow_hits == 0, delta_allowx_hits == 0,
         headers_sha256_equal == True, removed == 0, unexp == 0, split_eq_merged == True.
  3. 4-variant R1 (UTC) == R2 (Asia/Shanghai, unequal path length) == split determinism.
  4. 4-variant avtab_query verification:
       - Target flip (1x4 = 4/4): dijun_sidecar_ril -> dijun_ril_bridge
         unix_stream_socket:connectto strictly PRE-DENY -> POST-ALLOW.
       - Companion permission audit (17x4 = 68/68): all required client/server
         socket/sock_file/dir/fd permissions already ALLOW -> ALLOW (proving 1 rule suffices).
       - Canonical MUST_DENY_87 (87x4 = 348/348): all strictly DENY/XDENY.
       - Strict negative non-widening boundaries (20x4 = 80/80): all DENY -> DENY.
  5. Direct negative mutation self-test proving both secilc35 NO-N and avtab_query catch
     widening, missing target flip, and neverallow regressions.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import difflib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

TESTS_DIR = Path(__file__).resolve().parent
BSP_ROOT = TESTS_DIR.parents[2]
HOME = Path.home().resolve()
MAIN_WS = Path(os.environ.get("DIJUN_MAIN_WS", str(HOME / "uniohos-workspace")))
HM = MAIN_WS / "local-build"

ESIM_CIL = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/b000046_r5_esim_ril_connectto_min1.cil"
DELTA_REGISTRY = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/DELTA_CILS.json"
EUICC_BRIDGE_C = BSP_ROOT / "bsp/euicc-lpa/euicc/dijun_euicc_bridge.c"
EUICC_PROTO_H = BSP_ROOT / "bsp/euicc-lpa/euicc/euicc_ril_ext_proto.h"
SIDECAR_INIT_C = BSP_ROOT / "bsp/sidecar-init/dijun_sidecar_init.c"

DEFAULT_OMNISU_ROOT = MAIN_WS / "src/omnisu"
DEFAULT_SECILC = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"
DEFAULT_AVTAB = HM / "fix-r3-selinux-day0-enforcing-nosuid-avc-20261207/out/avtab_query"
DEFAULT_BASE_CIL_DIR = HOME / ".cache/paeonia-tmp/r8_r10_3b_mitee_find/r8r9_extracted"
DEFAULT_P130_SCRIPTS = HM / "donor130-s3-r3p5p2-fastdev-opt-a-20261209/scripts"
DEFAULT_WORK_DIR = HOME / ".cache/paeonia-tmp/b000046-r5/track3-log-esim/esim_selinux_gate_work"

RETAIL_BASE = [
    "system.cil",
    "system_common.cil",
    "compat_40.cil",
    "public.cil",
    "public_common.cil",
    "vendor.cil",
    "vendor_common.cil",
]

DEV_BASE = [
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

BOOTANIM_AUDIO_CIL_TEXT = """\
;; === b000020: paeonia-bootanim Day-0 audio Enforcing=1 closure ===
(allow bootanimation_40 sa_audio_policy_service_40 (samgr_class (get)))
(allow bootanimation_40 sa_pulseaudio_audio_service_40 (samgr_class (get)))
(allow bootanimation_40 audio_server_40 (binder (call transfer)))
(allow audio_server_40 bootanimation_40 (binder (call transfer)))
(allow bootanimation_40 audio_server_40 (fd (use)))
(allow audio_server_40 bootanimation_40 (fd (use)))
"""

EXPECTED_EXACT_RULES = [
    "(allow dijun_sidecar_ril dijun_ril_bridge (unix_stream_socket (connectto)))",
]

BANNED_TOKEN_PATTERNS = [
    r"\bdontaudit\b",
    r"\btypepermissive\b",
    r"\btypealias\b",
    r"\bneverallow\b",
    r"\ballowx\b",
    r"\bcapability\b",
    r"\bdac_override\b",
    r"\bdac_read_search\b",
    r"\bdata_service_el1_file(?:_40)?\b",
    r"\bvendor_etc_file(?:_40)?\b",
    r"\bvendor_lib_file(?:_40)?\b",
    r"\bnormal_hap(?:_40)?\b",
    r"\bdebug_hap(?:_40)?\b",
    r"\bdijun_anco_container\b",
    r"\bunlabeled(?:_40)?\b",
]

TARGET_FLIP_TUPLES = [
    ("dijun_sidecar_ril", "dijun_ril_bridge", "unix_stream_socket", "connectto", "-"),
]

COMPANION_ALREADY_ALLOW_TUPLES = [
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "unix_stream_socket", "create", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "unix_stream_socket", "connect", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "unix_stream_socket", "read", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "unix_stream_socket", "write", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "unix_stream_socket", "getattr", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "unix_stream_socket", "getopt", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "unix_stream_socket", "setopt", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "unix_stream_socket", "shutdown", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_socket", "dir", "search", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_socket", "dir", "getattr", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_socket", "sock_file", "write", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_socket", "sock_file", "getattr", "-"),
    ("dijun_sidecar_ril", "dev_unix_socket", "dir", "search", "-"),
    ("dijun_ril_bridge", "dijun_ril_bridge", "unix_stream_socket", "accept", "-"),
    ("dijun_ril_bridge", "dijun_ril_bridge", "unix_stream_socket", "read", "-"),
    ("dijun_ril_bridge", "dijun_ril_bridge", "unix_stream_socket", "write", "-"),
    ("dijun_ril_bridge", "dijun_ril_bridge", "unix_stream_socket", "getopt", "-"),
]

STRICT_NEG_DENY_TUPLES = [
    # No unnecessary cross-domain socket r/w/opt permissions beyond connectto
    ("dijun_sidecar_ril", "dijun_ril_bridge", "unix_stream_socket", "read", "-"),
    ("dijun_sidecar_ril", "dijun_ril_bridge", "unix_stream_socket", "write", "-"),
    ("dijun_sidecar_ril", "dijun_ril_bridge", "unix_stream_socket", "getattr", "-"),
    ("dijun_sidecar_ril", "dijun_ril_bridge", "unix_stream_socket", "getopt", "-"),
    ("dijun_sidecar_ril", "dijun_ril_bridge", "unix_stream_socket", "setopt", "-"),
    ("dijun_sidecar_ril", "dijun_ril_bridge", "unix_stream_socket", "shutdown", "-"),
    # No reverse connectto/rw from dijun_ril_bridge -> dijun_sidecar_ril
    ("dijun_ril_bridge", "dijun_sidecar_ril", "unix_stream_socket", "connectto", "-"),
    ("dijun_ril_bridge", "dijun_sidecar_ril", "unix_stream_socket", "read", "-"),
    ("dijun_ril_bridge", "dijun_sidecar_ril", "unix_stream_socket", "write", "-"),
    # Untrusted / app / container / shell domains stay strictly DENIED to dijun_ril_bridge
    ("normal_hap", "dijun_ril_bridge", "unix_stream_socket", "connectto", "-"),
    ("debug_hap", "dijun_ril_bridge", "unix_stream_socket", "connectto", "-"),
    ("system_basic_hap", "dijun_ril_bridge", "unix_stream_socket", "connectto", "-"),
    ("dijun_anco_container", "dijun_ril_bridge", "unix_stream_socket", "connectto", "-"),
    ("sh", "dijun_ril_bridge", "unix_stream_socket", "connectto", "-"),
    # Zero data_service_el1_file, vendor_etc_file, or capability widening
    ("dijun_sidecar_ril", "data_service_el1_file", "dir", "write", "-"),
    ("dijun_sidecar_ril", "data_service_el1_file", "file", "write", "-"),
    ("dijun_sidecar_ril", "vendor_etc_file", "file", "write", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "capability", "sys_module", "-"),
    ("dijun_sidecar_ril", "dijun_sidecar_ril", "capability", "sys_ptrace", "-"),
    ("dijun_log_agent", "dijun_log_agent", "capability", "dac_override", "-"),
]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_repo_delta_path(relpath: str, bsp_root: Path, omnisu_root: Path) -> Path:
    if relpath.startswith("src/xiaomi-dijun-bsp/"):
        return (bsp_root / relpath[len("src/xiaomi-dijun-bsp/"):]).resolve()
    if relpath.startswith("src/omnisu/"):
        return (omnisu_root / relpath[len("src/omnisu/"):]).resolve()
    return (MAIN_WS / relpath).resolve()


def normalize_secilc_stderr(text: str, cil_dir: Path, delta_path: Path | None = None) -> str:
    s = text.replace(str(cil_dir) + "/", "<CIL_DIR>/")
    if delta_path is not None:
        s = s.replace(str(delta_path), "<DELTA_CIL>/" + delta_path.name)
    return s


def norm_sem_lines(raw_text: str, cil_dir: Path, delta_path: Path) -> list[str]:
    s = normalize_secilc_stderr(raw_text, cil_dir, delta_path)
    s = re.sub(r"(<CIL_DIR>/vendor_common\.cil):\d+", r"<DELTA_OR_VC>:<LN>", s)
    s = re.sub(r"(<DELTA_CIL>/" + re.escape(delta_path.name) + r"):\d+", r"<DELTA_OR_VC>:<LN>", s)
    return s.splitlines(keepends=True)


def analyze_secilc_stderr(stderr_text: str, cil_dir: Path, delta_path: Path) -> dict:
    norm_text = normalize_secilc_stderr(stderr_text, cil_dir, delta_path)
    hdrs: list[str] = []
    allow_hits = 0
    allowx_hits = 0
    for ln in norm_text.splitlines():
        s = ln.strip()
        if s.startswith("neverallow check failed") or s.startswith("neverallowx check failed"):
            hdrs.append(s)
        elif s.startswith("allow at "):
            allow_hits += 1
        elif s.startswith("allowx at "):
            allowx_hits += 1
    na = sum(1 for h in hdrs if h.startswith("neverallow check failed"))
    nx = sum(1 for h in hdrs if h.startswith("neverallowx check failed"))
    return {
        "lines": len(stderr_text.splitlines()),
        "na": na,
        "nx": nx,
        "allow_hits": allow_hits,
        "allowx_hits": allowx_hits,
        "headers_sha256": sha256_bytes("\n".join(hdrs).encode("utf-8")),
        "stderr_text": stderr_text,
    }


def run_strict_no_n(
    secilc: Path,
    cils: list[Path],
    cil_dir: Path,
    delta_path: Path,
    outp: Path,
    env: dict[str, str],
    disable_dontaudit: bool = False,
) -> dict:
    cmd = [str(secilc), "-m", "-M", "true", "-G", "-O", "-v", "-c", "31", "-U", "deny"]
    if disable_dontaudit:
        cmd.append("-D")
    cmd += ["-f", "/dev/null", "-o", str(outp), *[str(c) for c in cils]]
    r = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=600, check=False)
    comb = (r.stdout or "") + "\n" + (r.stderr or "")
    for fatal in (
        "Failed to parse",
        "Failed to resolve",
        "Invalid statement",
        "Unknown symbol",
        "Duplicate declaration",
    ):
        if fatal in comb:
            raise RuntimeError(f"secilc35 fatal ({fatal}): {comb[-1200:]}")
    stats = analyze_secilc_stderr(r.stderr or "", cil_dir, delta_path)
    if r.returncode != 0 and stats["na"] == 0 and stats["nx"] == 0:
        raise RuntimeError(f"secilc35 failed rc={r.returncode}: {comb[-1200:]}")
    stats["rc"] = r.returncode
    return stats


def compile_pol(
    secilc: Path,
    cils: list[Path],
    outp: Path,
    env: dict[str, str],
    disable_dontaudit: bool = False,
) -> tuple[str, int]:
    cmd = [str(secilc), "-m", "-M", "true", "-G", "-O", "-N", "-c", "31", "-U", "deny"]
    if disable_dontaudit:
        cmd.append("-D")
    cmd += ["-f", "/dev/null", "-o", str(outp), *[str(c) for c in cils]]
    r = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=600, check=False)
    if r.returncode != 0 or not outp.is_file():
        raise RuntimeError(f"secilc35 -N compile failed rc={r.returncode}: {r.stderr[-1200:]}")
    return sha256_file(outp), outp.stat().st_size


def avtab_batch(
    avtab: Path, polp: Path, tuples: list[tuple[str, str, str, str, str]], env: dict[str, str]
) -> list[str]:
    queries = [f"Q {s} {t} {c} {p} {x}" for s, t, c, p, x in tuples]
    r = subprocess.run(
        [str(avtab), str(polp)],
        input="\n".join(queries) + "\n",
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    out = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    if len(out) != len(queries):
        raise RuntimeError(f"avtab_query mismatch on {polp.name}: got {len(out)} != {len(queries)}")
    return out


def load_must_deny_87(p130_scripts: Path) -> list[tuple[str, str, str, str, str]]:
    mod_path = p130_scripts / "step2_selinux_11cil_rebase.py"
    spec = importlib.util.spec_from_file_location("_d130_step2_md87_r5", mod_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    md87 = list(mod.MUST_DENY_87)
    if len(md87) != 87:
        raise AssertionError(f"Expected 87 MUST_DENY entries, got {len(md87)}")
    return md87


def verify_esim_cil_static(cil_path: Path) -> list[str]:
    raw = cil_path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise AssertionError(f"Forbidden UTF-8 BOM in {cil_path.name}")
    txt = raw.decode("utf-8")
    if "\u00b7" in txt or "\u30fb" in txt:
        raise AssertionError(f"Forbidden middle dot in {cil_path.name}")
    if re.search(r"/(?:home|Users)/[A-Za-z0-9_.-]+/", txt):
        raise AssertionError(f"Forbidden host absolute path in {cil_path.name}")
    active = [
        " ".join(ln.strip().split())
        for ln in txt.splitlines()
        if ln.strip() and not ln.strip().startswith(";")
    ]
    if active != EXPECTED_EXACT_RULES:
        raise AssertionError(f"Exact 1-rule contract mismatch: got={active} expected={EXPECTED_EXACT_RULES}")
    for ln in active:
        if "*" in ln or "~" in ln:
            raise AssertionError(f"Forbidden wildcard: {ln}")
        for pat in BANNED_TOKEN_PATTERNS:
            if re.search(pat, ln):
                raise AssertionError(f"Banned token {pat} in {ln}")
    return active


def run_full_4variant_gate(
    *,
    delta_cil: Path,
    work_dir: Path,
    secilc: Path = DEFAULT_SECILC,
    avtab: Path = DEFAULT_AVTAB,
    cil_base: Path = DEFAULT_BASE_CIL_DIR,
    p130_scripts: Path = DEFAULT_P130_SCRIPTS,
    omnisu_root: Path = DEFAULT_OMNISU_ROOT,
    run_mutations: bool = True,
) -> dict:
    verify_esim_cil_static(delta_cil)

    reg_doc = json.loads(DELTA_REGISTRY.read_text(encoding="utf-8"))
    base_deltas: list[tuple[str, Path]] = []
    for item in reg_doc["repo_deltas"]:
        p = resolve_repo_delta_path(item["repo_relpath"], BSP_ROOT, omnisu_root)
        if p == delta_cil.resolve():
            continue
        if not p.is_file():
            raise FileNotFoundError(f"Missing baseline CIL {item['label']}: {p}")
        base_deltas.append((item["label"], p))

    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    tmpd = work_dir / "tmp"
    tmpd.mkdir()

    base_dir = work_dir / "base_43cil"
    post_dir = work_dir / "post_44cil_merged"
    shutil.copytree(cil_base, base_dir)
    shutil.copytree(cil_base, post_dir)

    vc_r8r9 = (cil_base / "vendor_common.cil").read_text(encoding="utf-8")
    parts_base = [vc_r8r9]
    for lbl, cp in base_deltas:
        parts_base.append(f"\n;; === DELTA: {lbl} ===\n" + cp.read_text(encoding="utf-8"))
    parts_base.append("\n" + BOOTANIM_AUDIO_CIL_TEXT)
    vc_base_txt = "\n".join(parts_base)
    base_active = {
        " ".join(ln.strip().split())
        for ln in vc_base_txt.splitlines()
        if ln.strip() and not ln.strip().startswith(";")
    }
    if EXPECTED_EXACT_RULES[0] in base_active:
        raise AssertionError("Target rule already exists in 43-CIL baseline vendor_common.cil")

    vc_post_txt = (
        vc_base_txt
        + "\n;; === DELTA: b000046_r5_esim_ril_connectto_min1 ===\n"
        + delta_cil.read_text(encoding="utf-8")
    )
    (base_dir / "vendor_common.cil").write_text(vc_base_txt, encoding="utf-8")
    (post_dir / "vendor_common.cil").write_text(vc_post_txt, encoding="utf-8")

    env_r1 = dict(os.environ, LC_ALL="C", LANG="C", TZ="UTC", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1766822400")
    env_r2 = dict(os.environ, LC_ALL="C", LANG="C", TZ="Asia/Shanghai", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1766822400")

    base_r = [base_dir / f for f in RETAIL_BASE]
    base_d = [base_dir / f for f in DEV_BASE]
    post_r_split = base_r + [delta_cil]
    post_d_split = base_d + [delta_cil]
    post_r_merged = [post_dir / f for f in RETAIL_BASE]
    post_d_merged = [post_dir / f for f in DEV_BASE]

    variants = [
        ("retail", base_r, post_r_split, post_r_merged, False),
        ("dev", base_d, post_d_split, post_d_merged, False),
        ("retail_nodontaudit", base_r, post_r_split, post_r_merged, True),
        ("dev_nodontaudit", base_d, post_d_split, post_d_merged, True),
    ]

    with ThreadPoolExecutor(max_workers=min(12, os.cpu_count() or 8)) as ex:
        futs = {}
        for vname, b_cils, ps_cils, pm_cils, no_da in variants:
            futs[(vname, "base")] = ex.submit(
                run_strict_no_n, secilc, b_cils, base_dir, delta_cil,
                work_dir / f"na_base_{vname}", env_r1, no_da,
            )
            futs[(vname, "post_split")] = ex.submit(
                run_strict_no_n, secilc, ps_cils, base_dir, delta_cil,
                work_dir / f"na_post_split_{vname}", env_r1, no_da,
            )
            futs[(vname, "post_merged")] = ex.submit(
                run_strict_no_n, secilc, pm_cils, post_dir, delta_cil,
                work_dir / f"na_post_merged_{vname}", env_r1, no_da,
            )
        na_res = {k: f.result() for k, f in futs.items()}

    no_n_summary: dict[str, dict] = {}
    for vname, _, _, _, _ in variants:
        rb = na_res[(vname, "base")]
        rp = na_res[(vname, "post_split")]
        rm = na_res[(vname, "post_merged")]
        delta_na = rp["na"] - rb["na"]
        delta_nx = rp["nx"] - rb["nx"]
        delta_ah = rp["allow_hits"] - rb["allow_hits"]
        delta_ax = rp["allowx_hits"] - rb["allowx_hits"]
        hdr_eq = (rb["headers_sha256"] == rp["headers_sha256"] == rm["headers_sha256"])

        base_sem = norm_sem_lines(rb["stderr_text"], base_dir, delta_cil)
        post_s_sem = norm_sem_lines(rp["stderr_text"], base_dir, delta_cil)
        post_m_sem = norm_sem_lines(rm["stderr_text"], post_dir, delta_cil)
        if post_s_sem != post_m_sem:
            raise AssertionError(f"split != merged semantic stderr on {vname}")
        udiff = list(difflib.unified_diff(base_sem, post_s_sem, n=0))
        added = [ln for ln in udiff if ln.startswith("+") and not ln.startswith("+++")]
        removed = [ln for ln in udiff if ln.startswith("-") and not ln.startswith("---")]

        if delta_na != 0 or delta_nx != 0 or delta_ah != 0 or delta_ax != 0 or not hdr_eq or added or removed:
            raise AssertionError(
                f"Strict NO-N failed on {vname}: delta=({delta_na},{delta_nx},{delta_ah},{delta_ax}) "
                f"hdr_eq={hdr_eq} added={len(added)} removed={len(removed)}"
            )
        no_n_summary[vname] = {
            "base": f"{rb['na']}/{rb['nx']}/{rb['allow_hits']}/{rb['allowx_hits']}",
            "post": f"{rp['na']}/{rp['nx']}/{rp['allow_hits']}/{rp['allowx_hits']}",
            "delta_na": delta_na,
            "delta_nx": delta_nx,
            "delta_allow_hits": delta_ah,
            "delta_allowx_hits": delta_ax,
            "headers_sha256_equal": hdr_eq,
        }

    # 4-variant -N R1 == R2 == split determinism + pre/post avtab_query
    r1_dir = work_dir / "pol_r1"
    r2_dir = work_dir / "pol_r2_unequal_longer_determinism_path_b000046_r5_esim"
    sp_dir = work_dir / "pol_split"
    bp_dir = work_dir / "pol_base"
    for d in (r1_dir, r2_dir, sp_dir, bp_dir):
        d.mkdir()

    pol_names = {
        "retail": "policy.31",
        "dev": "developer_policy",
        "retail_nodontaudit": "policy.31.nodontaudit",
        "dev_nodontaudit": "developer_policy.nodontaudit",
    }

    with ThreadPoolExecutor(max_workers=min(16, os.cpu_count() or 8)) as ex:
        pfuts = {}
        for vname, b_cils, ps_cils, pm_cils, no_da in variants:
            pfn = pol_names[vname]
            pfuts[(vname, "base")] = ex.submit(compile_pol, secilc, b_cils, bp_dir / pfn, env_r1, no_da)
            pfuts[(vname, "r1")] = ex.submit(compile_pol, secilc, pm_cils, r1_dir / pfn, env_r1, no_da)
            pfuts[(vname, "r2")] = ex.submit(compile_pol, secilc, pm_cils, r2_dir / pfn, env_r2, no_da)
            pfuts[(vname, "split")] = ex.submit(compile_pol, secilc, ps_cils, sp_dir / pfn, env_r1, no_da)
        pol_res = {k: f.result() for k, f in pfuts.items()}

    md87 = load_must_deny_87(p130_scripts)
    det_summary: dict[str, dict] = {}
    avtab_summary: dict[str, dict] = {}
    for vname, _, _, _, _ in variants:
        pfn = pol_names[vname]
        h_r1, sz_r1 = pol_res[(vname, "r1")]
        h_r2, sz_r2 = pol_res[(vname, "r2")]
        h_sp, sz_sp = pol_res[(vname, "split")]
        if not (h_r1 == h_r2 == h_sp and sz_r1 == sz_r2 == sz_sp):
            raise AssertionError(f"Determinism mismatch on {vname}: {h_r1} {h_r2} {h_sp}")
        det_summary[vname] = {"bytes": sz_r1, "sha256": h_r1, "r1_eq_r2_eq_split": True}

        bpol = bp_dir / pfn
        ppol = r1_dir / pfn
        pre_flip = avtab_batch(avtab, bpol, TARGET_FLIP_TUPLES, env_r1)
        post_flip = avtab_batch(avtab, ppol, TARGET_FLIP_TUPLES, env_r1)
        if not (pre_flip[0].startswith("DENY") and post_flip[0].startswith("ALLOW")):
            raise AssertionError(f"Target flip failed on {vname}: pre={pre_flip} post={post_flip}")

        pre_comp = avtab_batch(avtab, bpol, COMPANION_ALREADY_ALLOW_TUPLES, env_r1)
        post_comp = avtab_batch(avtab, ppol, COMPANION_ALREADY_ALLOW_TUPLES, env_r1)
        if not all(x.startswith("ALLOW") for x in pre_comp) or not all(x.startswith("ALLOW") for x in post_comp):
            raise AssertionError(f"Companion ALLOW audit failed on {vname}: pre={pre_comp} post={post_comp}")

        post_md = avtab_batch(avtab, ppol, md87, env_r1)
        if not all(x.split()[0] in ("DENY", "XDENY") for x in post_md):
            raise AssertionError(f"MUST_DENY_87 violation on {vname}")

        pre_neg = avtab_batch(avtab, bpol, STRICT_NEG_DENY_TUPLES, env_r1)
        post_neg = avtab_batch(avtab, ppol, STRICT_NEG_DENY_TUPLES, env_r1)
        bad_neg = [
            (STRICT_NEG_DENY_TUPLES[i], pre_neg[i], post_neg[i])
            for i in range(len(STRICT_NEG_DENY_TUPLES))
            if pre_neg[i].split()[0] not in ("DENY", "XDENY")
            or post_neg[i].split()[0] not in ("DENY", "XDENY")
        ]
        if bad_neg:
            raise AssertionError(f"Strict negative boundary widened on {vname}: {bad_neg}")

        avtab_summary[vname] = {
            "target_flip": f"{len(TARGET_FLIP_TUPLES)}/{len(TARGET_FLIP_TUPLES)}",
            "companion_allow": f"{len(COMPANION_ALREADY_ALLOW_TUPLES)}/{len(COMPANION_ALREADY_ALLOW_TUPLES)}",
            "must_deny_87": f"{len(md87)}/{len(md87)}",
            "strict_neg_deny": f"{len(STRICT_NEG_DENY_TUPLES)}/{len(STRICT_NEG_DENY_TUPLES)}",
        }

    mut_results = {}
    if run_mutations:
        # Mutation M1: widen target rule to include read/write -> strict negative boundary MUST fail
        m1_cil = work_dir / "mut_widen.cil"
        m1_cil.write_text(
            "(allow dijun_sidecar_ril dijun_ril_bridge (unix_stream_socket (connectto read write)))\n",
            encoding="utf-8",
        )
        m1_pol = work_dir / "mut_widen.pol"
        compile_pol(secilc, base_r + [m1_cil], m1_pol, env_r1, False)
        m1_neg = avtab_batch(avtab, m1_pol, STRICT_NEG_DENY_TUPLES[:2], env_r1)
        if not all(x.startswith("ALLOW") for x in m1_neg):
            raise AssertionError(f"Mutation M1 failed to trigger widening detection: {m1_neg}")
        mut_results["m1_widen_caught"] = True

        # Mutation M2: neverallow-violating rule (normal_hap -> vendor_etc_file write) -> NO-N MUST fail with delta > 0
        m2_cil = work_dir / "mut_neverallow.cil"
        m2_cil.write_text(
            "(allow normal_hap_40 vendor_etc_file_40 (file (write)))\n",
            encoding="utf-8",
        )
        m2_res = run_strict_no_n(secilc, base_r + [m2_cil], base_dir, m2_cil, work_dir / "na_mut2", env_r1, False)
        rb_retail = na_res[("retail", "base")]
        if m2_res["allow_hits"] <= rb_retail["allow_hits"] and m2_res["na"] <= rb_retail["na"]:
            raise AssertionError("Mutation M2 failed to increase neverallow hits under strict NO-N")
        mut_results["m2_neverallow_caught"] = True

        # Mutation M3: empty CIL (drop target rule) -> PRE->POST flip MUST stay DENY
        m3_pre = avtab_batch(avtab, bp_dir / "policy.31", TARGET_FLIP_TUPLES, env_r1)
        if not m3_pre[0].startswith("DENY"):
            raise AssertionError(f"Mutation M3 baseline unexpectedly allowed target: {m3_pre}")
        mut_results["m3_missing_rule_caught"] = True

    return {
        "cil_path": str(delta_cil.relative_to(BSP_ROOT)),
        "cil_bytes": delta_cil.stat().st_size,
        "cil_sha256": sha256_file(delta_cil),
        "base_repo_deltas_count": len(base_deltas),
        "no_n_4variants": no_n_summary,
        "determinism_4variants": det_summary,
        "avtab_4variants": avtab_summary,
        "mutations": mut_results,
    }


class TestB000046R5EsimRilSelinux(unittest.TestCase):
    def test_01_cil_static_hygiene_and_source_parity(self) -> None:
        self.assertTrue(ESIM_CIL.is_file(), f"Missing CIL: {ESIM_CIL}")
        rules = verify_esim_cil_static(ESIM_CIL)
        self.assertEqual(len(rules), 1)

        # Cross-check source code evidence
        eb_txt = EUICC_BRIDGE_C.read_text(encoding="utf-8")
        proto_txt = EUICC_PROTO_H.read_text(encoding="utf-8")
        si_txt = SIDECAR_INIT_C.read_text(encoding="utf-8")
        self.assertIn("SOCK_SEQPACKET", eb_txt)
        self.assertIn("/dev/unix/socket/dijun/ril.v1", proto_txt)
        self.assertIn('.name = "dijun_euicc_bridge"', si_txt)
        self.assertIn('.secon = "u:r:dijun_sidecar_ril:s0"', si_txt)

    def test_02_four_variant_strict_no_n_and_avtab_gate(self) -> None:
        required = [
            DEFAULT_SECILC,
            DEFAULT_AVTAB,
            DEFAULT_BASE_CIL_DIR / "vendor_common.cil",
            DEFAULT_P130_SCRIPTS / "step2_selinux_11cil_rebase.py",
        ]
        missing = [str(p) for p in required if not p.exists()]
        if missing:
            self.skipTest(f"Host SELinux toolchain/baseline unavailable: {missing}")

        summary = run_full_4variant_gate(
            delta_cil=ESIM_CIL,
            work_dir=DEFAULT_WORK_DIR,
            run_mutations=True,
        )
        self.assertEqual(len(summary["no_n_4variants"]), 4)
        for vname, st in summary["no_n_4variants"].items():
            self.assertEqual(st["delta_na"], 0, vname)
            self.assertEqual(st["delta_nx"], 0, vname)
            self.assertEqual(st["delta_allow_hits"], 0, vname)
            self.assertEqual(st["delta_allowx_hits"], 0, vname)
            self.assertTrue(st["headers_sha256_equal"], vname)
        for vname, av in summary["avtab_4variants"].items():
            self.assertEqual(av["target_flip"], "1/1", vname)
            self.assertEqual(av["companion_allow"], "17/17", vname)
            self.assertEqual(av["must_deny_87"], "87/87", vname)
            self.assertEqual(av["strict_neg_deny"], f"{len(STRICT_NEG_DENY_TUPLES)}/{len(STRICT_NEG_DENY_TUPLES)}", vname)
        self.assertTrue(summary["mutations"]["m1_widen_caught"])
        self.assertTrue(summary["mutations"]["m2_neverallow_caught"])
        self.assertTrue(summary["mutations"]["m3_missing_rule_caught"])


def main() -> int:
    ap = argparse.ArgumentParser(description="b000046-r5 Track 3B eSIM RIL SELinux gate")
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR)
    ap.add_argument("--out-json", type=Path, default=None)
    ap.add_argument("--unittest", action="store_true", help="Run via unittest runner")
    args, rest = ap.parse_known_args()
    if args.unittest:
        sys.argv = [sys.argv[0], *rest]
        unittest.main()
        return 0

    summary = run_full_4variant_gate(
        delta_cil=ESIM_CIL,
        work_dir=args.work_dir,
        run_mutations=True,
    )
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(
        f"TRACK3B_ESIM_SELINUX_4VARIANT_ALL_PASS "
        f"cil_bytes={summary['cil_bytes']} cil_sha256={summary['cil_sha256']} "
        f"base_deltas={summary['base_repo_deltas_count']} "
        f"flips=4/4 companion=68/68 md87=348/348 neg={len(STRICT_NEG_DENY_TUPLES) * 4}/{len(STRICT_NEG_DENY_TUPLES) * 4} mut=3/3"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
