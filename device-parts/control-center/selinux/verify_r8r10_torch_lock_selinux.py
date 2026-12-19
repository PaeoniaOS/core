#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline strict NO-N secilc35 + libsepol AV gate for selinux_delta_r8r10_torch_lock.cil.

Compiles merged Retail and Developer CIL stacks with and without the 1-rule delta,
verifies strict neverallow parity (+0/+0, identical headers_sha256), verifies duplicate-rule
absence, checks SSOT parity against selinux_delta_mod11_w6.cil, and queries binary policies
via a host-compiled libsepol inspector.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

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

INSPECTOR_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/symtab.h>

static int av_allowed(policydb_t *db, const char *sc, const char *tc,
                      const char *cls, const char *perm) {
    type_datum_t *sd = hashtab_search(db->p_types.table, (hashtab_key_t)sc);
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)tc);
    class_datum_t *cd = hashtab_search(db->p_classes.table, (hashtab_key_t)cls);
    if (!sd || !td || !cd) return -1;
    perm_datum_t *pd = hashtab_search(cd->permissions.table, (hashtab_key_t)perm);
    if (!pd && cd->comdatum) {
        pd = hashtab_search(cd->comdatum->permissions.table, (hashtab_key_t)perm);
    }
    if (!pd) return -1;
    uint32_t bit = 1u << (pd->s.value - 1);
    ebitmap_t *s_attrs = &db->type_attr_map[sd->s.value - 1];
    ebitmap_t *t_attrs = &db->type_attr_map[td->s.value - 1];
    ebitmap_node_t *sn, *tn;
    unsigned int si, ti;
    avtab_key_t k;
    memset(&k, 0, sizeof(k));
    k.target_class = cd->s.value;
    k.specified = AVTAB_ALLOWED;
    ebitmap_for_each_positive_bit(s_attrs, sn, si) {
        ebitmap_for_each_positive_bit(t_attrs, tn, ti) {
            k.source_type = si + 1;
            k.target_type = ti + 1;
            avtab_datum_t *ad = avtab_search(&db->te_avtab, &k);
            if (ad && (ad->data & bit)) return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) return 3;
    policydb_t db;
    if (policydb_init(&db) < 0) { fclose(fp); return 4; }
    policy_file_t pf;
    policy_file_init(&pf);
    pf.type = PF_USE_STDIO;
    pf.fp = fp;
    if (policydb_read(&db, &pf, 0) != 0) { fclose(fp); return 5; }
    fclose(fp);

    static const char *const kQueries[][4] = {
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "file", "lock"},
        {"dijun_ctrl_agent", "data_vendor", "file", "lock"},
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "dir", "lock"},
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "file", "execute"},
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "sock_file", "lock"},
        {NULL, NULL, NULL, NULL}
    };
    for (int i = 0; kQueries[i][0]; ++i) {
        int r = av_allowed(&db, kQueries[i][0], kQueries[i][1], kQueries[i][2], kQueries[i][3]);
        const char *tag = (r == 1) ? "ALLOW" : ((r == 0) ? "DENY" : "ERR");
        printf("AV %s %s %s %s %s\n",
               kQueries[i][0], kQueries[i][1], kQueries[i][2], kQueries[i][3], tag);
    }
    policydb_destroy(&db);
    return 0;
}
"""


def parse_neverallow(output: str) -> dict:
    hdrs: list[str] = []
    block_allows: list[tuple[str, str]] = []
    cur_hdr = ""
    lines = output.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        s = ln.strip()
        if "neverallow check failed" in s or "neverallowx check failed" in s:
            m = re.match(r"^(neverallowx? check failed at ).*/([^/]+:\d+)(.*)$", s)
            cur_hdr = (m.group(1) + m.group(2) + m.group(3)) if m else s
            hdrs.append(cur_hdr)
        elif cur_hdr and re.match(r"^\s+allowx?\s+at\s+", ln):
            rule_txt = lines[i + 1].strip() if i + 1 < len(lines) else ""
            block_allows.append((cur_hdr, rule_txt))
            i += 1
        i += 1
    na = sum(1 for h in hdrs if h.startswith("neverallow check failed"))
    nx = sum(1 for h in hdrs if h.startswith("neverallowx check failed"))
    return {
        "na": na,
        "nx": nx,
        "headers": hdrs,
        "headers_sha256": hashlib.sha256("\n".join(hdrs).encode("utf-8")).hexdigest(),
        "verbose_allow_hits": len(block_allows),
        "block_allows": block_allows,
    }


def run_strict_no_n(secilc: Path, cils: list[Path], out_bin: Path, log_path: Path) -> dict:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-O", "-v", "-c", "31", "-U", "deny",
        "-f", "/dev/null", "-o", str(out_bin), *[str(c) for c in cils],
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    comb = r.stdout + "\n" + r.stderr
    log_path.write_text(comb, encoding="utf-8")
    for fatal in (
        "Failed to parse",
        "Failed to resolve",
        "Invalid statement",
        "Unknown symbol",
        "Duplicate declaration",
    ):
        if fatal in comb:
            raise RuntimeError(f"secilc35 fatal ({fatal}): {comb[-600:]}")
    parsed = parse_neverallow(comb)
    if r.returncode != 0 and parsed["na"] == 0 and parsed["nx"] == 0:
        raise RuntimeError(f"secilc35 failed rc={r.returncode}: {comb[-600:]}")
    parsed["rc"] = r.returncode
    return parsed


def compile_bin(secilc: Path, cils: list[Path], out_bin: Path) -> str:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-O", "-N", "-c", "31", "-U", "deny",
        "-f", "/dev/null", "-o", str(out_bin), *[str(c) for c in cils],
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if r.returncode != 0 or not out_bin.is_file():
        raise RuntimeError(f"secilc35 binary compile failed rc={r.returncode}: {r.stderr[-600:]}")
    return hashlib.sha256(out_bin.read_bytes()).hexdigest()


def build_inspector(libsepol_dir: Path, work_dir: Path) -> Path:
    src = work_dir / "torch_lock_av_inspect.c"
    exe = work_dir / "torch_lock_av_inspect"
    src.write_text(INSPECTOR_C.lstrip("\n"), encoding="utf-8")
    cmd = [
        "cc", "-O2", "-Wall", "-Wextra", "-Werror",
        f"-I{libsepol_dir / 'include'}",
        str(src),
        str(libsepol_dir / "src/libsepol.a"),
        "-o", str(exe),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"inspector build failed: {r.stderr}")
    return exe


def query_av(exe: Path, policy_bin: Path) -> dict[str, str]:
    r = subprocess.run([str(exe), str(policy_bin)], capture_output=True, text=True, timeout=30, check=True)
    res: dict[str, str] = {}
    for ln in r.stdout.splitlines():
        parts = ln.strip().split()
        if len(parts) == 6 and parts[0] == "AV":
            key = " ".join(parts[1:5])
            res[key] = parts[5]
    return res


def check_delta_hygiene_and_dedup(delta_path: Path, ssot_path: Path, merged_dir: Path) -> None:
    raw = delta_path.read_text(encoding="utf-8")
    if "\u00b7" in raw or "\u30fb" in raw:
        raise RuntimeError("Forbidden middle dot in delta CIL")
    if re.search(r"/(?:home|Users)/[A-Za-z0-9_.-]+/", raw):
        raise RuntimeError("Forbidden host path in delta CIL")
    rules = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith(";")]
    expected = "(allow dijun_ctrl_agent dijun_sidecar_data_file (file (lock)))"
    if rules != [expected]:
        raise RuntimeError(f"Delta must contain exactly 1 rule {expected!r}, got {rules!r}")

    # Verify zero duplicate rule across all base CILs (both exact line and expanded perm)
    for cil in sorted(merged_dir.glob("*.cil")):
        for idx, ln in enumerate(cil.read_text(encoding="utf-8").splitlines(), 1):
            s = ln.strip()
            if s.startswith("(allow dijun_ctrl_agent dijun_sidecar_data_file (file "):
                if re.search(r"\block\b", s):
                    raise RuntimeError(f"Duplicate lock grant already exists at {cil.name}:{idx}: {s}")

    # Verify SSOT selinux_delta_mod11_w6.cil has lock on dijun_ctrl_agent dijun_sidecar_data_file
    ssot_txt = ssot_path.read_text(encoding="utf-8")
    ssot_expected = (
        "(allow dijun_ctrl_agent dijun_sidecar_data_file "
        "(file (create getattr lock open read rename setattr unlink write)))"
    )
    if ssot_expected not in ssot_txt:
        raise RuntimeError("SSOT selinux_delta_mod11_w6.cil missing lock permission")


def main() -> int:
    home = Path.home().resolve()
    bsp_root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description="Verify PlanC-7B torch lock SELinux CIL delta")
    ap.add_argument("--merged-dir", type=Path,
                    default=home / ".cache/paeonia-tmp/r8-r10-b000020/selinux_work/merged")
    ap.add_argument("--secilc", type=Path,
                    default=home / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35")
    ap.add_argument("--libsepol-dir", type=Path,
                    default=home / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/libsepol-3.10")
    ap.add_argument("--delta", type=Path,
                    default=Path(__file__).resolve().parent / "selinux_delta_r8r10_torch_lock.cil")
    ap.add_argument("--ssot", type=Path,
                    default=bsp_root / "security-codesign/enforcing-boot-guard/configs/selinux_delta_mod11_w6.cil")
    ap.add_argument("--work-dir", type=Path,
                    default=home / ".cache/paeonia-tmp/plan-c7b-torch-lock/selinux")
    args = ap.parse_args()

    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    logs = work / "logs"
    logs.mkdir(parents=True, exist_ok=True)

    check_delta_hygiene_and_dedup(args.delta, args.ssot, args.merged_dir)
    inspector = build_inspector(args.libsepol_dir, work)

    pre_retail = [args.merged_dir / f for f in RETAIL_BASE]
    pre_dev = [args.merged_dir / f for f in DEV_BASE]
    post_retail = [*pre_retail, args.delta]
    post_dev = [*pre_dev, args.delta]

    # Also prepare SSOT-replaced vendor_common.cil to prove 100% parity with incremental delta
    ssot_dir = work / "ssot_merged"
    ssot_dir.mkdir(parents=True, exist_ok=True)
    for f in set(RETAIL_BASE + DEV_BASE):
        if f != "vendor_common.cil":
            shutil.copy2(args.merged_dir / f, ssot_dir / f)
    old_line = "(allow dijun_ctrl_agent dijun_sidecar_data_file (file (create getattr open read rename setattr unlink write)))"
    new_line = "(allow dijun_ctrl_agent dijun_sidecar_data_file (file (create getattr lock open read rename setattr unlink write)))"
    vc_txt = (args.merged_dir / "vendor_common.cil").read_text(encoding="utf-8")
    if vc_txt.count(old_line) != 1:
        raise RuntimeError(f"Expected 1 occurrence of old mod11_w6 line in vendor_common.cil, found {vc_txt.count(old_line)}")
    (ssot_dir / "vendor_common.cil").write_text(vc_txt.replace(old_line, new_line, 1), encoding="utf-8")
    ssot_retail = [ssot_dir / f for f in RETAIL_BASE]
    ssot_dev = [ssot_dir / f for f in DEV_BASE]

    # 1. Strict NO-N secilc35 -O -v checks in parallel (pre, post-delta, ssot-replaced)
    with ThreadPoolExecutor(max_workers=6) as ex:
        f_pre_r = ex.submit(run_strict_no_n, args.secilc, pre_retail, work / "na_pre_r", logs / "na_pre_retail.log")
        f_post_r = ex.submit(run_strict_no_n, args.secilc, post_retail, work / "na_post_r", logs / "na_post_retail.log")
        f_ssot_r = ex.submit(run_strict_no_n, args.secilc, ssot_retail, work / "na_ssot_r", logs / "na_ssot_retail.log")
        f_pre_d = ex.submit(run_strict_no_n, args.secilc, pre_dev, work / "na_pre_d", logs / "na_pre_dev.log")
        f_post_d = ex.submit(run_strict_no_n, args.secilc, post_dev, work / "na_post_d", logs / "na_post_dev.log")
        f_ssot_d = ex.submit(run_strict_no_n, args.secilc, ssot_dev, work / "na_ssot_d", logs / "na_ssot_dev.log")
        na_pre_r, na_post_r, na_ssot_r = f_pre_r.result(), f_post_r.result(), f_ssot_r.result()
        na_pre_d, na_post_d, na_ssot_d = f_pre_d.result(), f_post_d.result(), f_ssot_d.result()

    delta_rule = "(allow dijun_ctrl_agent dijun_sidecar_data_file (file (lock)))"
    for label, pre, post, ssot in (
        ("Retail", na_pre_r, na_post_r, na_ssot_r),
        ("Developer", na_pre_d, na_post_d, na_ssot_d),
    ):
        if (pre["na"], pre["nx"], pre["headers_sha256"]) != (
            post["na"], post["nx"], post["headers_sha256"]
        ):
            raise RuntimeError(f"{label} delta neverallow header regression: pre={pre['na']}/{pre['nx']} post={post['na']}/{post['nx']}")
        if (pre["na"], pre["nx"], pre["headers_sha256"], pre["verbose_allow_hits"]) != (
            ssot["na"], ssot["nx"], ssot["headers_sha256"], ssot["verbose_allow_hits"]
        ):
            raise RuntimeError(
                f"{label} SSOT neverallow/hit regression: "
                f"pre={pre['na']}/{pre['nx']}/{pre['verbose_allow_hits']} "
                f"ssot={ssot['na']}/{ssot['nx']}/{ssot['verbose_allow_hits']}"
            )
        # Every extra verbose allow hit in post-delta MUST be solely our 1 rule inside a header
        # already hit by the existing mod11_w6 dijun_ctrl_agent dijun_sidecar_data_file rule.
        old_hit_hdrs = {h for h, r in pre["block_allows"] if r == old_line}
        pre_counts: dict[tuple[str, str], int] = {}
        for item in pre["block_allows"]:
            pre_counts[item] = pre_counts.get(item, 0) + 1
        extra_hits: list[tuple[str, str]] = []
        for item in post["block_allows"]:
            if pre_counts.get(item, 0) > 0:
                pre_counts[item] -= 1
            else:
                extra_hits.append(item)
        if not old_hit_hdrs:
            raise RuntimeError(f"{label} expected pre-existing mod11_w6 line in baseline neverallow blocks")
        for eh, er in extra_hits:
            if er != delta_rule or eh not in old_hit_hdrs:
                raise RuntimeError(f"{label} unexpected extra neverallow hit: hdr={eh!r} rule={er!r}")
        if len(extra_hits) != len(old_hit_hdrs):
            raise RuntimeError(f"{label} extra_hits count mismatch: {len(extra_hits)} != {len(old_hit_hdrs)}")
        # Strip bulky lists before writing JSON report
        for d in (pre, post, ssot):
            d.pop("headers", None)
            d.pop("block_allows", None)

    # 2. Binary policy builds (Pre, Post-delta, SSOT-replaced)
    with ThreadPoolExecutor(max_workers=6) as ex:
        fp_r = ex.submit(compile_bin, args.secilc, pre_retail, work / "policy.31.pre")
        fd_r = ex.submit(compile_bin, args.secilc, post_retail, work / "policy.31")
        fs_r = ex.submit(compile_bin, args.secilc, ssot_retail, work / "policy.31.ssot")
        fp_d = ex.submit(compile_bin, args.secilc, pre_dev, work / "developer_policy.pre")
        fd_d = ex.submit(compile_bin, args.secilc, post_dev, work / "developer_policy")
        fs_d = ex.submit(compile_bin, args.secilc, ssot_dev, work / "developer_policy.ssot")
        shas = {
            "retail_pre": fp_r.result(),
            "retail_post": fd_r.result(),
            "retail_ssot": fs_r.result(),
            "dev_pre": fp_d.result(),
            "dev_post": fd_d.result(),
            "dev_ssot": fs_d.result(),
        }

    # 3. Query libsepol AVs
    av_pre_r = query_av(inspector, work / "policy.31.pre")
    av_post_r = query_av(inspector, work / "policy.31")
    av_ssot_r = query_av(inspector, work / "policy.31.ssot")
    av_pre_d = query_av(inspector, work / "developer_policy.pre")
    av_post_d = query_av(inspector, work / "developer_policy")
    av_ssot_d = query_av(inspector, work / "developer_policy.ssot")

    k_target = "dijun_ctrl_agent dijun_sidecar_data_file file lock"
    k_dv = "dijun_ctrl_agent data_vendor file lock"
    k_neg = [
        "dijun_ctrl_agent dijun_sidecar_data_file dir lock",
        "dijun_ctrl_agent dijun_sidecar_data_file file execute",
        "dijun_ctrl_agent dijun_sidecar_data_file sock_file lock",
    ]

    for label, pre_av, post_av, ssot_av in (
        ("Retail", av_pre_r, av_post_r, av_ssot_r),
        ("Developer", av_pre_d, av_post_d, av_ssot_d),
    ):
        assert pre_av[k_target] == "DENY", f"{label} pre target={pre_av[k_target]}"
        assert pre_av[k_dv] == "ALLOW", f"{label} pre dv={pre_av[k_dv]}"
        assert post_av[k_target] == "ALLOW", f"{label} post target={post_av[k_target]}"
        assert post_av[k_dv] == "ALLOW", f"{label} post dv={post_av[k_dv]}"
        assert ssot_av[k_target] == "ALLOW", f"{label} ssot target={ssot_av[k_target]}"
        assert post_av == ssot_av, f"{label} post != ssot AV map"
        for kn in k_neg:
            assert post_av[kn] == "DENY", f"{label} overpriv {kn}={post_av[kn]}"

    report = {
        "delta_sha256": hashlib.sha256(args.delta.read_bytes()).hexdigest(),
        "neverallow": {
            "retail_pre": na_pre_r,
            "retail_post": na_post_r,
            "retail_ssot": na_ssot_r,
            "dev_pre": na_pre_d,
            "dev_post": na_post_d,
            "dev_ssot": na_ssot_d,
        },
        "policy_sha256": shas,
        "av_retail_pre": av_pre_r,
        "av_retail_post": av_post_r,
        "av_dev_pre": av_pre_d,
        "av_dev_post": av_post_d,
        "ssot_av_parity": True,
        "dedup_ok": True,
    }
    out_json = work / "torch_lock_selinux_report.json"
    out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"[PASS] SELinux TorchLock Gate: "
        f"Retail NA={na_post_r['na']}/{na_post_r['nx']} (+0/+0, sha={na_post_r['headers_sha256'][:12]}) "
        f"Dev NA={na_post_d['na']}/{na_post_d['nx']} (+0/+0, sha={na_post_d['headers_sha256'][:12]}) "
        f"AV(sidecar file:lock)=DENY->ALLOW AV(data_vendor file:lock)=ALLOW "
        f"SSOT_parity=True dedup=True"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
