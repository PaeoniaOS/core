#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline strict NO-N secilc35 + libsepol AV gate for selinux_delta_r8r10_torch_lock.cil.

Compiles merged Retail and Developer CIL stacks with and without the 6-rule delta
(torch lock + /data/vendor typetransition + minimal read-only sysfs_pg for flash_therm),
verifies strict neverallow parity (+0/+0, identical headers_sha256), verifies duplicate-rule
absence, enforces Fail-Closed --pack-manifest and file_contexts matching, validates dual
init cfgs (vendor chipset_init init.dijun.ctrl_agent.cfg vs u:r:init:s0 init.O1_asic.cfg
dirty-/data single-file relabel), checks SSOT parity against selinux_delta_mod11_w6.cil,
and queries binary policies via a host-compiled libsepol inspector with exhaustive
set(post_av.keys()) == checked_keys coverage.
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
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "file", "create"},
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "file", "open"},
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "file", "read"},
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "file", "write"},
        {"dijun_ctrl_agent", "data_vendor", "dir", "search"},
        {"dijun_ctrl_agent", "data_vendor", "dir", "write"},
        {"dijun_ctrl_agent", "data_vendor", "dir", "add_name"},
        {"dijun_ctrl_agent", "data_vendor", "file", "lock"},
        {"dijun_ctrl_agent", "data_vendor", "file", "create"},
        {"dijun_ctrl_agent", "data_vendor", "file", "open"},
        {"dijun_ctrl_agent", "data_vendor", "file", "read"},
        {"dijun_ctrl_agent", "data_vendor", "file", "write"},
        {"dijun_ctrl_agent", "data_file", "dir", "search"},
        {"dijun_ctrl_agent", "data_file", "file", "lock"},
        {"dijun_ctrl_agent", "data_file", "file", "write"},
        {"dijun_ctrl_agent", "data_file", "dir", "write"},
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "dir", "lock"},
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "file", "execute"},
        {"dijun_ctrl_agent", "dijun_sidecar_data_file", "sock_file", "lock"},
        {"cameradaemon", "data_vendor", "file", "lock"},
        {"cameradaemon", "data_vendor", "dir", "search"},
        {"dijun_sidecar_cam", "dijun_sidecar_data_file", "file", "lock"},
        {"init", "data_file", "dir", "search"},
        {"init", "data_file", "dir", "write"},
        {"init", "data_file", "dir", "add_name"},
        {"init", "data_file", "file", "create"},
        {"init", "data_file", "file", "open"},
        {"init", "data_file", "file", "write"},
        {"init", "data_file", "file", "getattr"},
        {"init", "data_file", "file", "setattr"},
        {"init", "data_file", "file", "relabelfrom"},
        {"init", "data_vendor", "dir", "search"},
        {"init", "data_vendor", "dir", "write"},
        {"init", "data_vendor", "dir", "add_name"},
        {"init", "data_vendor", "dir", "create"},
        {"init", "data_vendor", "file", "create"},
        {"init", "data_vendor", "file", "open"},
        {"init", "data_vendor", "file", "write"},
        {"init", "data_vendor", "file", "getattr"},
        {"init", "data_vendor", "file", "setattr"},
        {"init", "data_vendor", "file", "relabelto"},
        {"init", "toybox_exec", "file", "execute_no_trans"},
        {"chipset_init", "data_file", "file", "relabelfrom"},
        {"chipset_init", "data_vendor", "file", "relabelto"},
        {"chipset_init", "data_vendor", "dir", "relabelto"},
        {"chipset_init", "dijun_ctrl_socket", "sock_file", "relabelfrom"},
        {"chipset_init", "dijun_ctrl_socket", "sock_file", "relabelto"},
        {"dijun_ctrl_agent", "sysfs_pg", "dir", "getattr"},
        {"dijun_ctrl_agent", "sysfs_pg", "dir", "open"},
        {"dijun_ctrl_agent", "sysfs_pg", "dir", "read"},
        {"dijun_ctrl_agent", "sysfs_pg", "dir", "search"},
        {"dijun_ctrl_agent", "sysfs_pg", "file", "getattr"},
        {"dijun_ctrl_agent", "sysfs_pg", "file", "open"},
        {"dijun_ctrl_agent", "sysfs_pg", "file", "read"},
        {"dijun_ctrl_agent", "sysfs_pg", "lnk_file", "getattr"},
        {"dijun_ctrl_agent", "sysfs_pg", "lnk_file", "read"},
        {"dijun_ctrl_agent", "sysfs_pg", "file", "write"},
        {"dijun_ctrl_agent", "sysfs_pg", "dir", "write"},
        {"dijun_ctrl_agent", "sysfs_pg", "file", "execute"},
        {"dijun_ctrl_agent", "sysfs_pg", "lnk_file", "write"},
        {"system_basic_hap", "sa_camera_service", "samgr_class", "get"},
        {"system_basic_hap", "camera_service", "binder", "call"},
        {"system_basic_hap", "camera_service", "binder", "transfer"},
        {"system_basic_hap", "camera_service", "fd", "use"},
        {"camera_service", "system_basic_hap", "binder", "call"},
        {"camera_service", "system_basic_hap", "binder", "transfer"},
        {"system_basic_hap", "sa_camera_service", "samgr_class", "add"},
        {NULL, NULL, NULL, NULL}
    };
    for (int i = 0; kQueries[i][0]; ++i) {
        int r = av_allowed(&db, kQueries[i][0], kQueries[i][1], kQueries[i][2], kQueries[i][3]);
        const char *tag = (r == 1) ? "ALLOW" : ((r == 0) ? "DENY" : "ERR");
        printf("AV %s %s %s %s %s\n",
               kQueries[i][0], kQueries[i][1], kQueries[i][2], kQueries[i][3], tag);
    }

    /* Check named filename_trans: ({init, chipset_init}, data_file, dir, "vendor") -> data_vendor */
    static const char *const kFtDomains[] = {"init", "chipset_init", NULL};
    for (int di = 0; kFtDomains[di]; ++di) {
        type_datum_t *sd = hashtab_search(db.p_types.table, (hashtab_key_t)kFtDomains[di]);
        type_datum_t *td = hashtab_search(db.p_types.table, (hashtab_key_t)"data_file");
        type_datum_t *ot = hashtab_search(db.p_types.table, (hashtab_key_t)"data_vendor");
        class_datum_t *cd = hashtab_search(db.p_classes.table, (hashtab_key_t)"dir");
        int ft_ok = 0;
        if (sd && td && ot && cd && db.filename_trans) {
            hashtab_ptr_t cur;
            unsigned int b;
            for (b = 0; b < db.filename_trans->size; ++b) {
                for (cur = db.filename_trans->htable[b]; cur; cur = cur->next) {
                    filename_trans_key_t *fk = (filename_trans_key_t *)cur->key;
                    filename_trans_datum_t *fd = (filename_trans_datum_t *)cur->datum;
                    if (fk && fd &&
                        fk->ttype == td->s.value &&
                        fk->tclass == cd->s.value &&
                        fk->name && strcmp(fk->name, "vendor") == 0 &&
                        ebitmap_get_bit(&fd->stypes, sd->s.value - 1) &&
                        fd->otype == ot->s.value) {
                        ft_ok = 1;
                    }
                }
            }
        }
        printf("FT %s data_file dir vendor data_vendor %s\n", kFtDomains[di], ft_ok ? "PRESENT" : "ABSENT");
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


def query_av(exe: Path, policy_bin: Path) -> tuple[dict[str, str], dict[str, str]]:
    r = subprocess.run([str(exe), str(policy_bin)], capture_output=True, text=True, timeout=30, check=True)
    res: dict[str, str] = {}
    fts: dict[str, str] = {}
    for ln in r.stdout.splitlines():
        parts = ln.strip().split()
        if len(parts) == 6 and parts[0] == "AV":
            res[" ".join(parts[1:5])] = parts[5]
        elif len(parts) == 7 and parts[0] == "FT":
            fts[" ".join(parts[1:6])] = parts[6]
    return res, fts


def resolve_file_context_type(path_str: str, fc_files: list[Path]) -> tuple[str, str]:
    """Match SELinux file_contexts entries by longest literal stem (last entry breaks ties)."""
    best_score = (-1, -1, -1)
    best_type = ""
    best_src = ""
    for fc in fc_files:
        for idx, ln in enumerate(fc.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split()
            if len(parts) < 2:
                continue
            pat, ctx = parts[0], parts[-1]
            # Strip optional object-class token like -- / -d / -s
            if len(parts) >= 3 and parts[1].startswith("-"):
                if parts[1] not in ("--", "-f"):
                    continue
            try:
                if not re.fullmatch(pat, path_str):
                    continue
            except re.error:
                continue
            has_meta = 0 if re.search(r"[.*+?\[\]()|^$\\]", pat) else 1
            stem = re.split(r"[.*+?\[\]()|^$]", pat, maxsplit=1)[0]
            score = (has_meta, len(stem), idx)
            if score >= best_score:
                best_score = score
                m = re.search(r":object_r:([A-Za-z0-9_]+):", ctx)
                best_type = m.group(1) if m else ctx
                best_src = f"{fc.name}:{idx}:{pat}"
    return best_type, best_src


def check_init_cfg_provisioning(vendor_ctrl_cfg: Path, sys_relabel_cfg: Path) -> None:
    if not vendor_ctrl_cfg.is_file():
        raise RuntimeError(f"Missing vendor init cfg: {vendor_ctrl_cfg}")
    if not sys_relabel_cfg.is_file():
        raise RuntimeError(f"Missing init.O1_asic.cfg: {sys_relabel_cfg}")
    orphan_relabel_cfgs = sorted(p.name for p in vendor_ctrl_cfg.parent.glob("*relabel*.cfg"))
    if orphan_relabel_cfgs:
        raise RuntimeError(
            f"Forbidden orphan relabel cfg in {vendor_ctrl_cfg.parent}: {orphan_relabel_cfgs!r}"
        )

    v_raw = vendor_ctrl_cfg.read_text(encoding="utf-8")
    if "\u00b7" in v_raw or "\u30fb" in v_raw:
        raise RuntimeError(f"Forbidden middle dot in {vendor_ctrl_cfg.name}")
    v_doc = json.loads(v_raw)
    v_pfd = next((j.get("cmds", []) for j in v_doc.get("jobs", []) if j.get("name") == "post-fs-data"), [])
    for bad_sub in ("dijun_torch.lock", "toybox touch", "restorecon /data/vendor", "chown root camera_host"):
        if any(bad_sub in c for c in v_pfd):
            raise RuntimeError(
                f"Unreachable chipset_init cmd containing {bad_sub!r} must not remain in {vendor_ctrl_cfg.name}"
            )
    for req_v in (
        "mkdir /data/vendor/dijun 0775 root system",
        "restorecon /dev/unix/socket/dijun_ctrl_agent",
    ):
        if req_v not in v_pfd:
            raise RuntimeError(f"Missing required cmd in {vendor_ctrl_cfg.name}: {req_v}")

    s_raw = sys_relabel_cfg.read_text(encoding="utf-8")
    if "\u00b7" in s_raw or "\u30fb" in s_raw:
        raise RuntimeError(f"Forbidden middle dot in {sys_relabel_cfg.name}")
    if re.search(r"/(?:home|Users)/[A-Za-z0-9_.-]+/", s_raw):
        raise RuntimeError(f"Forbidden host path in {sys_relabel_cfg.name}")
    s_doc = json.loads(s_raw)
    pfd = next((j.get("cmds", []) for j in s_doc.get("jobs", []) if j.get("name") == "post-fs-data"), [])
    for bad in ("restorecon /data/vendor", "restorecon -r /data/vendor", "restorecon -R /data/vendor"):
        if bad in pfd:
            raise RuntimeError(f"Forbidden recursive restorecon in {sys_relabel_cfg.name}: {bad}")
    req = [
        "mkdir /data/vendor 0771 root root",
        "mkdir /data/vendor/dijun 0775 root system",
        "syncexec /system/bin/toybox touch /data/vendor/dijun_torch.lock",
        "chown root camera_host /data/vendor/dijun_torch.lock",
        "chmod 0664 /data/vendor/dijun_torch.lock",
        "restorecon /data/vendor/dijun_torch.lock",
        "write /proc/data-ready 1",
    ]
    prev = -1
    for cmd in req:
        if cmd not in pfd:
            raise RuntimeError(f"Missing provisioning cmd in {sys_relabel_cfg.name}: {cmd}")
        idx = pfd.index(cmd)
        if idx <= prev:
            raise RuntimeError(f"Provisioning cmd out of order in {sys_relabel_cfg.name}: {cmd}")
        prev = idx


def resolve_required_file_contexts(raw_fc_args: list[Path] | None, merged_dir: Path) -> list[Path]:
    """Fail-Closed: require valid system_file_contexts and vendor_file_contexts."""
    if raw_fc_args is not None:
        if len(raw_fc_args) == 0:
            raise RuntimeError("Fail-Closed: --file-contexts was provided with empty path list")
        missing = [str(p) for p in raw_fc_args if not p.is_file()]
        if missing:
            raise RuntimeError(f"Fail-Closed: missing file_contexts file(s): {missing}")
        fc_paths = list(raw_fc_args)
    else:
        fc_paths = [
            cand for cand in (
                merged_dir / "system_file_contexts",
                merged_dir / "vendor_file_contexts",
            )
            if cand.is_file()
        ]
    if not fc_paths:
        raise RuntimeError(
            f"Fail-Closed: no file_contexts found (checked --file-contexts and {merged_dir})"
        )
    has_sys = any("system" in p.name and "file_contexts" in p.name for p in fc_paths)
    has_ven = any("vendor" in p.name and "file_contexts" in p.name for p in fc_paths)
    if not (has_sys and has_ven):
        raise RuntimeError(
            f"Fail-Closed: both system_file_contexts and vendor_file_contexts are required, got {[p.name for p in fc_paths]}"
        )
    return fc_paths


def check_pack_manifest_includes_delta(manifest_path: Path | None) -> Path:
    """Fail-Closed: require existing pack manifest containing unique planc7b_torch_lock entry."""
    if manifest_path is None:
        raise RuntimeError(
            "Fail-Closed: --pack-manifest is required (must point to joint_cil_manifest.json / selinux_24cil_summary.json)"
        )
    if not manifest_path.is_file():
        raise RuntimeError(
            f"Fail-Closed: --pack-manifest path does not exist or is not a file: {manifest_path}"
        )
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            f"Fail-Closed: failed to parse --pack-manifest {manifest_path}: {exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise RuntimeError(
            f"Fail-Closed: pack manifest {manifest_path.name} root JSON must be an object"
        )
    deltas = doc.get("delta_cils")
    if not isinstance(deltas, list):
        raise RuntimeError(
            f"Fail-Closed: pack manifest {manifest_path.name} missing delta_cils list"
        )
    hits = [
        d for d in deltas
        if isinstance(d, dict)
        and d.get("id") == "planc7b_torch_lock"
        and str(d.get("path", "")).endswith("bsp/dijun-control-app/selinux/selinux_delta_r8r10_torch_lock.cil")
    ]
    if len(hits) != 1:
        raise RuntimeError(
            f"Fail-Closed: pack manifest {manifest_path.name} missing unique planc7b_torch_lock entry: {hits!r}"
        )
    return manifest_path


def check_delta_hygiene_and_dedup(delta_path: Path, ssot_path: Path, merged_dir: Path) -> None:
    raw = delta_path.read_text(encoding="utf-8")
    if "\u00b7" in raw or "\u30fb" in raw:
        raise RuntimeError("Forbidden middle dot in delta CIL")
    if re.search(r"/(?:home|Users)/[A-Za-z0-9_.-]+/", raw):
        raise RuntimeError("Forbidden host path in delta CIL")
    rules = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith(";")]
    expected = [
        "(allow dijun_ctrl_agent dijun_sidecar_data_file (file (lock)))",
        '(typetransition init_40 data_file_40 dir "vendor" data_vendor)',
        '(typetransition chipset_init_40 data_file_40 dir "vendor" data_vendor)',
        "(allow dijun_ctrl_agent sysfs_pg (dir (getattr open read search)))",
        "(allow dijun_ctrl_agent sysfs_pg (file (getattr open read)))",
        "(allow dijun_ctrl_agent sysfs_pg (lnk_file (getattr read)))",
    ]
    if rules != expected:
        raise RuntimeError(f"Delta must contain exact 6 rules {expected!r}, got {rules!r}")

    # Verify zero duplicate rule across all base CILs (both exact line and expanded perm)
    dup_fts = {
        '(typetransition init_40 data_file_40 dir "vendor" data_vendor)',
        '(typetransition chipset_init_40 data_file_40 dir "vendor" data_vendor)',
    }
    for cil in sorted(merged_dir.glob("*.cil")):
        for idx, ln in enumerate(cil.read_text(encoding="utf-8").splitlines(), 1):
            s = ln.strip()
            if s.startswith("(allow dijun_ctrl_agent dijun_sidecar_data_file (file "):
                if re.search(r"\block\b", s):
                    raise RuntimeError(f"Duplicate lock grant already exists at {cil.name}:{idx}: {s}")
            if s.startswith("(allow dijun_ctrl_agent sysfs_pg "):
                raise RuntimeError(f"Duplicate sysfs_pg grant already exists at {cil.name}:{idx}: {s}")
            if s in dup_fts:
                raise RuntimeError(f"Duplicate vendor typetransition already exists at {cil.name}:{idx}: {s}")

    # Verify SSOT selinux_delta_mod11_w6.cil has lock + minimal read-only sysfs_pg rules
    ssot_txt = ssot_path.read_text(encoding="utf-8")
    ssot_required = [
        "(allow dijun_ctrl_agent dijun_sidecar_data_file "
        "(file (create getattr lock open read rename setattr unlink write)))",
        "(allow dijun_ctrl_agent sysfs_pg (dir (getattr open read search)))",
        "(allow dijun_ctrl_agent sysfs_pg (file (getattr open read)))",
        "(allow dijun_ctrl_agent sysfs_pg (lnk_file (getattr read)))",
    ]
    for req_line in ssot_required:
        if req_line not in ssot_txt:
            raise RuntimeError(f"SSOT selinux_delta_mod11_w6.cil missing required rule: {req_line}")
    if re.search(r"\(allow\s+dijun_ctrl_agent\s+sysfs_pg\s+\([^)]*\b(?:write|append|setattr|execute)\b", ssot_txt):
        raise RuntimeError("SSOT selinux_delta_mod11_w6.cil grants forbidden write/execute on sysfs_pg")


K_TARGET = "dijun_ctrl_agent dijun_sidecar_data_file file lock"
K_DV = "dijun_ctrl_agent data_vendor file lock"
K_SYSFS_PG_DELTA_TARGETS = [
    "dijun_ctrl_agent sysfs_pg dir open",
    "dijun_ctrl_agent sysfs_pg dir read",
    "dijun_ctrl_agent sysfs_pg file getattr",
    "dijun_ctrl_agent sysfs_pg file open",
    "dijun_ctrl_agent sysfs_pg file read",
]
K_SYSFS_PG_BASE_TARGETS = [
    "dijun_ctrl_agent sysfs_pg dir getattr",
    "dijun_ctrl_agent sysfs_pg dir search",
    "dijun_ctrl_agent sysfs_pg lnk_file getattr",
    "dijun_ctrl_agent sysfs_pg lnk_file read",
]
K_SYSFS_PG_TARGETS = K_SYSFS_PG_BASE_TARGETS + K_SYSFS_PG_DELTA_TARGETS
K_FTS = [
    "init data_file dir vendor data_vendor",
    "chipset_init data_file dir vendor data_vendor",
]
K_POS_EXTRA = [
    "dijun_ctrl_agent data_vendor dir search",
    "dijun_ctrl_agent data_vendor dir write",
    "dijun_ctrl_agent data_vendor dir add_name",
    "dijun_ctrl_agent data_file dir search",
    "cameradaemon data_vendor file lock",
    "cameradaemon data_vendor dir search",
    "dijun_sidecar_cam dijun_sidecar_data_file file lock",
    "init data_file dir search",
    "init data_file dir write",
    "init data_file dir add_name",
    "init data_file file create",
    "init data_file file open",
    "init data_file file write",
    "init data_file file getattr",
    "init data_file file setattr",
    "init data_file file relabelfrom",
    "init data_vendor dir search",
    "init data_vendor dir write",
    "init data_vendor dir add_name",
    "init data_vendor dir create",
    "init data_vendor file create",
    "init data_vendor file open",
    "init data_vendor file write",
    "init data_vendor file getattr",
    "init data_vendor file setattr",
    "init data_vendor file relabelto",
    "init toybox_exec file execute_no_trans",
    "chipset_init dijun_ctrl_socket sock_file relabelfrom",
    "chipset_init dijun_ctrl_socket sock_file relabelto",
    "system_basic_hap sa_camera_service samgr_class get",
    "system_basic_hap camera_service binder call",
    "system_basic_hap camera_service binder transfer",
    "system_basic_hap camera_service fd use",
    "camera_service system_basic_hap binder call",
    "camera_service system_basic_hap binder transfer",
]
K_NEG = [
    "dijun_ctrl_agent data_file file lock",
    "dijun_ctrl_agent data_file file write",
    "dijun_ctrl_agent data_file dir write",
    "dijun_ctrl_agent dijun_sidecar_data_file dir lock",
    "dijun_ctrl_agent dijun_sidecar_data_file file execute",
    "dijun_ctrl_agent dijun_sidecar_data_file sock_file lock",
    "chipset_init data_file file relabelfrom",
    "chipset_init data_vendor file relabelto",
    "chipset_init data_vendor dir relabelto",
    "dijun_ctrl_agent sysfs_pg file write",
    "dijun_ctrl_agent sysfs_pg dir write",
    "dijun_ctrl_agent sysfs_pg file execute",
    "dijun_ctrl_agent sysfs_pg lnk_file write",
    "system_basic_hap sa_camera_service samgr_class add",
]


def build_av_check_sets(resolved_fc: dict[str, dict[str, str]]) -> tuple[list[str], set[str]]:
    k_pos_rw = [
        f"dijun_ctrl_agent {t} file {p}"
        for t in sorted({v["type"] for v in resolved_fc.values()} | {"data_vendor", "dijun_sidecar_data_file"})
        for p in ("create", "open", "read", "write", "lock")
    ]
    pos_keys = set(k_pos_rw) | set(K_POS_EXTRA) | set(K_SYSFS_PG_TARGETS) | {K_TARGET, K_DV}
    neg_keys = set(K_NEG)
    if not pos_keys.isdisjoint(neg_keys):
        raise RuntimeError(f"Overlapping positive/negative AV keys: {sorted(pos_keys & neg_keys)}")
    checked_keys = pos_keys | neg_keys
    return k_pos_rw, checked_keys


def verify_av_and_ft_coverage(
    label: str,
    pre_av: dict[str, str],
    post_av: dict[str, str],
    ssot_av: dict[str, str],
    pre_ft: dict[str, str],
    post_ft: dict[str, str],
    ssot_ft: dict[str, str],
    k_pos_rw: list[str],
    checked_keys: set[str],
) -> None:
    if set(post_av.keys()) != checked_keys:
        unchecked = sorted(set(post_av.keys()) - checked_keys)
        missing = sorted(checked_keys - set(post_av.keys()))
        raise RuntimeError(
            f"{label} Fail-Closed AV key coverage mismatch: unchecked={unchecked!r} missing={missing!r}"
        )
    assert set(post_av.keys()) == checked_keys
    if set(pre_av.keys()) != checked_keys or set(ssot_av.keys()) != checked_keys:
        raise RuntimeError(f"{label} pre/ssot AV key set mismatch")
    assert set(pre_av.keys()) == checked_keys and set(ssot_av.keys()) == checked_keys
    if set(post_ft.keys()) != set(K_FTS) or set(pre_ft.keys()) != set(K_FTS) or set(ssot_ft.keys()) != set(K_FTS):
        raise RuntimeError(f"{label} FT key set mismatch: got {sorted(post_ft.keys())!r}")
    assert set(post_ft.keys()) == set(K_FTS)

    assert pre_av[K_TARGET] == "DENY", f"{label} pre target={pre_av[K_TARGET]}"
    assert pre_av[K_DV] == "ALLOW", f"{label} pre dv={pre_av[K_DV]}"
    assert post_av[K_TARGET] == "ALLOW", f"{label} post target={post_av[K_TARGET]}"
    assert post_av[K_DV] == "ALLOW", f"{label} post dv={post_av[K_DV]}"
    assert ssot_av[K_TARGET] == "ALLOW", f"{label} ssot target={ssot_av[K_TARGET]}"
    for k_pg in K_SYSFS_PG_DELTA_TARGETS:
        assert pre_av[k_pg] == "DENY", f"{label} pre sysfs_pg {k_pg}={pre_av[k_pg]}"
        assert post_av[k_pg] == "ALLOW", f"{label} post sysfs_pg {k_pg}={post_av[k_pg]}"
        assert ssot_av[k_pg] == "ALLOW", f"{label} ssot sysfs_pg {k_pg}={ssot_av[k_pg]}"
    for k_pg_base in K_SYSFS_PG_BASE_TARGETS:
        assert post_av[k_pg_base] == "ALLOW", f"{label} post sysfs_pg base {k_pg_base}={post_av[k_pg_base]}"
        assert ssot_av[k_pg_base] == "ALLOW", f"{label} ssot sysfs_pg base {k_pg_base}={ssot_av[k_pg_base]}"
    assert post_av == ssot_av, f"{label} post != ssot AV map"
    for k_ft in K_FTS:
        assert pre_ft[k_ft] == "ABSENT", f"{label} pre ft {k_ft}={pre_ft[k_ft]}"
        assert post_ft[k_ft] == "PRESENT", f"{label} post ft {k_ft}={post_ft[k_ft]}"
        assert ssot_ft[k_ft] == "PRESENT", f"{label} ssot ft {k_ft}={ssot_ft[k_ft]}"
    for kp in (*k_pos_rw, *K_POS_EXTRA, *K_SYSFS_PG_TARGETS):
        assert post_av[kp] == "ALLOW", f"{label} missing {kp}={post_av.get(kp)}"
    for kn in K_NEG:
        assert post_av[kn] == "DENY", f"{label} overpriv {kn}={post_av[kn]}"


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
    ap.add_argument("--init-cfg", type=Path,
                    default=Path(__file__).resolve().parents[1] / "configs/init.dijun.ctrl_agent.cfg")
    ap.add_argument("--sys-relabel-cfg", type=Path,
                    default=bsp_root / "perf-standby/configs/00c/init.O1_asic.cfg",
                    help="Required u:r:init:s0 init.O1_asic.cfg path")
    ap.add_argument("--file-contexts", type=Path, nargs="*", default=None,
                    help="Required system_file_contexts and vendor_file_contexts paths (when not in --merged-dir)")
    ap.add_argument("--pack-manifest", type=Path, default=None,
                    help="Required b000020+ selinux_24cil_summary.json / joint_cil_manifest.json path")
    args = ap.parse_args()

    verified_manifest = check_pack_manifest_includes_delta(args.pack_manifest)
    check_init_cfg_provisioning(args.init_cfg, args.sys_relabel_cfg)
    fc_paths = resolve_required_file_contexts(args.file_contexts, args.merged_dir)
    check_delta_hygiene_and_dedup(args.delta, args.ssot, args.merged_dir)

    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    logs = work / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    resolved_fc: dict[str, dict[str, str]] = {}
    expected_fc = {
        "/data/vendor/dijun_torch.lock": "data_vendor",
        "/data/vendor/dijun/dijun_torch.lock": "dijun_sidecar_data_file",
        "/data/dijun-sidecar/data_vendor/dijun_torch.lock": "dijun_sidecar_data_file",
    }
    for lp, want_t in expected_fc.items():
        got_t, src = resolve_file_context_type(lp, fc_paths)
        if got_t != want_t:
            raise RuntimeError(f"file_contexts mismatch for {lp}: got {got_t!r} ({src}), want {want_t!r}")
        resolved_fc[lp] = {"type": got_t, "match": src}
    if len(resolved_fc) != len(expected_fc):
        raise RuntimeError(f"Fail-Closed: incomplete file_contexts resolution: {resolved_fc!r}")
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
    new_line = (
        "(allow dijun_ctrl_agent dijun_sidecar_data_file (file (create getattr lock open read rename setattr unlink write)))\n"
        '(typetransition init_40 data_file_40 dir "vendor" data_vendor)\n'
        '(typetransition chipset_init_40 data_file_40 dir "vendor" data_vendor)\n'
        "(allow dijun_ctrl_agent sysfs_pg (dir (getattr open read search)))\n"
        "(allow dijun_ctrl_agent sysfs_pg (file (getattr open read)))\n"
        "(allow dijun_ctrl_agent sysfs_pg (lnk_file (getattr read)))"
    )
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

    # 3. Query libsepol AVs & filename_trans
    av_pre_r, ft_pre_r = query_av(inspector, work / "policy.31.pre")
    av_post_r, ft_post_r = query_av(inspector, work / "policy.31")
    av_ssot_r, ft_ssot_r = query_av(inspector, work / "policy.31.ssot")
    av_pre_d, ft_pre_d = query_av(inspector, work / "developer_policy.pre")
    av_post_d, ft_post_d = query_av(inspector, work / "developer_policy")
    av_ssot_d, ft_ssot_d = query_av(inspector, work / "developer_policy.ssot")

    k_pos_rw, checked_keys = build_av_check_sets(resolved_fc)

    for label, pre_av, post_av, ssot_av, pre_ft, post_ft, ssot_ft in (
        ("Retail", av_pre_r, av_post_r, av_ssot_r, ft_pre_r, ft_post_r, ft_ssot_r),
        ("Developer", av_pre_d, av_post_d, av_ssot_d, ft_pre_d, ft_post_d, ft_ssot_d),
    ):
        verify_av_and_ft_coverage(
            label, pre_av, post_av, ssot_av, pre_ft, post_ft, ssot_ft, k_pos_rw, checked_keys
        )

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
        "file_contexts_resolved": resolved_fc,
        "filename_trans_retail_post": ft_post_r,
        "filename_trans_dev_post": ft_post_d,
        "av_retail_pre": av_pre_r,
        "av_retail_post": av_post_r,
        "av_dev_pre": av_pre_d,
        "av_dev_post": av_post_d,
        "av_checked_count": len(checked_keys),
        "ft_checked_count": len(K_FTS),
        "init_cfg_provisioning_ok": True,
        "sys_relabel_cfg": args.sys_relabel_cfg.name,
        "pack_manifest_checked": verified_manifest.name,
        "ssot_av_parity": True,
        "dedup_ok": True,
    }
    out_json = work / "torch_lock_selinux_report.json"
    out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"[PASS] SELinux TorchLock Gate: "
        f"Retail NA={na_post_r['na']}/{na_post_r['nx']} (+0/+0, sha={na_post_r['headers_sha256'][:12]}) "
        f"Dev NA={na_post_d['na']}/{na_post_d['nx']} (+0/+0, sha={na_post_d['headers_sha256'][:12]}) "
        f"AV_checked={len(checked_keys)}/{len(checked_keys)} FT_checked={len(K_FTS)}/{len(K_FTS)} "
        f"AV(sidecar file:lock)=DENY->ALLOW AV(data_vendor file:lock)=ALLOW "
        f"AV(sysfs_pg ro 9/9)=DENY->ALLOW AV(sysfs_pg rw/exec 4/4)=DENY "
        f"AV(system_basic_hap<->camera_service 6/6)=ALLOW AV(sa_camera_service add)=DENY "
        f"AV(data_file file:lock)=DENY AV(chipset_init relabel)=DENY "
        f"AV(cameradaemon data_vendor file:lock)=ALLOW AV(init relabel)=ALLOW "
        f"FT(init+chipset_init data_file vendor->data_vendor)=PRESENT "
        f"FC_matched={len(resolved_fc)} init_cfg=OK sys_relabel_cfg={args.sys_relabel_cfg.name} "
        f"pack_manifest=True({verified_manifest.name}) SSOT_parity=True dedup=True"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
