#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline Fail-Closed gate & coverage tests for verify_r8r10_torch_lock_selinux.py (Atom-2-R2 R3)."""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
CTRL_ROOT = BSP_ROOT / "bsp/dijun-control-app"
VERIFY_PY = CTRL_ROOT / "selinux/verify_r8r10_torch_lock_selinux.py"
VENDOR_CFG = CTRL_ROOT / "configs/init.dijun.ctrl_agent.cfg"
O1_CFG = BSP_ROOT / "bsp/perf-standby/configs/00c/init.O1_asic.cfg"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("_verify_torch_lock_selinux", VERIFY_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_verify_torch_lock_selinux"] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_c_queries(inspector_c: str) -> list[str]:
    m = re.search(r"kQueries\[\]\[4\]\s*=\s*\{(.*?)\{NULL,\s*NULL,\s*NULL,\s*NULL\}", inspector_c, re.S)
    assert m, "Failed to locate kQueries in INSPECTOR_C"
    rows = re.findall(r'\{"([^"]+)",\s*"([^"]+)",\s*"([^"]+)",\s*"([^"]+)"\}', m.group(1))
    return [" ".join(r) for r in rows]


class TestR8R10TorchLockSelinuxGate(unittest.TestCase):
    def test_01_init_o1_asic_cfg_provisioning_and_no_orphan_relabel_cfg(self) -> None:
        mod = _load_verifier()
        mod.check_init_cfg_provisioning(VENDOR_CFG, O1_CFG)
        self.assertEqual(list(VENDOR_CFG.parent.glob("*relabel*.cfg")), [])

        with tempfile.TemporaryDirectory(prefix="torch_cfg_neg_") as td:
            td_p = Path(td)
            v_copy = td_p / "init.dijun.ctrl_agent.cfg"
            v_copy.write_text(VENDOR_CFG.read_text(encoding="utf-8"), encoding="utf-8")

            # Negative: command moved after write /proc/data-ready 1 must fail
            o1_doc = json.loads(O1_CFG.read_text(encoding="utf-8"))
            pfd = next(j for j in o1_doc["jobs"] if j["name"] == "post-fs-data")["cmds"]
            pfd.remove("restorecon /data/vendor/dijun_torch.lock")
            pfd.append("restorecon /data/vendor/dijun_torch.lock")
            bad_o1 = td_p / "init.O1_asic.cfg"
            bad_o1.write_text(json.dumps(o1_doc, indent=4) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                mod.check_init_cfg_provisioning(v_copy, bad_o1)

            # Negative: orphan *relabel*.cfg alongside vendor cfg must fail
            (td_p / "init.dijun.orphan_relabel.cfg").write_text("{}", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                mod.check_init_cfg_provisioning(v_copy, O1_CFG)

    def test_02_pack_manifest_fail_closed_direct_and_cli(self) -> None:
        mod = _load_verifier()

        # Direct API negative checks: None, nonexistent path, bad JSON, 0 hits, duplicate 2 hits
        with self.assertRaises(RuntimeError):
            mod.check_pack_manifest_includes_delta(None)

        with tempfile.TemporaryDirectory(prefix="torch_mf_neg_") as td:
            td_p = Path(td)
            missing_p = td_p / "does_not_exist.json"
            with self.assertRaises(RuntimeError):
                mod.check_pack_manifest_includes_delta(missing_p)

            bad_json = td_p / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                mod.check_pack_manifest_includes_delta(bad_json)

            zero_hits = td_p / "zero.json"
            zero_hits.write_text(json.dumps({"delta_cils": []}), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                mod.check_pack_manifest_includes_delta(zero_hits)

            dup_entry = {
                "id": "planc7b_torch_lock",
                "path": "src/xiaomi-dijun-bsp/bsp/dijun-control-app/selinux/selinux_delta_r8r10_torch_lock.cil",
            }
            dup_hits = td_p / "dup.json"
            dup_hits.write_text(json.dumps({"delta_cils": [dup_entry, dup_entry]}), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                mod.check_pack_manifest_includes_delta(dup_hits)

            valid_mf = td_p / "valid.json"
            valid_mf.write_text(json.dumps({"delta_cils": [dup_entry]}), encoding="utf-8")
            self.assertEqual(mod.check_pack_manifest_includes_delta(valid_mf), valid_mf)

            # CLI negative checks: missing --pack-manifest and nonexistent --pack-manifest
            p_missing = subprocess.run(
                [sys.executable, "-B", str(VERIFY_PY), "--work-dir", str(td_p / "w1")],
                capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(p_missing.returncode, 0)
            self.assertIn("RuntimeError", p_missing.stderr)
            self.assertIn("--pack-manifest", p_missing.stderr)
            self.assertNotIn("[PASS]", p_missing.stdout)

            p_bad = subprocess.run(
                [
                    sys.executable, "-B", str(VERIFY_PY),
                    "--pack-manifest", str(missing_p),
                    "--work-dir", str(td_p / "w2"),
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(p_bad.returncode, 0)
            self.assertIn("RuntimeError", p_bad.stderr)
            self.assertNotIn("[PASS]", p_bad.stdout)

            # CLI negative check: valid --pack-manifest + empty --file-contexts -> Fail-Closed
            p_empty_fc = subprocess.run(
                [
                    sys.executable, "-B", str(VERIFY_PY),
                    "--pack-manifest", str(valid_mf),
                    "--file-contexts",
                    "--work-dir", str(td_p / "w3"),
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(p_empty_fc.returncode, 0)
            self.assertIn("RuntimeError", p_empty_fc.stderr)
            self.assertIn("file_contexts", p_empty_fc.stderr)
            self.assertNotIn("[PASS]", p_empty_fc.stdout)

    def test_03_exhaustive_kqueries_vs_checked_keys_coverage(self) -> None:
        mod = _load_verifier()
        c_queries = _parse_c_queries(mod.INSPECTOR_C)
        self.assertEqual(len(c_queries), 68)
        self.assertEqual(len(set(c_queries)), 68, "Duplicate entry in C kQueries")
        self.assertIn("dijun_ctrl_agent data_file dir search", mod.K_POS_EXTRA)
        self.assertIn("cameradaemon data_vendor dir search", mod.K_POS_EXTRA)
        self.assertIn("system_basic_hap sa_camera_service samgr_class get", mod.K_POS_EXTRA)
        self.assertIn("system_basic_hap camera_service binder call", mod.K_POS_EXTRA)
        self.assertIn("camera_service system_basic_hap binder call", mod.K_POS_EXTRA)
        self.assertIn("system_basic_hap sa_camera_service samgr_class add", mod.K_NEG)
        self.assertEqual(len(mod.K_SYSFS_PG_TARGETS), 9)
        self.assertEqual(len(mod.K_SYSFS_PG_DELTA_TARGETS), 5)
        self.assertIn("dijun_ctrl_agent sysfs_pg file read", mod.K_SYSFS_PG_DELTA_TARGETS)
        self.assertIn("dijun_ctrl_agent sysfs_pg file write", mod.K_NEG)
        self.assertIn("dijun_ctrl_agent sysfs_pg dir write", mod.K_NEG)
        self.assertIn("dijun_ctrl_agent sysfs_pg file execute", mod.K_NEG)
        self.assertIn("dijun_ctrl_agent sysfs_pg lnk_file write", mod.K_NEG)

        resolved_fc = {
            "/data/vendor/dijun_torch.lock": {"type": "data_vendor", "match": "mock"},
            "/data/vendor/dijun/dijun_torch.lock": {"type": "dijun_sidecar_data_file", "match": "mock"},
        }
        k_pos_rw, checked_keys = mod.build_av_check_sets(resolved_fc)
        self.assertEqual(set(c_queries), checked_keys)

        post_av = {k: ("DENY" if k in mod.K_NEG else "ALLOW") for k in c_queries}
        pre_av = dict(post_av)
        pre_av[mod.K_TARGET] = "DENY"
        for k_pg in mod.K_SYSFS_PG_DELTA_TARGETS:
            pre_av[k_pg] = "DENY"
        ssot_av = dict(post_av)
        pre_ft = {k: "ABSENT" for k in mod.K_FTS}
        post_ft = {k: "PRESENT" for k in mod.K_FTS}
        ssot_ft = dict(post_ft)

        # Positive full coverage check
        mod.verify_av_and_ft_coverage(
            "Mock", pre_av, post_av, ssot_av, pre_ft, post_ft, ssot_ft, k_pos_rw, checked_keys
        )

        # Negative: granting sysfs_pg write must fail closed
        post_pg_write = dict(post_av)
        post_pg_write["dijun_ctrl_agent sysfs_pg file write"] = "ALLOW"
        with self.assertRaises(AssertionError):
            mod.verify_av_and_ft_coverage(
                "MockPgWrite", pre_av, post_pg_write, post_pg_write, pre_ft, post_ft, ssot_ft, k_pos_rw, checked_keys
            )

        # Negative: missing sysfs_pg read must fail closed
        post_pg_deny = dict(post_av)
        post_pg_deny["dijun_ctrl_agent sysfs_pg file read"] = "DENY"
        with self.assertRaises(AssertionError):
            mod.verify_av_and_ft_coverage(
                "MockPgDeny", pre_av, post_pg_deny, post_pg_deny, pre_ft, post_ft, ssot_ft, k_pos_rw, checked_keys
            )

        # Negative: injecting an unchecked dead query key must fail closed
        post_with_extra = dict(post_av)
        post_with_extra["init data_file dir open"] = "ALLOW"
        with self.assertRaises(RuntimeError):
            mod.verify_av_and_ft_coverage(
                "MockExtra", pre_av, post_with_extra, ssot_av, pre_ft, post_ft, ssot_ft, k_pos_rw, checked_keys
            )

        # Negative: dropping either newly-enforced key must fail closed
        for required_k in (
            "dijun_ctrl_agent data_file dir search",
            "cameradaemon data_vendor dir search",
            "dijun_ctrl_agent sysfs_pg file read",
        ):
            post_missing = dict(post_av)
            post_missing.pop(required_k)
            with self.assertRaises(RuntimeError):
                mod.verify_av_and_ft_coverage(
                    "MockMissing", pre_av, post_missing, ssot_av, pre_ft, post_ft, ssot_ft, k_pos_rw, checked_keys
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
