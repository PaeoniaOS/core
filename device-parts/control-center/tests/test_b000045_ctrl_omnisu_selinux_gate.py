#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline Fail-Closed static & registry gate tests for Option 2a ctrl-agent omnisu_root SELinux delta."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
CTRL_ROOT = BSP_ROOT / "bsp/dijun-control-app"
DELTA_CIL = CTRL_ROOT / "configs/selinux_delta_dijun_ctrl_omnisu.cil"
VERIFY_PY = CTRL_ROOT / "selinux/verify_b000045_ctrl_omnisu_selinux.py"
REGISTRY_JSON = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/DELTA_CILS.json"
BUILD_00C_PY = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
NEWC_CIL = BSP_ROOT / "bsp/perf-standby/selinux/selinux_delta_r8r10_newc_min.cil"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("_verify_b000045_ctrl_omnisu", VERIFY_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_verify_b000045_ctrl_omnisu"] = mod
    spec.loader.exec_module(mod)
    return mod


class TestB000045CtrlOmnisuSelinuxGate(unittest.TestCase):
    def test_01_static_cil_exact_5_rules_and_hygiene(self) -> None:
        mod = _load_verifier()
        rules = mod.check_static_cil_hygiene(DELTA_CIL)
        self.assertEqual(len(rules), 5)
        self.assertEqual(rules, mod.EXPECTED_EXACT_RULES)

        with tempfile.TemporaryDirectory(prefix="opt2a_cil_neg_") as td:
            td_p = Path(td)
            # Negative: widening omnisu_root or dijun_ctrl_agent on dijun_sidecar_data_file must fail closed
            for bad_sidecar in (
                "(allow omnisu_root dijun_sidecar_data_file (file (write)))",
                "(allow omnisu_root dijun_sidecar_data_file (dir (watch)))",
                "(allow dijun_ctrl_agent dijun_sidecar_data_file (dir (write)))",
            ):
                bad_widen = td_p / "bad_widen.cil"
                bad_widen.write_text(
                    DELTA_CIL.read_text(encoding="utf-8") + "\n" + bad_sidecar + "\n",
                    encoding="utf-8",
                )
                with self.assertRaises(AssertionError, msg=bad_sidecar):
                    mod.check_static_cil_hygiene(bad_widen)

            # Negative: widening sh_40 or normal_hap_40 must fail closed
            for forbidden in (
                "(allow sh_40 dijun_ctrl_socket (sock_file (write)))",
                "(allow normal_hap_40 dijun_ctrl_agent (unix_stream_socket (connectto)))",
                "(allow debug_hap_40 dijun_ctrl_agent (unix_stream_socket (connectto)))",
                "(allow dijun_anco_container dijun_ctrl_socket (sock_file (write)))",
                "(dontaudit omnisu_root dijun_sidecar_data_file (file (write)))",
                "(allow omnisu_root dijun_ctrl_socket (sock_file (*)))",
            ):
                fp = td_p / "bad_rule.cil"
                fp.write_text(DELTA_CIL.read_text(encoding="utf-8") + "\n" + forbidden + "\n", encoding="utf-8")
                with self.assertRaises(AssertionError, msg=forbidden):
                    mod.check_static_cil_hygiene(fp)

            # Negative: duplicate rule against baseline vendor_common.cil must fail closed
            with self.assertRaises(AssertionError):
                mod.check_static_cil_hygiene(DELTA_CIL, base_vc_text=mod.EXPECTED_EXACT_RULES[0])

    def test_02_delta_cils_registry_and_fail_closed_tamper(self) -> None:
        mod = _load_verifier()
        doc = json.loads(REGISTRY_JSON.read_text(encoding="utf-8"))
        target_rel = "src/xiaomi-dijun-bsp/bsp/dijun-control-app/configs/selinux_delta_dijun_ctrl_omnisu.cil"
        if os.environ.get("DIJUN_PENDING_DELTA_CILS_SYNC") == "1":
            with tempfile.TemporaryDirectory(prefix="opt2a_reg_sync_") as td_sync:
                synced = json.loads(json.dumps(doc))
                item = next(d for d in synced["repo_deltas"] if d.get("repo_relpath") == target_rel)
                item["bytes"] = DELTA_CIL.stat().st_size
                item["sha256"] = mod.sha256_file(DELTA_CIL)
                p_sync = Path(td_sync) / "DELTA_CILS.synced.json"
                p_sync.write_text(json.dumps(synced), encoding="utf-8")
                info = mod.check_delta_registry(p_sync, DELTA_CIL)
        else:
            info = mod.check_delta_registry(REGISTRY_JSON, DELTA_CIL)
        self.assertEqual(info["label"], "b000045_dijun_ctrl_omnisu_opt2a")
        self.assertEqual(info["repo_deltas_count"], 44)
        self.assertEqual(info["delta_cils_total"], 45)
        self.assertEqual(info["bytes"], DELTA_CIL.stat().st_size)

        with tempfile.TemporaryDirectory(prefix="opt2a_reg_neg_") as td:
            td_p = Path(td)

            # Tamper sha256 of the Option 2a entry (not [-1], since later deltas follow) -> fail closed
            bad_sha = json.loads(json.dumps(doc))
            opt2a_item = next(d for d in bad_sha["repo_deltas"] if d.get("repo_relpath") == target_rel)
            opt2a_item["sha256"] = "0" * 64
            p_sha = td_p / "bad_sha.json"
            p_sha.write_text(json.dumps(bad_sha), encoding="utf-8")
            with self.assertRaises(AssertionError):
                mod.check_delta_registry(p_sha, DELTA_CIL)

            # Tamper count -> fail closed
            bad_cnt = json.loads(json.dumps(doc))
            bad_cnt["delta_cils_total"] = 999
            p_cnt = td_p / "bad_cnt.json"
            p_cnt.write_text(json.dumps(bad_cnt), encoding="utf-8")
            with self.assertRaises(AssertionError):
                mod.check_delta_registry(p_cnt, DELTA_CIL)

    def test_03_newc_cil_intact_and_build00c_guarded(self) -> None:
        mod = _load_verifier()
        self.assertEqual(
            mod.sha256_file(NEWC_CIL),
            "d742891d65d7fd27e70c716bfddc63eb23643a1700960f797f6b703709222c64",
            "selinux_delta_r8r10_newc_min.cil must remain byte-identical and untouched",
        )
        b00c_txt = BUILD_00C_PY.read_text(encoding="utf-8")
        self.assertIn("selinux_delta_dijun_ctrl_omnisu.cil", b00c_txt)
        self.assertIn('if "(type omnisu_root)" in vc_merged:', b00c_txt)

    def test_04_avtab_matrix_coverage_counts(self) -> None:
        mod = _load_verifier()
        self.assertEqual(len(mod.POS_FLIP_TUPLES), 11)
        self.assertEqual(len(mod.BASELINE_ALLOW_TUPLES), 10)
        self.assertEqual(len(mod.EXTENDED_NEG_DENY_TUPLES), 33)
        self.assertIn(("dijun_ctrl_agent", "dijun_sidecar_data_file", "dir", "watch", "-"), mod.POS_FLIP_TUPLES)
        # Ensure omnisu_root/sh sidecar write/watch & unauthorized domain connect are explicitly asserted DENY
        neg_set = set(mod.EXTENDED_NEG_DENY_TUPLES)
        for required_neg in (
            ("omnisu_root", "dijun_sidecar_data_file", "dir", "watch", "-"),
            ("omnisu_root", "dijun_sidecar_data_file", "file", "write", "-"),
            ("omnisu_root", "vendor_lib_file", "file", "write", "-"),
            ("sh", "dijun_sidecar_data_file", "dir", "watch", "-"),
            ("sh", "dijun_sidecar_data_file", "file", "write", "-"),
            ("sh", "dijun_ctrl_socket", "sock_file", "write", "-"),
            ("sh", "dijun_ctrl_agent", "unix_stream_socket", "connectto", "-"),
            ("normal_hap", "dijun_ctrl_socket", "sock_file", "write", "-"),
            ("debug_hap", "dijun_ctrl_socket", "sock_file", "write", "-"),
            ("dijun_anco_container", "dijun_ctrl_socket", "sock_file", "write", "-"),
        ):
            self.assertIn(required_neg, neg_set)


if __name__ == "__main__":
    unittest.main(verbosity=2)
