#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline positive & negative tests for vendor_boot_b loop.max_part=0 candidate & pre-flash gate."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
import build_vendor_boot_loop0_candidate as vb  # noqa: E402

BASELINE_ENV = os.environ.get("DIJUN_VBOOT_BASELINE", "")
CANDIDATE_ENV = os.environ.get("DIJUN_VBOOT_CANDIDATE", "")
PREFLASH_SH = SCRIPTS_DIR / "preflash_check_vendor_boot_loop0.sh"


class TestVendorBootLoop0(unittest.TestCase):
    def setUp(self) -> None:
        if not BASELINE_ENV or not Path(BASELINE_ENV).is_file():
            self.skipTest("DIJUN_VBOOT_BASELINE not set")
        if not CANDIDATE_ENV or not Path(CANDIDATE_ENV).is_file():
            self.skipTest("DIJUN_VBOOT_CANDIDATE not set")
        self.baseline = Path(BASELINE_ENV)
        self.candidate = Path(CANDIDATE_ENV)

    def test_01_header_and_exact_1_byte_diff(self) -> None:
        h_orig = vb.parse_vboot_v4_header(self.baseline)
        h_cand = vb.parse_vboot_v4_header(self.candidate)
        self.assertEqual(h_cand["magic"], "VNDRBOOT")
        self.assertEqual(h_cand["header_version"], 4)
        self.assertEqual(h_cand["header_size"], 2128)
        self.assertEqual(h_cand["size"], vb.EXPECTED_SIZE)
        self.assertTrue(h_cand["tail_all_zero"])
        self.assertFalse(h_cand["avb_footer_present"])
        self.assertIn("loop.max_part=7", h_orig["cmdline"])
        self.assertIn("loop.max_part=0", h_cand["cmdline"])
        self.assertNotIn("loop.max_part=7", h_cand["cmdline"])

        b1 = self.baseline.read_bytes()
        b2 = self.candidate.read_bytes()
        diffs = [i for i in range(len(b1)) if b1[i] != b2[i]]
        self.assertEqual(len(diffs), 1)
        self.assertTrue(28 <= diffs[0] < 28 + 2048, f"diff offset {diffs[0]} outside vendor_cmdline")
        self.assertEqual(b1[diffs[0]], ord("7"))
        self.assertEqual(b2[diffs[0]], ord("0"))

    def test_02_preflash_script_passes_on_valid_candidate(self) -> None:
        cand_sha = vb.sha256_file(self.candidate)
        p = subprocess.run(
            [
                "bash",
                str(PREFLASH_SH),
                "--candidate",
                str(self.candidate),
                "--expected-sha256",
                cand_sha,
                "--rollback",
                str(self.baseline),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(p.returncode, 0, f"STDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
        self.assertIn("ROLLBACK_DIFF_VERIFY=PASS", p.stdout)
        self.assertIn("PREFLASH_SELF_CHECK=PASS", p.stdout)

    def test_03_preflash_script_rejects_tampered_ramdisk_or_wrong_sha(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vboot_neg_", dir=str(self.candidate.parent)) as td:
            bad_img = Path(td) / "tampered.img"
            data = bytearray(self.candidate.read_bytes())
            # Flip 1 byte inside ramdisk area (offset 0x2000) -> must fail rollback 1-byte diff check
            data[0x2000] ^= 0xFF
            bad_img.write_bytes(bytes(data))
            p = subprocess.run(
                [
                    "bash",
                    str(PREFLASH_SH),
                    "--candidate",
                    str(bad_img),
                    "--rollback",
                    str(self.baseline),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p.returncode, 0, "tampered ramdisk must be rejected")

            # Passing unmodified baseline (still has loop.max_part=7) must also fail
            p2 = subprocess.run(
                [
                    "bash",
                    str(PREFLASH_SH),
                    "--candidate",
                    str(self.baseline),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p2.returncode, 0, "loop.max_part=7 baseline must be rejected as candidate")

    def test_04_preflash_gate_enforced_under_pythonoptimize_1(self) -> None:
        """R3 P1: preflash_check_vendor_boot_loop0.sh MUST NOT rely on Python assert;
        under PYTHONOPTIMIZE=1 (python3 -O), positive candidate passes and swapped/tampered/
        baseline/corrupted images strictly exit non-zero even without --expected-sha256."""
        for src_p in (PREFLASH_SH, SCRIPTS_DIR / "build_vendor_boot_loop0_candidate.py"):
            script_text = src_p.read_text(encoding="utf-8")
            for line in script_text.splitlines():
                self.assertFalse(
                    line.lstrip().startswith("assert "),
                    f"Forbidden Python assert statement in {src_p.name}: {line}",
                )
        self.assertIn("28 <= diffs[0][0] < 28 + 2048", PREFLASH_SH.read_text(encoding="utf-8"))

        opt_env = dict(os.environ, PYTHONOPTIMIZE="1")
        cand_sha = vb.sha256_file(self.candidate)

        # Positive case under PYTHONOPTIMIZE=1
        p_ok = subprocess.run(
            [
                "bash",
                str(PREFLASH_SH),
                "--candidate",
                str(self.candidate),
                "--expected-sha256",
                cand_sha,
                "--rollback",
                str(self.baseline),
            ],
            env=opt_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_ok.returncode, 0, f"STDOUT:\n{p_ok.stdout}\nSTDERR:\n{p_ok.stderr}")
        self.assertIn("ROLLBACK_DIFF_VERIFY=PASS", p_ok.stdout)
        self.assertIn("PREFLASH_SELF_CHECK=PASS", p_ok.stdout)

        # Negative A (Codex P1 exact counterexample): swapped candidate & rollback WITHOUT --expected-sha256!
        p_swap = subprocess.run(
            [
                "bash",
                str(PREFLASH_SH),
                "--candidate",
                str(self.baseline),
                "--rollback",
                str(self.candidate),
            ],
            env=opt_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(p_swap.returncode, 0, "Swapped candidate/rollback MUST fail under PYTHONOPTIMIZE=1!")
        self.assertNotIn("PREFLASH_SELF_CHECK=PASS", p_swap.stdout)

        # Negative B: baseline as candidate alone WITHOUT --expected-sha256
        p_base = subprocess.run(
            ["bash", str(PREFLASH_SH), "--candidate", str(self.baseline)],
            env=opt_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(p_base.returncode, 0, "Baseline loop.max_part=7 MUST fail under PYTHONOPTIMIZE=1!")

        # Negative C: tampered ramdisk + non-zero tail + fake AVBf footer under PYTHONOPTIMIZE=1
        with tempfile.TemporaryDirectory(prefix="vboot_opt_", dir=str(self.candidate.parent)) as td:
            td_p = Path(td)
            tampered = td_p / "tampered_ramdisk.img"
            d1 = bytearray(self.candidate.read_bytes())
            d1[0x2000] ^= 0x55
            tampered.write_bytes(bytes(d1))
            p_tamp = subprocess.run(
                ["bash", str(PREFLASH_SH), "--candidate", str(tampered), "--rollback", str(self.baseline)],
                env=opt_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_tamp.returncode, 0, "Tampered ramdisk MUST fail under PYTHONOPTIMIZE=1!")

            avb_fake = td_p / "fake_avbf.img"
            d2 = bytearray(self.candidate.read_bytes())
            d2[-64:-60] = b"AVBf"
            avb_fake.write_bytes(bytes(d2))
            p_avb = subprocess.run(
                ["bash", str(PREFLASH_SH), "--candidate", str(avb_fake)],
                env=opt_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_avb.returncode, 0, "Fake AVBf / non-zero tail MUST fail under PYTHONOPTIMIZE=1!")


if __name__ == "__main__":
    unittest.main(verbosity=2)
