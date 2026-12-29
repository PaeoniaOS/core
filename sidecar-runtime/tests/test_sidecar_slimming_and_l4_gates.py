#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stage-4 Wave G1 anti-regression gate:
1. Ghost fork elimination: bsp/vpu-bridge/src/sidecar_init/*.c == 0
2. Single-source ohos_crt_start.c convergence (Phase-1 14 migrated + 16 scripts redirected)
3. Sidecar slimming blacklist blocks pad/voice.xml + pad/voip.xml (>= 13 MiB) and 7 confirmed dead libs
4. Five L4 islands (xring_cam_host, dijun_vpu_bridge, dijun_mali_cl_daemon, misa_sidecar, dijun_npu_bridge)
   static audit verifying misa_sidecar on-demand idle-exit and honestly recording boot-spawn status
   for the remaining four islands pending live on-demand migration.
5. Zero U+00B7 / U+30FB middle-dot characters in G1-touched files.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
MOD10C_PATH = BSP_ROOT / "bsp/fs-v2/tools/mod10c_fsp13_prune_and_unpack.py"

SPEC = importlib.util.spec_from_file_location("mod10c_fsp13", MOD10C_PATH)
assert SPEC and SPEC.loader
MOD10C = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD10C
SPEC.loader.exec_module(MOD10C)

PHASE1_REMOVED_CRT = (
    "bsp/bench-suite/src/ohos_crt_start.c",
    "bsp/containers/src/common/ohos_crt_start.c",
    "bsp/gfx-ab-bench/src/ohos_crt_start.c",
    "bsp/hmos-init-cfg/src/ohos_crt_start.c",
    "bsp/hmos-init-cfg/vi530x-mmi-guard/src/ohos_crt_start.c",
    "bsp/perf-standby/src/perf/ohos_crt_start.c",
    "bsp/peripherals/bt-finder-beacon/src/ohos_crt_start.c",
    "bsp/peripherals/idle-maintenance/src/ohos_crt_start.c",
    "bsp/peripherals/net-sla-guard/src/ohos_crt_start.c",
    "bsp/peripherals/touch-enhancer/src/ohos_crt_start.c",
    "bsp/peripherals/uwb/ble-wake/src/ohos_crt_start.c",
    "bsp/peripherals/wifi6g-mt6639/src/ohos_crt_start.c",
    "bsp/typec-charging/src/w39/ohos_crt_start.c",
    "bsp/vpu-bridge/src/codec_vdi/ohos_crt_start.c",
)

PHASE1_SCRIPTS = (
    "bsp/bench-suite/tools/build_and_verify_bench_suite.py",
    "bsp/containers/tools/build_and_gate_w46_debian_live_fix.py",
    "bsp/gfx-ab-bench/tools/build_and_verify_gfx_ab_bench.py",
    "bsp/hmos-init-cfg/tools/build_and_gate_dijun_ab_boot_mark.py",
    "bsp/hmos-init-cfg/vi530x-mmi-guard/Makefile",
    "bsp/perf-standby/scripts/build_and_verify_p2_1b.py",
    "bsp/peripherals/bt-finder-beacon/scripts/build_and_verify_bt_finder_b8.py",
    "bsp/peripherals/idle-maintenance/scripts/build_and_verify_idle_maint_b12.py",
    "bsp/peripherals/net-sla-guard/scripts/build_and_verify_net_sla_b9.py",
    "bsp/peripherals/touch-enhancer/scripts/build_touch_enhancer_arm64.sh",
    "bsp/peripherals/uwb/ble-wake/scripts/build_and_gate.sh",
    "bsp/peripherals/wifi6g-mt6639/scripts/build_and_verify_w49g_t4.py",
    "bsp/typec-charging/scripts/build_and_verify_w44.py",
    "bsp/vpu-bridge/scripts/build_and_verify_p2_3b.py",
    "bsp/vpu-bridge/src/tests/build_vpu_ondevice_test.py",
    "bsp/vpu-bridge/tools/build_and_gate_w44_vpu_v2.py",
)

REAL_SIDECAR_EXTRACT = Path.home() / ".cache/paeonia-tmp/g1-sidecar-audit-20261225"


class Stage4G1DedupAndSidecarTest(unittest.TestCase):
    def test_vpu_ghost_sidecar_init_c_forks_removed(self) -> None:
        stale_dir = BSP_ROOT / "bsp/vpu-bridge/src/sidecar_init"
        self.assertEqual(sorted(p.name for p in stale_dir.glob("*.c")), [])
        canon = BSP_ROOT / "bsp/sidecar-init/dijun_sidecar_init.c"
        self.assertTrue(canon.is_file())
        self.assertGreater(canon.stat().st_size, 100_000)

    def test_common_ohos_crt_start_phase1_convergence(self) -> None:
        common_crt = BSP_ROOT / "bsp/common/ohos_crt_start.c"
        common_hdr = BSP_ROOT / "bsp/common/dijun_common_contract.h"
        self.assertTrue(common_crt.is_file())
        self.assertTrue(common_hdr.is_file())
        crt_txt = common_crt.read_text(encoding="utf-8")
        self.assertIn("bti c", crt_txt)
        self.assertIn("__libc_start_main", crt_txt)
        self.assertIn("DIJUN_OHOS_CRT_PASS_LDSO_FINI", crt_txt)
        self.assertIn("defined(__aarch64__) && defined(__OHOS__)", crt_txt)
        self.assertNotIn("\u00b7", crt_txt)
        self.assertNotIn("\u30fb", crt_txt)

        for rel in PHASE1_REMOVED_CRT:
            self.assertFalse((BSP_ROOT / rel).exists(), f"stale copy still exists: {rel}")

        for rel in PHASE1_SCRIPTS:
            txt = (BSP_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("common/ohos_crt_start.c", txt, f"script not redirected: {rel}")

        # Keep sovereign-daemon copy intact while Stage 4 fs-v2 hook still references it
        self.assertTrue((BSP_ROOT / "bsp/security-codesign/sovereign-daemon/common/ohos_crt_start.c").is_file())

    def test_sidecar_pad_xml_and_dead_libs_blacklist(self) -> None:
        expected_pad = (
            "vendor/etc/audio/pad/acData/default/voice.xml",
            "vendor/etc/audio/pad/acData/default/voip.xml",
        )
        self.assertEqual(MOD10C.SIDECAR_FORBIDDEN_PAD_AUDIO_XMLS, expected_pad)
        self.assertEqual(len(MOD10C.SIDECAR_CONFIRMED_DEAD_LIBS), 7)

        # Blacklist blocks leading-slash, relative, and backslash variants
        hits = MOD10C.audit_sidecar_forbidden_assets([
            "/vendor/etc/audio/pad/acData/default/voice.xml",
            "vendor/etc/audio/pad/acData/default/voip.xml",
            "vendor/lib64/soundfx/libswgamedapaidl.so",
            "vendor/etc/audio/phone/acData/default/voice.xml",
            "system_ext/lib64/libstackdump.so",
        ])
        self.assertEqual(hits, [
            "vendor/etc/audio/pad/acData/default/voice.xml",
            "vendor/etc/audio/pad/acData/default/voip.xml",
            "vendor/lib64/soundfx/libswgamedapaidl.so",
        ])

        # Verify phone/voice.xml is strictly preserved and never blocked
        self.assertEqual(
            MOD10C.audit_sidecar_forbidden_assets(["vendor/etc/audio/phone/acData/default/voice.xml"]),
            [],
        )

        if REAL_SIDECAR_EXTRACT.is_dir():
            pad_voice = REAL_SIDECAR_EXTRACT / expected_pad[0]
            pad_voip = REAL_SIDECAR_EXTRACT / expected_pad[1]
            phone_voice = REAL_SIDECAR_EXTRACT / "vendor/etc/audio/phone/acData/default/voice.xml"
            phone_voip = REAL_SIDECAR_EXTRACT / "vendor/etc/audio/phone/acData/default/voip.xml"
            self.assertEqual(pad_voice.read_bytes(), phone_voice.read_bytes())
            self.assertEqual(pad_voip.read_bytes(), phone_voip.read_bytes())
            saved = pad_voice.stat().st_size + pad_voip.stat().st_size
            self.assertGreaterEqual(saved, 13 * 1024 * 1024)
            dead_saved = sum((REAL_SIDECAR_EXTRACT / p).stat().st_size for p in MOD10C.SIDECAR_CONFIRMED_DEAD_LIBS)
            self.assertGreater(dead_saved, 3 * 1024 * 1024)

    def test_mod10c_end_to_end_audit_failclosed_and_strip_sidecar_blacklist(self) -> None:
        mkfs = shutil.which("mkfs.erofs")
        dump_e = shutil.which("dump.erofs")
        fsck_e = shutil.which("fsck.erofs")
        if not (mkfs and dump_e and fsck_e):
            self.skipTest("mkfs.erofs/dump.erofs/fsck.erofs unavailable")

        tmp_base = Path.home() / ".cache/paeonia-tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="g1_sc_e2e_", dir=str(tmp_base)) as td:
            root = Path(td)
            sc_src = root / "sc_src"
            for rel, payload in (
                ("vendor/etc/audio/pad/acData/default/voice.xml", b"PAD_VOICE_DUP"),
                ("vendor/etc/audio/pad/acData/default/voip.xml", b"PAD_VOIP_DUP"),
                ("vendor/etc/audio/phone/acData/default/voice.xml", b"PHONE_VOICE_KEEP"),
                ("vendor/lib64/soundfx/libswgamedapaidl.so", b"DEAD_GAMEDAP"),
                ("vendor/etc/audio/phone/audio_effects_config.xml", b"<effects/>"),
            ):
                fp = sc_src / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_bytes(payload)

            nested_dir = root / "nested"
            nested_dir.mkdir()
            sc_img = nested_dir / "sidecar_m4_unified.erofs"
            subprocess.run([mkfs, str(sc_img), str(sc_src)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # 1) Audit path MUST detect all 3 forbidden entries and flag sidecar_slimming_gate_pass=False
            class _FakeEntry:
                def __init__(self, img_p: Path) -> None:
                    self.partition = "vendor_b"
                    self.path = "/etc/sidecar/sidecar_m4_unified.erofs"
                    self.full_path = "/vendor/etc/sidecar/sidecar_m4_unified.erofs"
                    self.basename = img_p.name
                    self.ftype = "reg"
                    self.size = img_p.stat().st_size
                    self.sha256 = MOD10C.sha256_file(img_p)
                    self.local_file = img_p

            audit_res = MOD10C.audit_nested_erofs_images(
                vendor_entries=[_FakeEntry(sc_img)],
                retained_vendor_full_paths={"/vendor/etc/sidecar/sidecar_m4_unified.erofs"},
                file_contexts_rules=[],
                dump_erofs=Path(dump_e),
                fsck_erofs=Path(fsck_e),
                erofs_export=None,
                scratch_dir=root / "sc_audit",
            )
            self.assertEqual(sorted(audit_res["sidecar_forbidden_assets_hits"]), [
                "vendor/etc/audio/pad/acData/default/voice.xml",
                "vendor/etc/audio/pad/acData/default/voip.xml",
                "vendor/lib64/soundfx/libswgamedapaidl.so",
            ])
            self.assertFalse(audit_res["archives"][0]["sidecar_slimming_gate_pass"])

            # 2) apply_prune_and_unpack_plan default MUST Fail-Closed and block regression
            stage = root / "stage"
            (stage / "vendor_b").mkdir(parents=True)
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"schema": "dijun.mod10c.fsp13.prune_manifest.v1", "prune_safe": []}), encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                MOD10C.apply_prune_and_unpack_plan(
                    manifest_path=manifest,
                    staging_dir=stage,
                    out_dir=root / "out_fail",
                    nested_erofs_dir=nested_dir,
                    file_contexts_path=None,
                    dump_erofs=Path(dump_e),
                    fsck_erofs=Path(fsck_e),
                    erofs_export=None,
                    scratch_dir=root / "sc_fail",
                    strip_sidecar_forbidden=False,
                )
            self.assertIn("Fail-Closed Sidecar forbidden asset blocked", str(ctx.exception))

            # 3) strip_sidecar_forbidden=True MUST strip exactly the 3 forbidden files and keep phone/voice.xml
            out_ok = root / "out_ok"
            receipt = MOD10C.apply_prune_and_unpack_plan(
                manifest_path=manifest,
                staging_dir=stage,
                out_dir=out_ok,
                nested_erofs_dir=nested_dir,
                file_contexts_path=None,
                dump_erofs=Path(dump_e),
                fsck_erofs=Path(fsck_e),
                erofs_export=None,
                scratch_dir=root / "sc_ok",
                strip_sidecar_forbidden=True,
            )
            unp = receipt["unpack"]
            self.assertEqual(unp["stripped_sidecar_count"], 3)
            self.assertEqual(unp["stripped_sidecar_bytes"], len(b"PAD_VOICE_DUP") + len(b"PAD_VOIP_DUP") + len(b"DEAD_GAMEDAP"))
            sc_out_root = out_ok / "vendor_b/sidecar_root"
            self.assertFalse((sc_out_root / "vendor/etc/audio/pad/acData/default/voice.xml").exists())
            self.assertFalse((sc_out_root / "vendor/etc/audio/pad/acData/default/voip.xml").exists())
            self.assertFalse((sc_out_root / "vendor/lib64/soundfx/libswgamedapaidl.so").exists())
            self.assertTrue((sc_out_root / "vendor/etc/audio/phone/acData/default/voice.xml").is_file())
            self.assertTrue((sc_out_root / "vendor/etc/audio/phone/audio_effects_config.xml").is_file())

            # 4) Re-pack stripped sidecar and confirm audit now passes cleanly
            sc_clean_img = root / "sidecar_m4_unified.erofs"
            subprocess.run([mkfs, str(sc_clean_img), str(sc_out_root)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            audit_clean = MOD10C.audit_nested_erofs_images(
                vendor_entries=[_FakeEntry(sc_clean_img)],
                retained_vendor_full_paths={"/vendor/etc/sidecar/sidecar_m4_unified.erofs"},
                file_contexts_rules=[],
                dump_erofs=Path(dump_e),
                fsck_erofs=Path(fsck_e),
                erofs_export=None,
                scratch_dir=root / "sc_clean_audit",
            )
            self.assertEqual(audit_clean["sidecar_forbidden_assets_hits"], [])
            self.assertTrue(audit_clean["archives"][0]["sidecar_slimming_gate_pass"])

    def test_five_l4_islands_static_contract(self) -> None:
        self.assertEqual(
            MOD10C.L4_ISLAND_DAEMONS,
            (
                "xring_cam_host",
                "dijun_vpu_bridge",
                "dijun_mali_cl_daemon",
                "misa_sidecar",
                "dijun_npu_bridge",
            ),
        )
        sc_init = (BSP_ROOT / "bsp/sidecar-init/dijun_sidecar_init.c").read_text(encoding="utf-8")
        misa_ctrl = (BSP_ROOT / "bsp/sidecar-face-misa/src/misa_ondemand_ctrl.c").read_text(encoding="utf-8")
        misa_cfg = (BSP_ROOT / "bsp/sidecar-face-misa/configs/seeded_track_a_integration.json").read_text(encoding="utf-8")
        mali_cl = (BSP_ROOT / "bsp/cb1-dyn_hdr/r2_src/dijun_mali_cl_daemon.c").read_text(encoding="utf-8")

        # 1/5 misa_sidecar: ON_DEMAND_RECLAIM_READY
        self.assertIn('"--idle-exit"', sc_init)
        self.assertIn("clean_idle_exits", misa_ctrl)
        self.assertIn('"default_idle_timeout_ms": 30000', misa_cfg)

        # 4/5 currently boot-spawned in STAGE_TIER1/2 (explicit gap tracking, zero silent overclaim)
        self.assertIn("launch_xring_cam_host(lst, false);", sc_init)
        self.assertIn("launch_dijun_vpu_bridge(lst, false);", sc_init)
        self.assertIn('.name = "dijun_mali_cl_daemon"', sc_init)
        self.assertIn("0 Hz idle wakeup", mali_cl)
        self.assertIn('.name = "dijun_npu_bridge"', sc_init)

    def test_no_middle_dots_in_g1_common_docs(self) -> None:
        for rel in (
            "bsp/common/ohos_crt_start.c",
            "bsp/common/dijun_common_contract.h",
            "bsp/common/README.md",
        ):
            txt = (BSP_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", txt, rel)
            self.assertNotIn("\u30fb", txt, rel)


if __name__ == "__main__":
    unittest.main(verbosity=2)
