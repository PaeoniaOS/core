#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression tests for preserve-/data PaeoniaOSDeviceServices.hap BMS helper script."""
from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_PATH = (
    Path(__file__).resolve().parent.parent
    / "scripts/r4p10_bms_register_paeoniaos_device_services.sh"
)

MOCK_BM_SCRIPT = """#!/usr/bin/env python3
import os, sys
from pathlib import Path

state_file = Path(os.environ["MOCK_BM_STATE"])
count_file = Path(os.environ["MOCK_BM_DUMP_COUNT"]) if os.environ.get("MOCK_BM_DUMP_COUNT") else None
pkgs = [ln.strip() for ln in state_file.read_text().splitlines() if ln.strip()] if state_file.exists() else []
args = sys.argv[1:]
if args == ["dump", "-a"]:
    cnt = 0
    if count_file:
        cnt = int(count_file.read_text().strip()) if count_file.exists() else 0
        cnt += 1
        count_file.write_text(str(cnt))
    fail_mode = os.environ.get("MOCK_BM_FAIL_DUMP", "")
    if fail_mode == "pre" or (fail_mode == "post" and cnt >= 2):
        print("error: failed to connect to bundle manager service", file=sys.stderr)
        sys.exit(1)
    print("ID: 100:")
    for p in pkgs:
        print(f"\\t{p}")
    sys.exit(0)
if len(args) >= 3 and args[0] == "uninstall" and args[1] == "-n":
    tgt = args[2]
    pkgs = [p for p in pkgs if p != tgt]
    state_file.write_text("\\n".join(pkgs) + ("\\n" if pkgs else ""))
    print(f"uninstall {tgt} successfully.")
    sys.exit(0)
if len(args) >= 3 and args[0] == "install" and args[1] == "-p":
    if os.environ.get("MOCK_BM_FAIL_INSTALL") == "1":
        print("error: install signature verify failed", file=sys.stderr)
        sys.exit(1)
    hap = Path(args[2])
    if not hap.is_file():
        print("error: hap not found", file=sys.stderr)
        sys.exit(1)
    if "org.paeoniaos.device.services" not in pkgs:
        pkgs.append("org.paeoniaos.device.services")
    state_file.write_text("\\n".join(pkgs) + "\\n")
    print("install bundle successfully.")
    sys.exit(0)
print(f"unexpected bm args: {args}", file=sys.stderr)
sys.exit(2)
"""


def main() -> int:
    passed = 0
    failed = 0

    def chk(cond: bool, msg: str) -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"[PASS] #{passed:02d} {msg}")
        else:
            failed += 1
            print(f"[FAIL] {msg}", file=sys.stderr)

    chk(SCRIPT_PATH.is_file(), "BMS register helper script exists")
    txt = SCRIPT_PATH.read_text(encoding="utf-8")
    chk("recursive-remove" not in txt, "script has zero recursive-remove")
    chk("\\|" not in txt, "script has zero non-toybox grep \\|")
    chk("\u00b7" not in txt, "script has zero U+00B7")

    sh_n = subprocess.run(["sh", "-n", str(SCRIPT_PATH)], capture_output=True, text=True, check=False)
    chk(sh_n.returncode == 0, f"sh -n syntax clean ({sh_n.stderr.strip()})")

    with tempfile.TemporaryDirectory(prefix="bms_helper_test_") as td:
        t = Path(td)
        mock_bm = t / "mock_bm"
        mock_bm.write_text(MOCK_BM_SCRIPT, encoding="utf-8")
        mock_bm.chmod(stat.S_IRWXU)
        state_file = t / "bm_state.txt"
        dump_cnt_file = t / "bm_dump_cnt.txt"
        hap_file = t / "PaeoniaOSDeviceServices.hap"
        hap_file.write_bytes(b"PK\x03\x04dummy-hap")
        env = dict(os.environ)
        env["MOCK_BM_STATE"] = str(state_file)
        env["MOCK_BM_DUMP_COUNT"] = str(dump_cnt_file)

        # 1. Legacy com.dijun.control present: --dry-run MUST NOT modify state
        state_file.write_text("com.ohos.systemui\ncom.dijun.control\n", encoding="utf-8")
        r_dry = subprocess.run(
            ["sh", str(SCRIPT_PATH), "--dry-run", "--bm", str(mock_bm), "--hap", str(hap_file)],
            env=env, capture_output=True, text=True, check=False,
        )
        chk(r_dry.returncode == 0 and "BMS_REGISTER_DRYRUN_OK has_old=1 has_new=0" in r_dry.stdout,
            "dry-run reports legacy present and exits 0")
        chk("com.dijun.control" in state_file.read_text() and
            "org.paeoniaos.device.services" not in state_file.read_text(),
            "dry-run leaves BMS state untouched")

        # 2. Fail-Closed when HAP is missing: MUST NOT uninstall legacy com.dijun.control!
        r_miss = subprocess.run(
            ["sh", str(SCRIPT_PATH), "--apply", "--bm", str(mock_bm), "--hap", str(t / "missing.hap")],
            env=env, capture_output=True, text=True, check=False,
        )
        chk(r_miss.returncode != 0 and "BMS_REGISTER_FAIL reason=hap_missing" in r_miss.stdout,
            "missing HAP fails closed before touching legacy bundle")
        chk("com.dijun.control" in state_file.read_text(),
            "legacy com.dijun.control preserved when target HAP is missing")

        # 3. P1-05 negative: bm dump -a failure MUST fail closed across all modes without touching legacy
        env_dump_fail = dict(env)
        env_dump_fail["MOCK_BM_FAIL_DUMP"] = "pre"
        for mode_arg in ("--dry-run", "--verify-only", "--apply"):
            r_df = subprocess.run(
                ["sh", str(SCRIPT_PATH), mode_arg, "--bm", str(mock_bm), "--hap", str(hap_file)],
                env=env_dump_fail, capture_output=True, text=True, check=False,
            )
            chk(r_df.returncode != 0 and "BMS_REGISTER_FAIL reason=bm_dump_failed stage=pre" in r_df.stdout,
                f"P1-05 {mode_arg} fails closed on pre bm dump -a error")
        chk("com.dijun.control" in state_file.read_text(),
            "P1-05 legacy com.dijun.control preserved when bm dump -a fails")

        # 4. P1-05 negative: bm install failure after legacy uninstall prints recovery hint & sentinel
        env_inst_fail = dict(env)
        env_inst_fail["MOCK_BM_FAIL_INSTALL"] = "1"
        r_if = subprocess.run(
            ["sh", str(SCRIPT_PATH), "--apply", "--bm", str(mock_bm), "--hap", str(hap_file)],
            env=env_inst_fail, capture_output=True, text=True, check=False,
        )
        chk(r_if.returncode != 0 and
            "BMS_REGISTER_FAIL reason=bm_install_failed legacy_uninstalled=1" in r_if.stdout and
            "RECOVERY HINT" in r_if.stderr and
            str(hap_file) in r_if.stderr,
            "P1-05 install failure after legacy uninstall reports legacy_uninstalled=1 & recovery hint")

        # 5. P1-05 negative: post-verify bm dump -a failure fails closed with stage=post
        state_file.write_text("com.ohos.systemui\ncom.dijun.control\n", encoding="utf-8")
        if dump_cnt_file.exists():
            dump_cnt_file.unlink()
        env_post_fail = dict(env)
        env_post_fail["MOCK_BM_FAIL_DUMP"] = "post"
        r_pf = subprocess.run(
            ["sh", str(SCRIPT_PATH), "--apply", "--bm", str(mock_bm), "--hap", str(hap_file)],
            env=env_post_fail, capture_output=True, text=True, check=False,
        )
        chk(r_pf.returncode != 0 and "BMS_REGISTER_FAIL reason=bm_dump_failed stage=post" in r_pf.stdout,
            "P1-05 post-verify bm dump -a failure fails closed with stage=post")

        # 6. --apply cleanly removes com.dijun.control and registers org.paeoniaos.device.services
        state_file.write_text("com.ohos.systemui\ncom.dijun.control\n", encoding="utf-8")
        r_app = subprocess.run(
            ["sh", str(SCRIPT_PATH), "--apply", "--bm", str(mock_bm), "--hap", str(hap_file)],
            env=env, capture_output=True, text=True, check=False,
        )
        chk(r_app.returncode == 0 and "BMS_REGISTER_OK bundle=org.paeoniaos.device.services legacy_cleared=1" in r_app.stdout,
            "apply migrates com.dijun.control -> org.paeoniaos.device.services cleanly")
        st_after = state_file.read_text()
        chk("com.dijun.control" not in st_after and "org.paeoniaos.device.services" in st_after,
            "post-apply state contains only org.paeoniaos.device.services")

        # 7. --verify-only passes and idempotent second --apply passes
        r_ver = subprocess.run(
            ["sh", str(SCRIPT_PATH), "--verify-only", "--bm", str(mock_bm), "--hap", str(hap_file)],
            env=env, capture_output=True, text=True, check=False,
        )
        chk(r_ver.returncode == 0 and "BMS_REGISTER_VERIFY_OK" in r_ver.stdout,
            "verify-only confirms migrated state")
        r_idem = subprocess.run(
            ["sh", str(SCRIPT_PATH), "--apply", "--bm", str(mock_bm), "--hap", str(hap_file)],
            env=env, capture_output=True, text=True, check=False,
        )
        chk(r_idem.returncode == 0 and "BMS_REGISTER_OK" in r_idem.stdout,
            "idempotent re-apply succeeds cleanly")

    print(f"TEST_R4P10_BMS_REGISTER_SCRIPT pass={passed} fail={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
