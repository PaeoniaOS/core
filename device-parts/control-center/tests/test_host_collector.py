#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive host-collector test suite for PaeoniaOS (dijun):
  1. 22-category sanitizer positive redaction + zero raw leaks + diagnostic preservation
  2. Hard denylist (*location_keys*, *secret*, *keystore*, *.key, *.pem, symlinks, binary, privacy dirs)
  3. b000031 diagnostic file collection + top-level SUMMARY.txt + pack-archive (.tar.gz & .zip)
  4. Strict Windows .bat byte gate (100% 7-bit ASCII, CRLF, no BOM, no chcp 65001, no ^( in set /p)
  5. bash -n collect_dijun_logs.sh + repo hygiene (zero U+00B7/U+30FB, zero legacy brand, zero private URLs)
"""
from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True

CTRL_ROOT = Path(__file__).resolve().parent.parent
HOST_DIR = CTRL_ROOT / "host-collector"
sys.path.insert(0, str(HOST_DIR))
import sanitize_dijun_logs as san  # noqa: E402

LEGACY_BRAND = "Uni" + "OHOS"
PRIVATE_ORG = "KiLiminal" + "-Lab"

PASS = 0
FAIL = 0


def check(cond: bool, msg: str) -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print(f"[FAIL] {msg}", file=sys.stderr)


def test_22_categories_and_preservation() -> None:
    pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
    pem_ftr = "-----END RSA " + "PRIVATE KEY-----"
    sample = "\n".join([
        "2026-12-21 15:22:06.123 I/Radio: imei1=861234567890123 bare=865432109876549",
        "2026-12-21 15:22:06.124 I/SIM: imsi=460001234567890 iccid=89860012345678901234",
        "2026-12-21 15:22:06.125 I/Sys: ro.boot.serialno=DIJUN25042SN9988 sn=25042PN24C778899",
        "2026-12-21 15:22:06.126 I/ID: udid=A1B2C3D4E5F60718293A4B5C6D7E8F9011223344556677889900AABBCCDDEEFF",
        "2026-12-21 15:22:06.127 I/Call: phone=+86-13812345678 contact alice.tester+os@example.org",
        '2026-12-21 15:22:06.128 I/Wifi: ssid="MyHome_6G_Secret" bssid=aa:bb:cc:dd:ee:11 psk="SuperWifiPass2026!"',
        '2026-12-21 15:22:06.129 I/Auth: password=Hunter2Secret! {"passwd": "JsonPass99"} pin_code=884812',
        "2026-12-21 15:22:06.130 I/Net: peer_mac=aa:bb:cc:dd:ee:34 src=183.240.12.34 ipv6=240e:3b4:1234:5678::abcd",
        "2026-12-21 15:22:06.131 I/GPS: lat=39.908722 lon=116.397499",
        "2026-12-21 15:22:06.132 I/HTTP: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.SigSecretToken9988",
        "2026-12-21 15:22:06.133 I/Geo: amap_key=AMAP_SECRET_KEY_112233 baidu_ak=BAIDU_AK_445566 tencent_key=TENCENT_KEY_778899 location_key=LOC_KEY_990011",
        "2026-12-21 15:22:06.134 I/HTTP: Cookie: session_id=supersecretcookie123; theme=dark",
        "2026-12-21 15:22:06.135 I/HTTP: Set-Cookie: auth_sid=anothersecretcookie; HttpOnly",
        "2026-12-21 15:22:06.136 I/Fact: ro.boot.sno=SNO9876543210ABC cta_code=02-C999-250421",
        "2026-12-21 15:22:06.137 I/FP: fp_uid=FP_UID_9988776655 goodix_uid=GDX_UID_443322",
        "2026-12-21 15:22:06.138 I/Cam: sensor_fuse_id=0123456789abcdef0123 file=OVX9100_EEPROM.backup_00112233445566778899aabb",
        pem_hdr,
        "MIIEpAIBAAKCAQEASECRETKEYMATERIAL1234567890ABCDEF",
        pem_ftr,
        "2026-12-21 15:22:06.140 I/Safe: const.dijun.build.version=dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031",
        "2026-12-21 15:22:06.141 I/Safe: HarmonyOS 7.0.0.130 OS4.0.5.0 lan=192.168.1.10 lo=127.0.0.1 lo6=::1 zero_mac=00:00:00:00:00:00",
    ]) + "\n"

    out, stats = san.sanitize_text(sample)
    must_be_gone = [
        "861234567890123", "865432109876549", "460001234567890", "89860012345678901234",
        "DIJUN25042SN9988", "25042PN24C778899",
        "A1B2C3D4E5F60718293A4B5C6D7E8F9011223344556677889900AABBCCDDEEFF",
        "13812345678", "alice.tester+os@example.org",
        "MyHome_6G_Secret", "aa:bb:cc:dd:ee:11", "SuperWifiPass2026!",
        "Hunter2Secret!", "JsonPass99", "884812",
        "aa:bb:cc:dd:ee:34", "183.240.12.34", "240e:3b4:1234:5678::abcd",
        "39.908722", "116.397499",
        "SigSecretToken9988", "AMAP_SECRET_KEY_112233", "BAIDU_AK_445566",
        "TENCENT_KEY_778899", "LOC_KEY_990011",
        "supersecretcookie123", "anothersecretcookie",
        "SNO9876543210ABC", "02-C999-250421",
        "FP_UID_9988776655", "GDX_UID_443322",
        "0123456789abcdef0123", "00112233445566778899aabb",
        "SECRETKEYMATERIAL1234567890ABCDEF",
    ]
    for tok in must_be_gone:
        check(tok not in out, f"raw secret removed: {tok}")

    check(len(san.CATEGORY_KEYS) == 22, f"expected 22 categories, got {len(san.CATEGORY_KEYS)}")
    for k in san.CATEGORY_KEYS:
        check(stats.get(k, 0) >= 1, f"category {k} triggered >= 1 (got {stats.get(k, 0)})")

    must_stay = [
        "const.dijun.build.version=dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031",
        "HarmonyOS 7.0.0.130",
        "OS4.0.5.0",
        "192.168.1.10",
        "127.0.0.1",
        "::1",
        "00:00:00:00:00:00",
    ]
    for tok in must_stay:
        check(tok in out, f"diagnostic token preserved: {tok}")

    # Pass 2 == 0 strict idempotency + P0-1..P0-4 adversarial parity tests
    out_p2, st_p2 = san.sanitize_text(out)
    check(san.stats_total(st_p2) == 0 and out_p2 == out, "Pass 2 == 0 strict idempotency on full 22-cat sample")

    adv = (
        "password=[REDACTED:A][REDACTED:B]real_py_bypass\n"
        "Set-Cookie: a[0]; sid=real_py_cookie1\n"
        "Cookie: [REDACTED:A]; sid=real_py_cookie2\n"
        "Set-Cookie: \"s=1\"; auth=real_py_cookie3\n"
        "password=\"unclosed_py_secret\n"
        "NEXT_PY_LINE_OK\n"
        "api_key=\x00PY_NUL_API_SECRET\n"
        "Set-Cookie: a\x00sid=PY_NUL_COOKIE_SECRET\n"
        "sno=SNO2026000999\x00py_tail_ok\n"
        "-----BEGIN CERTIFICATE----- MIIB -----BEGIN " + "PRIVATE KEY-----\n"
        "PY_DUAL_PEM_SECRET_99\n"
        "-----END " + "PRIVATE KEY-----\n"
        "camFuseId=0123456789abcdef12 cameraFuseId=fedcba9876543210aa moduleFuseId=aabbccddeeff001122\n"
        "pwd=/data/local/tmp PWD=/vendor/bin pwd=RealPyPass99\n"
        "{\"Cookie\": a[0]; sid=PY_JSON_HDR_1}\n"
        "{\"Cookie\": [REDACTED:A]; sid=PY_JSON_HDR_2}\n"
        "{\"Cookie\": py_secret_json_hdr_3}\n"
        "x=\"1\"Set-Cookie: \"s=1\"; auth=PY_ADJ_QUOTE_LEAK\n"
    )
    adv_out, adv_st = san.sanitize_text(adv)
    for leak in ("real_py_bypass", "real_py_cookie1", "real_py_cookie2", "real_py_cookie3",
                 "unclosed_py_secret", "PY_NUL_API_SECRET", "PY_NUL_COOKIE_SECRET",
                 "SNO2026000999", "PY_DUAL_PEM_SECRET_99", "0123456789abcdef12",
                 "fedcba9876543210aa", "aabbccddeeff001122", "RealPyPass99",
                 "PY_JSON_HDR_1", "PY_JSON_HDR_2", "py_secret_json_hdr_3", "PY_ADJ_QUOTE_LEAK"):
        check(leak not in adv_out, f"Python P0 parity leak absent: {leak}")
    check("{\"Cookie\": [REDACTED:COOKIE]}\n" in adv_out, "Python JSON Cookie redacted cleanly without ]]")
    check("\nNEXT_PY_LINE_OK\n" in adv_out, "Python unclosed quote preserves newline")
    check("\x00py_tail_ok\n" in adv_out, "Python trailing NUL tail preserved")
    check("-----BEGIN CERTIFICATE-----" in adv_out, "Python cert prefix preserved before dual PEM")
    check("pwd=/data/local/tmp" in adv_out and "PWD=/vendor/bin" in adv_out, "Python pwd=/... Unix paths preserved")
    adv_p2, adv_st2 = san.sanitize_text(adv_out)
    check(san.stats_total(adv_st2) == 0 and adv_p2 == adv_out, "Python adversarial Pass 2 == 0 strict idempotency")

    # 32 KiB linear-time stress on repeated "Cookie: [REDACTED:"
    stress32 = ("Cookie: [REDACTED:" * 1800) + "\n"
    t0 = time.monotonic()
    _, st32 = san.sanitize_text(stress32)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    check(elapsed_ms < 1000.0 and st32["cookie"] >= 1, f"Python 32KiB stress linear (<1000ms, got {elapsed_ms:.1f}ms)")


def test_denylist_summary_and_packing(tmp_dir: Path) -> None:
    raw_dir = tmp_dir / "raw"
    san_dir = tmp_dir / "san"
    outside = tmp_dir / "outside_secret.txt"
    outside.write_text("OUTSIDE_SYMLINK_SECRET_CANARY\n", encoding="utf-8")

    # Good b000031 diagnostic & system files (aligned with collector output layout)
    good_files = {
        "system/version_info.txt": "const.dijun.build.version=dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031\n",
        "system/uname.txt": "Linux localhost 6.18.67-4k-dijun #1 SMP PREEMPT aarch64\n",
        "system/selinux_enforce.txt": "1\n",
        "data/vendor_display/display_color_runtime.state": "cie2015_active=1\nambient_cct_k=5400\n",
        "data/vendor_audio/audio_vdi_diag.log": "cs35l43_amp=ok spk_gain_db=0.0\n",
        "data/vendor_gnss/sensor_bridge_diag.log": "gnss_sap=ok amap_key=LEAK_AMAP_998877\n",
        "data/sidecar_camera/MiCam_Debug_MiviErrorInfoDump.txt": "mivi_err=0 sensor_fuse_id=ffeeddccbbaa99887766\n",
        "data/faultlogger/cppcrash-render_service-1001-20261221": "Process name: render_service\nimei=861234567890123\n",
        "pstore/console-ramoops-0": "[ 1.23] ramoops sn=25042PN24C112233\n",
        "data/selinux_audit/audit.log": "avc: denied { read } scontext=u:r:test:s0\n",
        "data/selinux_audit_vendor/vendor_avc.log": "avc: denied { open } scontext=u:r:vendor_test:s0\navc: denied { ioctl } scontext=u:r:vendor_test:s0\n",
    }
    for rel, txt in good_files.items():
        fp = raw_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(txt, encoding="utf-8")

    # Forbidden files that MUST NEVER appear in sanitized output or packed archives
    forbidden_files = [
        "gnss/location_keys.json",
        "gnss/location_keys.json.default",
        "gnss/loc_ap_cache.json",
        "gnss/loc_anon_ids.json",
        "gnss/wifi_scan.txt",
        "gnss/cell_info.txt",
        "vendor/loc_ap_cache.json",
        "vendor/my_secret.txt",
        "vendor/app_keystore.conf",
        "vendor/private_key.txt",
        "vendor/cert.pem",
        "vendor/tls.key",
        "data/sidecar_camera/OVX9100_EEPROM.backup_aabbccdd.data",
        "gnss/local_nlp_cache.json",
        "huks/key.log",
        "nvdata/calib.log",
        "DCIM/Camera/photo.txt",
        "el2/private.log",
        "fingerprint/template.log",
        "mitee/pay.log",
    ]
    for rel in forbidden_files:
        fp = raw_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text("FORBIDDEN_SECRET_CANARY_DO_NOT_COLLECT\n", encoding="utf-8")

    # Symlink escape + binary ELF file
    sym = raw_dir / "data/vendor_gnss/escape_link.log"
    sym.symlink_to(outside)
    elf = raw_dir / "data/vendor_display/fake_binary.log"
    elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)

    res = san.process_path(
        raw_dir, san_dir, False,
        san.DEFAULT_MAX_FILE_BYTES, san.DEFAULT_MAX_TOTAL_BYTES,
    )
    check(res["files_processed"] == len(good_files), f"processed exact {len(good_files)} good files (got {res['files_processed']})")
    check(res["forbidden_blocked"] >= len(forbidden_files), f"forbidden blocked >= {len(forbidden_files)} (got {res['forbidden_blocked']})")
    check(res["symlinks_blocked"] >= 1, f"symlinks blocked >= 1 (got {res['symlinks_blocked']})")
    check(res["binary_skipped"] >= 1, f"binary skipped >= 1 (got {res['binary_skipped']})")
    check(res["total_redactions"] >= 4, f"total redactions >= 4 (got {res['total_redactions']})")

    # Verify zero forbidden files or raw secrets in san_dir
    for p in san_dir.rglob("*"):
        if p.is_file():
            body = p.read_text(encoding="utf-8", errors="replace")
            check("FORBIDDEN_SECRET_CANARY_DO_NOT_COLLECT" not in body, f"no forbidden canary in {p.name}")
            check("OUTSIDE_SYMLINK_SECRET_CANARY" not in body, f"no symlink canary in {p.name}")
            check("LEAK_AMAP_998877" not in body, f"no raw amap_key in {p.name}")
            check("ffeeddccbbaa99887766" not in body, f"no raw cam_fuse_id in {p.name}")
            check("861234567890123" not in body, f"no raw imei in {p.name}")

    # Write SANITIZE-SUMMARY.txt & top-level SUMMARY.txt via CLI helper & pack-archive
    (san_dir / "SANITIZE-SUMMARY.txt").write_text(san.format_sanitize_summary(res["stats"]), encoding="utf-8")
    ov_txt = san.build_overview_summary_txt(
        san_dir, "normal", "hdc", res["stats"],
        res["files_skipped"], res["forbidden_blocked"], res["symlinks_blocked"],
    )
    (san_dir / "SUMMARY.txt").write_text(ov_txt, encoding="utf-8")
    check("dijun-hmos7.0.0.130sp10-alpha.1-20261221-b000031" in ov_txt, "SUMMARY.txt has exact Build ID")
    check("6.18.67-4k-dijun" in ov_txt, "SUMMARY.txt has kernel version")
    check("enforcing" in ov_txt.lower(), "SUMMARY.txt has SELinux enforcing mode")
    check("pstore" in ov_txt.lower() and "faultlogger" in ov_txt.lower(), "SUMMARY.txt has pstore & faultlogger summary")
    check("render_service" in ov_txt, "SUMMARY.txt lists faultlogger process name")
    check("selinux_avc_denied_count=3" in ov_txt, "SUMMARY.txt counts BOTH selinux_audit and selinux_audit_vendor AVCs (1+2=3)")
    check("FORBIDDEN_SECRET_CANARY_DO_NOT_COLLECT" not in ov_txt, "SUMMARY.txt has zero forbidden canary")

    # Pack .tar.gz and .zip via CLI --helper pack-archive
    tgz = tmp_dir / "dijun-logs-test.tar.gz"
    zp = tmp_dir / "dijun-logs-test.zip"
    r1 = subprocess.run(
        [sys.executable, str(HOST_DIR / "sanitize_dijun_logs.py"), "--helper", "pack-archive",
         str(san_dir), str(tgz), "tar.gz", "normal", "hdc"],
        capture_output=True, text=True, check=False,
    )
    check(r1.returncode == 0 and tgz.is_file() and "ARCHIVE_SHA256=" in r1.stdout, f"pack-archive tar.gz ok: {r1.stdout}{r1.stderr}")
    with tarfile.open(tgz, "r:gz") as tf:
        names = tf.getnames()
        check(any(n.endswith("/SUMMARY.txt") for n in names), "tar.gz contains SUMMARY.txt")
        check(any(n.endswith("/SHA256SUMS") for n in names), "tar.gz contains SHA256SUMS")
        check(any(n.endswith("/data/vendor_display/display_color_runtime.state") for n in names),
              "tar.gz contains display_color_runtime.state")
        check(any(n.endswith("/data/sidecar_camera/MiCam_Debug_MiviErrorInfoDump.txt") for n in names),
              "tar.gz contains MiCam_Debug_MiviErrorInfoDump.txt")
        check(not any("location_keys" in n for n in names), "tar.gz excludes location_keys*")

    r2 = subprocess.run(
        [sys.executable, str(HOST_DIR / "sanitize_dijun_logs.py"), "--helper", "pack-archive",
         str(san_dir), str(zp), "zip", "normal", "hdc"],
        capture_output=True, text=True, check=False,
    )
    check(r2.returncode == 0 and zp.is_file() and "ARCHIVE_SHA256=" in r2.stdout, f"pack-archive zip ok: {r2.stdout}{r2.stderr}")
    with zipfile.ZipFile(zp, "r") as zf:
        znames = zf.namelist()
        check(any(n.endswith("/SUMMARY.txt") for n in znames), "zip contains SUMMARY.txt")
        check(not any("location_keys" in n for n in znames), "zip excludes location_keys*")

    # B-P1-3: _safe_extract_tgz security bounds (malformed "."/"..", corrupt .gz, decompression cap)
    bad_tar = tmp_dir / "malformed_dot_and_dotdot.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        for nm, payload in ((".", b"dot_entry"), ("dijun_fault_bundle/.", b"dot2"),
                            ("../escape_target.txt", b"ESCAPE"), ("safe_dir/ok.txt", b"SAFE_OK")):
            ti = tarfile.TarInfo(nm)
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
    ext_dst = tmp_dir / "ext_dst"
    rc_ext = san._safe_extract_tgz(bad_tar, ext_dst)
    check(rc_ext == 0, f"B-P1-3 malformed '.'/'..' tar does not crash (rc={rc_ext})")
    check((ext_dst / "safe_dir/ok.txt").is_file() and not (tmp_dir / "escape_target.txt").exists(),
          "B-P1-3 extracts only safe member and blocks traversal")

    corrupt_gz = tmp_dir / "corrupt.tar.gz"
    corrupt_gz.write_bytes(b"\x1f\x8b\x08\x00CORRUPT_ARCHIVE_BYTES")
    check(san._safe_extract_tgz(corrupt_gz, tmp_dir / "ext_corrupt") != 0,
          "B-P1-3 corrupt .tar.gz fails closed with non-zero rc")

    bomb_tar = tmp_dir / "bomb.tar.gz"
    with tarfile.open(bomb_tar, "w:gz") as tf:
        big_p = b"A" * 4096
        ti = tarfile.TarInfo("big.txt")
        ti.size = len(big_p)
        tf.addfile(ti, io.BytesIO(big_p))
    ext_bomb = tmp_dir / "ext_bomb"
    rc_bomb = san._safe_extract_tgz(bomb_tar, ext_bomb, max_file_bytes=1024, max_total_bytes=2048)
    check(rc_bomb == 5 and not (ext_bomb / "big.txt").exists(),
          f"B-P1-3 extraction byte cap rejects oversized member cleanly (rc={rc_bomb})")


def test_bat_sh_and_hygiene_gates() -> None:
    bat_path = HOST_DIR / "collect_dijun_logs.bat"
    sh_path = HOST_DIR / "collect_dijun_logs.sh"
    raw_bat = bat_path.read_bytes()

    # Strict Windows .bat byte gate
    check(not raw_bat.startswith(b"\xef\xbb\xbf"), ".bat has NO UTF-8 BOM")
    non_ascii = [i for i, b in enumerate(raw_bat) if b > 0x7F]
    check(len(non_ascii) == 0, f".bat is 100% pure 7-bit ASCII (non-ascii count={len(non_ascii)})")
    bare_lf = [i for i, b in enumerate(raw_bat) if b == 0x0A and (i == 0 or raw_bat[i - 1] != 0x0D)]
    check(len(bare_lf) == 0, f".bat has strict CRLF endings (bare LF count={len(bare_lf)})")
    bat_txt = raw_bat.decode("ascii")
    check("chcp 65001" not in bat_txt.lower(), ".bat has zero chcp 65001")
    for ln in bat_txt.splitlines():
        if re.search(r"(?i)\bset\s+/p\b", ln):
            m = re.search(r'"([^"]*)"', ln)
            if m:
                check("^(" not in m.group(1), f".bat set /p quote has no ^(: {ln}")
    for req_tok in ("PaeoniaOS", "const.dijun.build.version", "display_color_runtime.state",
                    "audio_vdi_diag.log", "sensor_bridge_diag.log", "MiCam_Debug_MiviErrorInfoDump.txt"):
        check(req_tok in bat_txt, f".bat references {req_tok}")

    # Verify .gitattributes rule preserves exact CRLF bytes in Git object store & matches public gate
    repo_root = HOST_DIR.parent.parent.parent
    ga_path = repo_root / ".gitattributes"
    check(ga_path.is_file(), ".gitattributes exists at repo root")
    ga_txt = ga_path.read_text(encoding="utf-8")
    check(
        bool(re.search(r"^\*\.bat\s+.*(?:-text|binary)", ga_txt, re.M)),
        ".gitattributes matches public gate (*.bat -text)",
    )
    bat_rel = bat_path.relative_to(repo_root).as_posix()
    r_attr = subprocess.run(
        ["git", "-C", str(repo_root), "check-attr", "text", "eol", "--", bat_rel],
        capture_output=True, text=True, check=False,
    )
    check(r_attr.returncode == 0, f"git check-attr succeeded for {bat_rel}")
    check("text: unset" in r_attr.stdout, f"git check-attr marks {bat_rel} text: unset")
    check("eol: unspecified" in r_attr.stdout, f"git check-attr marks {bat_rel} eol: unspecified")

    # bash -n on collect_dijun_logs.sh
    r_sh = subprocess.run(["bash", "-n", str(sh_path)], capture_output=True, text=True, check=False)
    check(r_sh.returncode == 0, f"bash -n collect_dijun_logs.sh passes: {r_sh.stderr}")
    sh_txt = sh_path.read_text(encoding="utf-8")
    for req_tok in ("PaeoniaOS", "const.dijun.build.version", "display_color_runtime.state",
                    "audio_vdi_diag.log", "sensor_bridge_diag.log", "MiCam_Debug_MiviErrorInfoDump.txt"):
        check(req_tok in sh_txt, f".sh references {req_tok}")

    # Repo hygiene across ALL files in host-collector/
    for fp in sorted(HOST_DIR.iterdir()):
        if not fp.is_file():
            continue
        txt = fp.read_text(encoding="utf-8")
        check("\u00B7" not in txt, f"zero U+00B7 in {fp.name}")
        check("\u30FB" not in txt, f"zero U+30FB in {fp.name}")
        check(LEGACY_BRAND.lower() not in txt.lower(), f"zero legacy brand in {fp.name}")
        check(PRIVATE_ORG.lower() not in txt.lower(), f"zero private org in {fp.name}")
        check(("github" + ".com/") not in txt.lower(), f"zero hardcoded repo URL in {fp.name}")


def main() -> int:
    nvme_base = Path.home() / ".cache/paeonia-tmp/feedback-log-track1"
    nvme_base.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="host_col_test_", dir=str(nvme_base)))
    try:
        test_22_categories_and_preservation()
        test_denylist_summary_and_packing(tmp_dir)
        test_bat_sh_and_hygiene_gates()
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print(f"HOST_COLLECTOR_SUITE PASS={PASS} FAIL={FAIL}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
