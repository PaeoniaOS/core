#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Offline single-partition pre-flash self-check for vendor_boot_b_loop0_candidate.img.
# Strictly read-only & offline: NEVER invokes fastboot, adb, hdc, or modifies any file.

set -euo pipefail

EXPECTED_ROLLBACK_SHA256="836c1a75c65a88f6ec421e425b8c2794b5ff27519dc30bdd0b3ce884b5bea45e"
EXPECTED_SIZE=100663296

CAND=""
ROLLBACK=""
EXPECTED_CAND_SHA256=""

usage() {
    cat <<'EOF'
Usage: preflash_check_vendor_boot_loop0.sh --candidate <img_path> [--expected-sha256 <hex>] [--rollback <r110_v3.img>]

Pure offline pre-flash integrity gate for dijun vendor_boot_b_loop0_candidate.img.
Does NOT run fastboot/adb/hdc and does NOT touch any connected device.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --candidate) CAND="${2:-}"; shift 2 ;;
        --expected-sha256) EXPECTED_CAND_SHA256="${2:-}"; shift 2 ;;
        --rollback) ROLLBACK="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [ -z "$CAND" ] || [ ! -f "$CAND" ]; then
    echo "FAIL: candidate image not found: $CAND" >&2
    exit 1
fi

ACTUAL_SIZE="$(stat -c '%s' "$CAND")"
if [ "$ACTUAL_SIZE" -ne "$EXPECTED_SIZE" ]; then
    echo "FAIL: candidate size=$ACTUAL_SIZE != expected $EXPECTED_SIZE" >&2
    exit 1
fi

ACTUAL_SHA="$(sha256sum "$CAND" | awk '{print $1}')"
if [ -n "$EXPECTED_CAND_SHA256" ] && [ "$ACTUAL_SHA" != "$EXPECTED_CAND_SHA256" ]; then
    echo "FAIL: candidate SHA-256=$ACTUAL_SHA != expected $EXPECTED_CAND_SHA256" >&2
    exit 1
fi

python3 - "$CAND" "$ROLLBACK" "$EXPECTED_ROLLBACK_SHA256" "$EXPECTED_SIZE" <<'PY'
import hashlib, struct, sys
from pathlib import Path

def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)

cand = Path(sys.argv[1])
rollback_arg = sys.argv[2]
exp_rb_sha = sys.argv[3]
exp_size = int(sys.argv[4])

raw = cand.read_bytes()
if len(raw) != exp_size:
    fail(f"candidate size={len(raw)} != expected {exp_size}")
if raw[0:8] != b"VNDRBOOT":
    fail(f"bad magic: {raw[0:8]!r}")
hdr_ver, page_sz, _, _, ramdisk_sz = struct.unpack_from("<IIIII", raw, 8)
try:
    cmdline = raw[28:28 + 2048].split(b"\x00", 1)[0].decode("ascii")
except UnicodeDecodeError as exc:
    fail(f"non-ASCII cmdline: {exc}")
hdr_sz, dtb_sz = struct.unpack_from("<II", raw, 2096)
tbl_sz, _, _, bc_sz = struct.unpack_from("<IIII", raw, 2112)

if hdr_ver != 4:
    fail(f"header_version={hdr_ver} != 4")
if hdr_sz != 2128:
    fail(f"header_size={hdr_sz} != 2128")
if page_sz != 4096:
    fail(f"page_size={page_sz} != 4096")

tokens = cmdline.split()
loop_tokens = [t for t in tokens if t.startswith("loop.max_part=")]
if "loop.max_part=0" not in tokens or loop_tokens != ["loop.max_part=0"]:
    fail(f"unexpected loop.max_part tokens in cmdline: {loop_tokens!r}")
if "loop.max_part=7" in cmdline:
    fail("stale loop.max_part=7 still present")

def align_up(v: int, p: int) -> int:
    return ((v + p - 1) // p) * p

end = (
    align_up(hdr_sz, page_sz)
    + align_up(ramdisk_sz, page_sz)
    + align_up(dtb_sz, page_sz)
    + align_up(tbl_sz, page_sz)
    + align_up(bc_sz, page_sz)
)
if end > len(raw):
    fail(f"parsed payload end {end} exceeds image size {len(raw)}")
if any(b != 0 for b in raw[end:]):
    fail("non-zero bytes found in tail padding")
if raw[-64:-60] == b"AVBf":
    fail("unexpected AVB footer")

if rollback_arg:
    rb = Path(rollback_arg)
    if not rb.is_file():
        fail(f"rollback image missing: {rb}")
    rb_bytes = rb.read_bytes()
    rb_sha = hashlib.sha256(rb_bytes).hexdigest()
    if rb_sha != exp_rb_sha:
        fail(f"rollback SHA mismatch: {rb_sha} != {exp_rb_sha}")
    if len(rb_bytes) != len(raw):
        fail(f"rollback size mismatch: {len(rb_bytes)} != {len(raw)}")
    diffs = [(i, rb_bytes[i], raw[i]) for i in range(len(raw)) if rb_bytes[i] != raw[i]]
    if not (len(diffs) == 1 and diffs[0][1] == ord("7") and diffs[0][2] == ord("0")):
        fail(f"unexpected delta vs rollback: count={len(diffs)} sample={diffs[:5]!r}")
    if not (28 <= diffs[0][0] < 28 + 2048):
        fail(f"diff offset 0x{diffs[0][0]:08x} outside vendor_cmdline header field [28, {28 + 2048})")
    print(f"ROLLBACK_DIFF_VERIFY=PASS (exact 1 byte at offset 0x{diffs[0][0]:08x}: '7' -> '0')")

print("HEADER_V4_VERIFY=PASS")
print("CMDLINE_LOOP_MAX_PART=0")
print("TAIL_ZERO_NO_AVB=PASS")
PY

echo "CANDIDATE_SHA256=$ACTUAL_SHA"
echo "CANDIDATE_SIZE=$ACTUAL_SIZE"
echo "ROLLBACK_ANCHOR_SHA256=$EXPECTED_ROLLBACK_SHA256"
echo "PREFLASH_SELF_CHECK=PASS"
cat <<'EOF'

Authorized future single-partition flash procedure (manual, after acquiring dijun-device lock):
  1. Double sentinel alignment:
       fastboot getvar product   # must return dijun
       fastboot getvar product   # must return dijun
  2. Single-partition flash (NOT after super, never touch _a or L2 chain):
       fastboot flash vendor_boot_b vendor_boot_b_loop0_candidate.img
       fastboot reboot
  3. Post-boot verification:
       cat /proc/cmdline | grep -o 'loop.max_part=[0-9]*'   # expect loop.max_part=0
       cat /sys/module/loop/parameters/max_part             # expect 0
  4. Instant rollback if needed:
       fastboot getvar product && fastboot getvar product
       fastboot flash vendor_boot_b vendor_boot_b_r110_v3.img
       fastboot reboot
EOF
