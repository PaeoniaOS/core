#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Extract exact Frame 90 from part_15th_120fps.uobp into a deterministic single-frame
UOB1 container (boot_splash.uobp) for composer_vdi cold-boot handoff splash, and verify
bit-for-bit QOI-RGB decode parity on 1440x3200 XRGB8888 canvas.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True


def qoi_rgb_decode(blob: bytes, npx: int) -> bytes:
    index = [[0, 0, 0] for _ in range(64)]
    r = g = b = 0
    p = 0
    run = 0
    in_len = len(blob)
    out = bytearray(npx * 3)
    for i in range(npx):
        if run > 0:
            run -= 1
        elif p < in_len:
            b1 = blob[p]
            p += 1
            if b1 == 0xFE:
                if p + 3 > in_len:
                    raise ValueError("Truncated QOI_OP_RGB")
                r, g, b = blob[p], blob[p + 1], blob[p + 2]
                p += 3
            elif (b1 & 0xC0) == 0x00:
                r, g, b = index[b1]
            elif (b1 & 0xC0) == 0x40:
                r = (r + ((b1 >> 4) & 0x03) - 2) & 0xFF
                g = (g + ((b1 >> 2) & 0x03) - 2) & 0xFF
                b = (b + (b1 & 0x03) - 2) & 0xFF
            elif (b1 & 0xC0) == 0x80:
                if p >= in_len:
                    raise ValueError("Truncated QOI_OP_LUMA")
                b2 = blob[p]
                p += 1
                vg = (b1 & 0x3F) - 32
                r = (r + vg - 8 + ((b2 >> 4) & 0x0F)) & 0xFF
                g = (g + vg) & 0xFF
                b = (b + vg - 8 + (b2 & 0x0F)) & 0xFF
            else:
                run = b1 & 0x3F
            h = (r * 3 + g * 5 + b * 7 + 255 * 11) & 63
            index[h] = [r, g, b]
        else:
            raise ValueError("Unexpected EOF in QOI stream")
        j = i * 3
        out[j] = r
        out[j + 1] = g
        out[j + 2] = b
    return bytes(out)


def extract_single_frame_uobp(src_uobp: Path, frame_idx: int, dst_uobp: Path) -> dict:
    raw = src_uobp.read_bytes()
    if len(raw) < 48 or raw[:4] != b"UOB1":
        raise ValueError(f"Invalid UOB1 header in {src_uobp}")
    cw, ch, fps, flags, nframe, _lstart, _max_tw, _max_th, st_off, _res = struct.unpack_from(
        "<4sHHHHIIHHII", raw, 0
    )[1:]
    if frame_idx < 0 or frame_idx >= nframe:
        raise ValueError(f"frame_idx={frame_idx} out of range 0..{nframe - 1}")
    if st_off != 0:
        raise ValueError("Expected st_off==0 for intro UOB1")

    ep_off = 32 + frame_idx * 16
    dx, dy, w_enc, dh, boff, blen = struct.unpack_from("<HHHHII", raw, ep_off)
    dw = w_enc & 0x7FFF
    sdiv = 2 if (w_enc & 0x8000) else 1
    tw = dw // sdiv
    th = dh // sdiv
    if blen == 0 or tw == 0 or th == 0 or boff + blen > len(raw):
        raise ValueError("Invalid frame entry bounds")

    blob = raw[boff : boff + blen]
    rgb = qoi_rgb_decode(blob, tw * th)
    rgb_sha = hashlib.sha256(rgb).hexdigest()

    # Build deterministic 1-frame UOB1: 32B header + 16B dir entry + exact QOI-RGB blob
    new_boff = 32 + 16
    hdr = struct.pack(
        "<4sHHHHIIHHII",
        b"UOB1",
        cw,
        ch,
        fps,
        0,       # flags: non-looping single frame
        1,       # total_frames = 1
        0,       # loop_start = 0
        tw,      # max_tex_w = exact frame tex_w
        th,      # max_tex_h = exact frame tex_h
        0,       # st_off = 0
        0,       # reserved = 0
    )
    entry = struct.pack("<HHHHII", dx, dy, w_enc, dh, new_boff, blen)
    out_bytes = hdr + entry + blob

    # Round-trip decode check from generated single-frame UOB1
    rt_dx, rt_dy, rt_wenc, rt_dh, rt_boff, rt_blen = struct.unpack_from("<HHHHII", out_bytes, 32)
    assert (rt_dx, rt_dy, rt_wenc, rt_dh, rt_blen) == (dx, dy, w_enc, dh, blen)
    rt_rgb = qoi_rgb_decode(out_bytes[rt_boff : rt_boff + rt_blen], tw * th)
    assert rt_rgb == rgb, "Round-trip QOI-RGB mismatch"

    dst_uobp.parent.mkdir(parents=True, exist_ok=True)
    dst_uobp.write_bytes(out_bytes)
    dst_uobp.chmod(0o644)

    # Compute stats
    nonzero_px = sum(
        1 for i in range(0, len(rgb), 3) if (rgb[i] | rgb[i + 1] | rgb[i + 2]) != 0
    )
    max_ch = max(rgb)
    return {
        "src_uobp": str(src_uobp),
        "src_sha256": hashlib.sha256(raw).hexdigest(),
        "frame_index": frame_idx,
        "canvas": [cw, ch],
        "fps": fps,
        "roi": {"dst_x": dx, "dst_y": dy, "dst_w": dw, "dst_h": dh, "tex_w": tw, "tex_h": th, "sdiv": sdiv},
        "out_uobp": str(dst_uobp),
        "out_bytes": len(out_bytes),
        "out_sha256": hashlib.sha256(out_bytes).hexdigest(),
        "decoded_rgb_bytes": len(rgb),
        "decoded_rgb_sha256": rgb_sha,
        "nonzero_roi_pixels": nonzero_px,
        "max_channel_value": max_ch,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--frame", type=int, default=90)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    info = extract_single_frame_uobp(Path(args.src), args.frame, Path(args.out))
    import json
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
