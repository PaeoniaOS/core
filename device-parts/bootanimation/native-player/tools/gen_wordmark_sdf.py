#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Rebuild src/paeonia_assets_data.h wordmark SDF atlas from any local SIL OFL 1.1 font.

Preserves pure-geometry 3-channel peony SDF (k_paeonia_peony_sdf_lz4) verbatim from
--base-header and recomputes tight BoundsPen 4x2 R8 SDF cells for "PaeoniaOS"
(un-delta'd raw LZ4 block compatible with paeonia_lz4_decompress_safe()).
"""
from __future__ import annotations

import argparse
import hashlib
import math
import re
from pathlib import Path

import numpy as np
from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont

PINNED_NOTO_MEDIUM_SHA256 = "635d93d1131d791f2576de90b3bb0f7cdf61929906e8420a61b5f7f8e76420bb"
TOKENS_RE = re.compile(r"[MmLlHhVvCcQqZz]|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")
WORD = "PaeoniaOS"
GLYPH_ORDER = list("PaeoniOS")
CELL_W, CELL_H, GUTTER = 144, 160, 2
COLS, ROWS = 4, 2
SPREAD_UPM, PAD_UPM = 280.0, 128.0
LOCK_MID_X = 763.600
BASE_TY = 286.500
# Screen-space ink targets matching Recovery R-B1 1440x3200 lockup ([487.4, 1242.6])
PAEONIA_SCREEN_OFF_X = 40.0
PAEONIA_S_LOCK = 0.78000
PAEONIA_TX_LOCK = 82.892
TARGET_SCR_X0 = 487.400
TARGET_SCR_X1 = 1242.600
TARGET_LOCK_X0 = (TARGET_SCR_X0 - (PAEONIA_SCREEN_OFF_X + PAEONIA_TX_LOCK)) / PAEONIA_S_LOCK
TARGET_LOCK_X1 = (TARGET_SCR_X1 - (PAEONIA_SCREEN_OFF_X + PAEONIA_TX_LOCK)) / PAEONIA_S_LOCK


def _parse_cubics(d: str):
    if not d:
        return []
    toks = TOKENS_RE.findall(d)
    subs, cur_sub = [], []
    i, cmd, cx, cy, sx, sy = 0, "", 0.0, 0.0, 0.0, 0.0
    while i < len(toks):
        if len(toks[i]) == 1 and toks[i].isalpha():
            cmd = toks[i]; i += 1
        if cmd in ("M", "m"):
            if cur_sub:
                subs.append(cur_sub); cur_sub = []
            x, y = float(toks[i]), float(toks[i + 1]); i += 2
            if cmd == "m": x += cx; y += cy
            cx = sx = x; cy = sy = y
            cmd = "L" if cmd == "M" else "l"
        elif cmd in ("L", "l"):
            x, y = float(toks[i]), float(toks[i + 1]); i += 2
            if cmd == "l": x += cx; y += cy
            cur_sub.append((cx, cy, cx + (x - cx) / 3.0, cy + (y - cy) / 3.0, cx + 2 * (x - cx) / 3.0, cy + 2 * (y - cy) / 3.0, x, y))
            cx, cy = x, y
        elif cmd in ("H", "h"):
            x = float(toks[i]); i += 1
            if cmd == "h": x += cx
            cur_sub.append((cx, cy, cx + (x - cx) / 3.0, cy, cx + 2 * (x - cx) / 3.0, cy, x, cy))
            cx = x
        elif cmd in ("V", "v"):
            y = float(toks[i]); i += 1
            if cmd == "v": y += cy
            cur_sub.append((cx, cy, cx, cy + (y - cy) / 3.0, cx, cy + 2 * (y - cy) / 3.0, cx, y))
            cy = y
        elif cmd in ("C", "c"):
            x1, y1, x2, y2, x3, y3 = map(float, toks[i:i + 6]); i += 6
            if cmd == "c": x1 += cx; y1 += cy; x2 += cx; y2 += cy; x3 += cx; y3 += cy
            cur_sub.append((cx, cy, x1, y1, x2, y2, x3, y3))
            cx, cy = x3, y3
        elif cmd in ("Q", "q"):
            qx, qy, x, y = map(float, toks[i:i + 4]); i += 4
            if cmd == "q": qx += cx; qy += cy; x += cx; y += cy
            cur_sub.append((cx, cy, cx + (2.0 / 3.0) * (qx - cx), cy + (2.0 / 3.0) * (qy - cy), x + (2.0 / 3.0) * (qx - x), y + (2.0 / 3.0) * (qy - y), x, y))
            cx, cy = x, y
        elif cmd in ("Z", "z"):
            if math.hypot(cx - sx, cy - sy) > 1e-4:
                cur_sub.append((cx, cy, cx + (sx - cx) / 3.0, cy + (sy - cy) / 3.0, cx + 2 * (sx - cx) / 3.0, cy + 2 * (sy - cy) / 3.0, sx, sy))
            cx, cy = sx, sy
            if cur_sub:
                subs.append(cur_sub); cur_sub = []
            cmd = ""
    if cur_sub:
        if math.hypot(cx - sx, cy - sy) > 1e-4:
            cur_sub.append((cx, cy, cx + (sx - cx) / 3.0, cy + (sy - cy) / 3.0, cx + 2 * (sx - cx) / 3.0, cy + 2 * (sy - cy) / 3.0, sx, sy))
        subs.append(cur_sub)
    return subs


def _flatten(x0, y0, x1, y1, x2, y2, x3, y3, tol2, out, depth=0):
    dx, dy = x3 - x0, y3 - y0
    l2 = dx * dx + dy * dy
    max_d2 = max((x1 - x0) ** 2 + (y1 - y0) ** 2, (x2 - x0) ** 2 + (y2 - y0) ** 2) if l2 < 1e-10 else max(((x1 - x0) * dy - (y1 - y0) * dx) ** 2, ((x2 - x0) * dy - (y2 - y0) * dx) ** 2) / l2
    if max_d2 <= tol2 or depth >= 10:
        if l2 > 1e-10:
            out.append((x0, y0, x3, y3))
        return
    m01x, m01y = 0.5 * (x0 + x1), 0.5 * (y0 + y1)
    m12x, m12y = 0.5 * (x1 + x2), 0.5 * (y1 + y2)
    m23x, m23y = 0.5 * (x2 + x3), 0.5 * (y2 + y3)
    m012x, m012y = 0.5 * (m01x + m12x), 0.5 * (m01y + m12y)
    m123x, m123y = 0.5 * (m12x + m23x), 0.5 * (m12y + m23y)
    mx, my = 0.5 * (m012x + m123x), 0.5 * (m012y + m123y)
    _flatten(x0, y0, m01x, m01y, m012x, m012y, mx, my, tol2, out, depth + 1)
    _flatten(mx, my, m123x, m123y, m23x, m23y, x3, y3, tol2, out, depth + 1)


def _exact_sdf(subs, x0, y0, x1, y1, w, h, spread):
    segs = []
    for sub in subs:
        for cub in sub:
            _flatten(*cub, 0.25, segs)
    if not segs:
        return np.zeros((h, w), dtype=np.uint8)
    s = np.asarray(segs, dtype=np.float64)
    xs = x0 + (np.arange(w, dtype=np.float64) + 0.5) * ((x1 - x0) / w)
    ys = y0 + (np.arange(h, dtype=np.float64) + 0.5) * ((y1 - y0) / h)
    ax, ay, bx, by = s[:, 0], s[:, 1], s[:, 2], s[:, 3]
    abx, aby = bx - ax, by - ay
    inv_l2 = 1.0 / np.maximum(abx * abx + aby * aby, 1e-18)
    out = np.empty((h, w), dtype=np.uint8)
    for r in range(h):
        py = ys[r]
        px = xs[:, None]
        pax, pay = px - ax[None, :], py - ay[None, :]
        t = np.clip((pax * abx[None, :] + pay * aby[None, :]) * inv_l2[None, :], 0.0, 1.0)
        dist = np.sqrt(np.min((pax - t * abx[None, :]) ** 2 + (pay - t * aby[None, :]) ** 2, axis=1))
        up = (ay <= py) & (by > py)
        dn = (ay > py) & (by <= py)
        m = up | dn
        if np.any(m):
            md = np.where(up[m], 1, -1)
            xi = ax[m] + (py - ay[m]) * (abx[m] / (by[m] - ay[m]))
            ins = np.sum((xi[None, :] > px) * md[None, :], axis=1) != 0
        else:
            ins = np.zeros(w, dtype=bool)
        sd = np.where(ins, -dist, dist)
        out[r, :] = np.clip(np.rint((0.5 - sd / (2.0 * spread)) * 255.0), 0.0, 255.0).astype(np.uint8)
    return out


def lz4_compress_block(src: bytes) -> bytes:
    n = len(src)
    if n == 0:
        return b""
    out, anchor, pos, htab, limit = bytearray(), 0, 0, {}, n - 12
    def emit_len(val: int) -> None:
        while val >= 255:
            out.append(255); val -= 255
        out.append(val)
    while pos < limit:
        key = src[pos:pos + 4]
        ref = htab.get(key, -1)
        htab[key] = pos
        if ref >= 0 and (pos - ref) <= 65535 and src[ref:ref + 4] == key:
            ml = 4
            max_ml = (n - 5) - pos
            while ml < max_ml and src[ref + ml] == src[pos + ml]:
                ml += 1
            ll = pos - anchor
            me = ml - 4
            out.append(((15 if ll >= 15 else ll) << 4) | (15 if me >= 15 else me))
            if ll >= 15: emit_len(ll - 15)
            out.extend(src[anchor:pos])
            off = pos - ref
            out.append(off & 0xFF); out.append((off >> 8) & 0xFF)
            if me >= 15: emit_len(me - 15)
            pos += ml; anchor = pos
        else:
            pos += 1
    ll = n - anchor
    out.append((15 if ll >= 15 else ll) << 4)
    if ll >= 15: emit_len(ll - 15)
    out.extend(src[anchor:n])
    return bytes(out)


def _fmt_bytes(data: bytes) -> str:
    return "\n".join("    " + ", ".join(f"0x{b:02x}" for b in data[i:i + 16]) + "," for i in range(0, len(data), 16))


def rebuild_assets_header(base_header: Path, font_path: Path, out_header: Path, credit: str | None = None) -> None:
    base_txt = base_header.read_text(encoding="utf-8")
    m_sz = re.search(r"#define\s+PAEONIA_PEONY_LZ4_BYTES\s+(\d+)u", base_txt)
    m_arr = re.search(r"static const uint8_t k_paeonia_peony_sdf_lz4\[PAEONIA_PEONY_LZ4_BYTES\] = \{.*?\};", base_txt, re.S)
    if not m_sz or not m_arr:
        raise ValueError("Missing pure-geometry k_paeonia_peony_sdf_lz4 block in base paeonia_assets_data.h")
    peony_lz4_bytes = int(m_sz.group(1))
    peony_arr_block = m_arr.group(0)

    font_sha256 = hashlib.sha256(font_path.read_bytes()).hexdigest()
    if not credit:
        if font_sha256 == PINNED_NOTO_MEDIUM_SHA256:
            credit = f"Noto Sans Medium (SIL Open Font License 1.1, sha256:{font_sha256[:16]})"
        else:
            credit = f"{font_path.stem} (custom open-source font, sha256:{font_sha256[:16]})"

    fnt = TTFont(str(font_path))
    upm_scale = 1000.0 / float(fnt["head"].unitsPerEm)
    gs, cmap, hmtx = fnt.getGlyphSet(), fnt.getBestCmap(), fnt["hmtx"]
    atlas_w = COLS * CELL_W + (COLS + 1) * GUTTER
    atlas_h = ROWS * CELL_H + (ROWS + 1) * GUTTER
    atlas = np.zeros((atlas_h, atlas_w), dtype=np.uint8)
    gmap = {}
    for gi, ch in enumerate(GLYPH_ORDER):
        cp = ord(ch)
        if cp not in cmap:
            raise ValueError(f"Font missing required glyph {ch!r} (U+{cp:04X}) for wordmark {WORD!r}")
        gname = cmap[cp]
        bp = BoundsPen(gs); gs[gname].draw(bp)
        if not bp.bounds:
            raise ValueError(f"Font glyph {ch!r} has empty outline bounds")
        bx0, by0, bx1, by1 = [v * upm_scale for v in bp.bounds]
        ux0, uy0, ux1, uy1 = bx0 - PAD_UPM, by0 - PAD_UPM, bx1 + PAD_UPM, by1 + PAD_UPM
        pen = SVGPathPen(gs); gs[gname].draw(pen)
        cubs = [[tuple(c * upm_scale for c in cub) for cub in sub] for sub in _parse_cubics(pen.getCommands())]
        sdf_down = _exact_sdf(cubs, ux0, uy0, ux1, uy1, CELL_W, CELL_H, SPREAD_UPM)[::-1, :]
        col, row = gi % COLS, gi // COLS
        ox, oy = GUTTER + col * (CELL_W + GUTTER), GUTTER + row * (CELL_H + GUTTER)
        atlas[oy:oy + CELL_H, ox:ox + CELL_W] = sdf_down
        gmap[ch] = (bx0, by0, bx1, by1, ux0, -uy1, ux1, -uy0, ox / atlas_w, oy / atlas_h, (ox + CELL_W) / atlas_w, (oy + CELL_H) / atlas_h)

    atlas_raw = atlas.tobytes()
    atlas_lz4 = lz4_compress_block(atlas_raw)

    # Dynamic BoundsPen fit to R-B1 lockup box ([487.4, 1242.6] screen px) with vertical safety clamp
    MAX_LOCK_INK_H = 220.0
    m_x = 0.0
    m_min_x = 1e9
    m_max_x = -1e9
    m_min_y = 1e9
    m_max_y = -1e9
    for ch in WORD:
        bx0, by0, bx1, by1 = gmap[ch][:4]
        m_min_x = min(m_min_x, m_x + bx0)
        m_max_x = max(m_max_x, m_x + bx1)
        m_min_y = min(m_min_y, by0)
        m_max_y = max(m_max_y, by1)
        m_x += float(hmtx[cmap[ord(ch)]][0]) * upm_scale
    fit_scale_x = (TARGET_LOCK_X1 - TARGET_LOCK_X0) / max(m_max_x - m_min_x, 1e-6)
    fit_scale_y = MAX_LOCK_INK_H / max(m_max_y - m_min_y, 1e-6)
    fit_scale = min(fit_scale_x, fit_scale_y)
    fitted_w = (m_max_x - m_min_x) * fit_scale
    target_x0 = TARGET_LOCK_X0 + 0.5 * ((TARGET_LOCK_X1 - TARGET_LOCK_X0) - fitted_w)
    base_tx0 = target_x0 - m_min_x * fit_scale

    wm_lines = []
    cur_x = base_tx0
    scr_min_x = 1e9
    scr_max_x = -1e9
    for ch in WORD:
        bx0, by0, bx1, by1, x0u, y0u, x1u, y1u, u0, v0, u1, v1 = gmap[ch]
        cx = cur_x + 0.5 * (bx0 + bx1) * fit_scale
        cy = BASE_TY - 0.5 * (by0 + by1) * fit_scale
        scr_min_x = min(scr_min_x, PAEONIA_SCREEN_OFF_X + PAEONIA_TX_LOCK + (cur_x + bx0 * fit_scale) * PAEONIA_S_LOCK)
        scr_max_x = max(scr_max_x, PAEONIA_SCREEN_OFF_X + PAEONIA_TX_LOCK + (cur_x + bx1 * fit_scale) * PAEONIA_S_LOCK)
        wm_lines.append(
            f"    {{ '{ch}', {cur_x:.3f}f, {BASE_TY:.3f}f, {fit_scale:.6f}f, {cx:.3f}f, {cy:.3f}f, "
            f"{x0u:.3f}f, {y0u:.3f}f, {x1u:.3f}f, {y1u:.3f}f, {u0:.7f}f, {v0:.7f}f, {u1:.7f}f, {v1:.7f}f }},"
        )
        cur_x += float(hmtx[cmap[ord(ch)]][0]) * upm_scale * fit_scale
    if scr_min_x < TARGET_SCR_X0 - 0.5 or scr_max_x > TARGET_SCR_X1 + 0.5:
        raise ValueError(f"Wordmark bounds out of safe canvas: [{scr_min_x:.3f}, {scr_max_x:.3f}]")

    out_txt = f"""/* SPDX-License-Identifier: Apache-2.0
 * Public export paeonia_assets_data.h - pure-geometry peony SDF + SIL OFL 1.1 wordmark SDF.
 * Wordmark SDF baked reproducibly from {credit} via tools/gen_wordmark_sdf.py.
 * Contains ZERO embedded .ttf/.wav/.mp4/.uobp binaries or non-OFL precomputed glyph tables.
 */
#ifndef PAEONIA_ASSETS_DATA_H
#define PAEONIA_ASSETS_DATA_H

#include <stdint.h>

typedef struct {{
    char  ch;
    float tx;
    float ty;
    float scale;
    float cx;
    float cy;
    float x0_upm;
    float y0_upm;
    float x1_upm;
    float y1_upm;
    float u0;
    float v0;
    float u1;
    float v1;
}} paeonia_sdf_glyph_t;

/* Static 3-channel Paeonia Peony SDF (R=red[0..4], G=pink[5], B=green[6], nonzero analytic) */
#define PAEONIA_PEONY_SDF_W        256u
#define PAEONIA_PEONY_SDF_H        240u
#define PAEONIA_PEONY_SDF_X0       108.000f
#define PAEONIA_PEONY_SDF_Y0       140.000f
#define PAEONIA_PEONY_SDF_X1       914.000f
#define PAEONIA_PEONY_SDF_Y1       884.000f
#define PAEONIA_PEONY_SDF_SPREAD   48.000f
#define PAEONIA_PEONY_SDF_OX       510.5f
#define PAEONIA_PEONY_SDF_OY       510.5f
#define PAEONIA_PEONY_RAW_BYTES    184320u
#define PAEONIA_PEONY_LZ4_BYTES    {peony_lz4_bytes}u

/* Tight BoundsPen OFL R8 SDF Atlas (8 glyphs, 4x2, 2px gutter, nonzero) */
#define PAEONIA_ATLAS_W            {atlas_w}u
#define PAEONIA_ATLAS_H            {atlas_h}u
#define PAEONIA_ATLAS_SPREAD_UPM   {SPREAD_UPM:.3f}f
#define PAEONIA_ATLAS_RAW_BYTES    {len(atlas_raw)}u
#define PAEONIA_ATLAS_LZ4_BYTES    {len(atlas_lz4)}u

#define PAEONIA_WORDMARK_LEN       {len(WORD)}u
#define PAEONIA_LOCK_MID_X         {LOCK_MID_X:.3f}f

static const paeonia_sdf_glyph_t k_paeonia_wordmark[PAEONIA_WORDMARK_LEN] = {{
{chr(10).join(wm_lines)}
}};

{peony_arr_block}

static const uint8_t k_paeonia_atlas_sdf_lz4[PAEONIA_ATLAS_LZ4_BYTES] = {{
{_fmt_bytes(atlas_lz4)}
}};

#endif /* PAEONIA_ASSETS_DATA_H */
"""
    out_header.parent.mkdir(parents=True, exist_ok=True)
    out_header.write_text(out_txt, encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Rebuild paeonia_assets_data.h wordmark SDF atlas from a local OFL font")
    ap.add_argument("--base-header", type=Path, default=Path(__file__).resolve().parents[1] / "src/paeonia_assets_data.h")
    ap.add_argument("--font", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--credit", default=None)
    args = ap.parse_args()
    rebuild_assets_header(args.base_header, args.font, args.out, args.credit)
    print("BOOTANIM_WORDMARK_SDF_GENERATED=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
