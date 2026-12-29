#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic, royalty-free 2x/4x supersampled color-calibration gallery generator
for PaeoniaOSDeviceServices (D5 Xiaomi Multi-Panel Color preview card).

Generates 3 deterministic PNG reference assets under:
  app/hap/entry/src/main/resources/rawfile/display_gallery/
    1. portrait_skin.png       (Natural skin-tone & warm/cool lighting reference)
    2. p3_botanical_chart.png  (Wide-gamut peony/foliage & 12-patch color checker)
    3. grayscale_21step.png    (21-step neutral grayscale & shadow/highlight ramp)

Zero timestamps or random entropy -> 100% reproducible R1 == R2 bytes.
"""
from __future__ import annotations

import hashlib
import math
import struct
import sys
import zlib
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter

sys.dont_write_bytecode = True

OUT_W = 768
OUT_H = 420
SS = 2  # 2x supersampling with Lanczos downsample for razor-sharp anti-aliased edges
W = OUT_W * SS
H = OUT_H * SS


def save_deterministic_png(img: Image.Image, dst: Path) -> str:
    """Save RGB/RGBA Pillow image as deterministic PNG (fixed zlib level, zero metadata)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    rgb = img.convert("RGB")
    w, h = rgb.size
    raw_px = rgb.tobytes()
    stride = w * 3
    rows = bytearray()
    for y in range(h):
        rows.append(0)  # filter type None for deterministic minimal scanline
        rows.extend(raw_px[y * stride : (y + 1) * stride])

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(rows), 9)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
    dst.write_bytes(png)
    return hashlib.sha256(png).hexdigest()


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * max(0.0, min(1.0, t))


def lerp_rgb(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(round(c1[0] + (c2[0] - c1[0]) * t)),
        int(round(c1[1] + (c2[1] - c1[1]) * t)),
        int(round(c1[2] + (c2[2] - c1[2]) * t)),
    )


def generate_portrait_skin(dst: Path) -> str:
    """Studio natural skin-tone & daylight/tungsten white-balance comparison chart."""
    im = Image.new("RGBA", (W, H), (22, 28, 38, 255))
    px = im.load()

    # Background: calm cool-sky upper left transitioning to warm golden daylight right
    for y in range(H):
        ty = y / float(H - 1)
        left_c = lerp_rgb((118, 168, 214), (42, 62, 84), ty)
        right_c = lerp_rgb((244, 216, 182), (126, 86, 62), ty)
        for x in range(W):
            tx = x / float(W - 1)
            c = lerp_rgb(left_c, right_c, tx * 0.85 + 0.08)
            px[x, y] = (c[0], c[1], c[2], 255)

    # Soft studio bokeh orbs (warm key light + cool rim fill)
    bokeh = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    bd = ImageDraw.Draw(bokeh)
    orbs = [
        (int(W * 0.16), int(H * 0.24), 190, (255, 240, 218, 72)),
        (int(W * 0.84), int(H * 0.20), 230, (255, 214, 162, 90)),
        (int(W * 0.78), int(H * 0.56), 160, (250, 182, 138, 65)),
        (int(W * 0.24), int(H * 0.62), 150, (148, 206, 238, 60)),
    ]
    for cx, cy, r, col in orbs:
        bd.ellipse((cx - r, cy - r, cx + r, cy + r), fill=col)
    bokeh = bokeh.filter(ImageFilter.GaussianBlur(radius=42))
    im = Image.alpha_composite(im, bokeh)

    # Stylized studio portrait silhouette with realistic multi-tone natural skin shading
    layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    cx, cy = int(W * 0.42), int(H * 0.46)

    # Hair backdrop silhouette
    d.ellipse((cx - 176, cy - 235, cx + 176, cy + 165), fill=(46, 36, 34, 255))
    d.rounded_rectangle((cx - 196, cy - 30, cx + 196, cy + 280), radius=90, fill=(38, 30, 29, 255))

    # Shoulders & neutral linen garment (for white-point neutrality check)
    d.pieslice((cx - 310, cy + 145, cx + 310, cy + 620), 180, 360, fill=(236, 234, 230, 255))
    d.pieslice((cx - 275, cy + 165, cx + 275, cy + 600), 180, 360, fill=(246, 245, 242, 255))

    # Neck & natural collar shadow
    d.rounded_rectangle((cx - 56, cy + 92, cx + 56, cy + 245), radius=34, fill=(224, 178, 146, 255))
    d.ellipse((cx - 64, cy + 102, cx + 64, cy + 186), fill=(198, 148, 118, 135))

    # Face base oval (warm sunlit East-Asian / natural neutral skin tone)
    d.ellipse((cx - 124, cy - 156, cx + 124, cy + 150), fill=(236, 194, 164, 255))

    # Subtle key-light modeling & warm cheek blush on blurred shading layer
    shade = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    sd = ImageDraw.Draw(shade)
    sd.ellipse((cx - 98, cy - 134, cx + 62, cy + 64), fill=(250, 218, 192, 170))  # forehead/cheek key
    sd.ellipse((cx + 10, cy - 60, cx + 118, cy + 132), fill=(208, 158, 128, 120))  # gentle shadow side
    sd.ellipse((cx - 94, cy + 4, cx - 22, cy + 66), fill=(238, 150, 138, 92))     # left natural blush
    sd.ellipse((cx + 22, cy + 6, cx + 92, cy + 68), fill=(232, 144, 132, 76))     # right natural blush
    sd.ellipse((cx - 26, cy - 34, cx + 14, cy + 52), fill=(252, 224, 200, 120))   # nose bridge highlight
    shade = shade.filter(ImageFilter.GaussianBlur(radius=22))
    layer = Image.alpha_composite(layer, shade)

    d = ImageDraw.Draw(layer)
    # Soft bangs / hair sweep framing the forehead
    d.pieslice((cx - 142, cy - 190, cx + 142, cy + 45), 192, 348, fill=(52, 40, 38, 255))
    d.ellipse((cx - 108, cy - 132, cx + 104, cy - 28), fill=(242, 204, 174, 255))
    # Minimal calm facial lines (brows, eyes, subtle rose lip tone for hue verification)
    d.arc((cx - 78, cy - 26, cx - 18, cy + 2), 200, 340, fill=(76, 56, 48, 220), width=7)
    d.arc((cx + 18, cy - 26, cx + 78, cy + 2), 200, 340, fill=(76, 56, 48, 220), width=7)
    d.ellipse((cx - 62, cy - 2, cx - 32, cy + 18), fill=(58, 44, 40, 235))
    d.ellipse((cx + 32, cy - 2, cx + 62, cy + 18), fill=(58, 44, 40, 235))
    d.ellipse((cx - 56, cy + 2, cx - 48, cy + 10), fill=(255, 252, 248, 230))
    d.ellipse((cx + 38, cy + 2, cx + 46, cy + 10), fill=(255, 252, 248, 230))
    d.chord((cx - 32, cy + 68, cx + 32, cy + 102), 0, 180, fill=(212, 118, 114, 230))
    d.line((cx - 30, cy + 84, cx + 30, cy + 84), fill=(182, 92, 90, 210), width=4)

    im = Image.alpha_composite(im, layer)

    # Right-side calibrated skin-tone & white-point reference swatches (D65/D75 visual cue)
    panel = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    pd = ImageDraw.Draw(panel)
    card_x0, card_y0 = int(W * 0.67), int(H * 0.16)
    card_x1, card_y1 = int(W * 0.94), int(H * 0.72)
    pd.rounded_rectangle((card_x0, card_y0, card_x1, card_y1), radius=28, fill=(20, 24, 30, 148))
    skin_swatches = [
        (248, 224, 206),  # Fair warm skin
        (236, 196, 166),  # Light natural skin
        (214, 164, 130),  # Medium golden skin
        (178, 124, 92),   # Tan bronze skin
        (132, 86, 62),    # Deep espresso skin
        (246, 246, 246),  # Neutral reference white
        (184, 184, 184),  # 18% middle gray card
        (114, 162, 212),  # Natural sky blue
    ]
    cols = 2
    rows_n = 4
    pad = 22
    gap = 16
    cell_w = (card_x1 - card_x0 - pad * 2 - gap * (cols - 1)) // cols
    cell_h = (card_y1 - card_y0 - pad * 2 - gap * (rows_n - 1)) // rows_n
    for idx, col in enumerate(skin_swatches):
        r_i, c_i = divmod(idx, cols)
        x0 = card_x0 + pad + c_i * (cell_w + gap)
        y0 = card_y0 + pad + r_i * (cell_h + gap)
        pd.rounded_rectangle((x0, y0, x0 + cell_w, y0 + cell_h), radius=14, fill=(col[0], col[1], col[2], 255))
    im = Image.alpha_composite(im, panel)

    out = im.resize((OUT_W, OUT_H), Image.Resampling.LANCZOS)
    return save_deterministic_png(out, dst)


def generate_p3_botanical_chart(dst: Path) -> str:
    """Wide-gamut peony blossom, foliage & 12-patch chromaticity chart."""
    im = Image.new("RGBA", (W, H), (16, 36, 30, 255))
    px = im.load()

    # Lush deep botanical teal-to-emerald backdrop
    for y in range(H):
        ty = y / float(H - 1)
        c_left = lerp_rgb((14, 58, 52), (10, 26, 24), ty)
        c_right = lerp_rgb((28, 92, 74), (16, 38, 34), ty)
        for x in range(W):
            tx = x / float(W - 1)
            c = lerp_rgb(c_left, c_right, tx)
            px[x, y] = (c[0], c[1], c[2], 255)

    # Ambient golden-crimson glow behind blossom
    glow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse((int(W * 0.10), int(H * 0.04), int(W * 0.56), int(H * 0.78)), fill=(224, 52, 88, 128))
    gd.ellipse((int(W * 0.50), int(H * 0.02), int(W * 0.94), int(H * 0.68)), fill=(28, 178, 124, 110))
    glow = glow.filter(ImageFilter.GaussianBlur(radius=60))
    im = Image.alpha_composite(im, glow)

    # Multi-layer geometric foliage & saturated peony petals (Paeonia signature palette)
    art = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ad = ImageDraw.Draw(art)

    # Emerald leaves radiating out
    leaf_specs = [
        (int(W * 0.34), int(H * 0.36), 290, 95, -28, (22, 134, 86, 245)),
        (int(W * 0.34), int(H * 0.36), 310, 92, 18, (35, 168, 108, 245)),
        (int(W * 0.34), int(H * 0.36), 270, 88, 152, (18, 118, 78, 245)),
        (int(W * 0.34), int(H * 0.36), 260, 86, -148, (30, 154, 96, 245)),
        (int(W * 0.68), int(H * 0.34), 250, 82, -16, (16, 146, 114, 235)),
        (int(W * 0.70), int(H * 0.42), 230, 76, 32, (48, 192, 122, 235)),
    ]
    for cx, cy, rx, ry, deg, col in leaf_specs:
        rad = math.radians(deg)
        pts = []
        for k in range(32):
            th = (2.0 * math.pi * k) / 32.0
            lx = rx * math.cos(th)
            ly = ry * math.sin(th) * (0.72 + 0.28 * math.cos(th))
            px_i = cx + lx * math.cos(rad) - ly * math.sin(rad)
            py_i = cy + lx * math.sin(rad) + ly * math.cos(rad)
            pts.append((px_i, py_i))
        ad.polygon(pts, fill=col)

    # Peony outer/mid/inner crimson-to-blush petals
    bcx, bcy = int(W * 0.34), int(H * 0.36)
    rings = [
        (10, 154, 78, 0.0, (214, 34, 68, 250)),
        (8, 122, 66, 0.22, (236, 62, 98, 248)),
        (7, 88, 54, 0.45, (248, 114, 142, 248)),
        (6, 56, 40, 0.15, (254, 174, 192, 250)),
    ]
    for cnt, dist, pr, phase, col in rings:
        for i in range(cnt):
            ang = phase + (2.0 * math.pi * i) / cnt
            px_c = bcx + dist * 0.62 * math.cos(ang)
            py_c = bcy + dist * 0.62 * math.sin(ang)
            ad.ellipse((px_c - pr, py_c - pr, px_c + pr, py_c + pr), fill=col)
    # Warm stamen center
    ad.ellipse((bcx - 36, bcy - 36, bcx + 36, bcy + 36), fill=(255, 198, 52, 255))
    ad.ellipse((bcx - 18, bcy - 18, bcx + 18, bcy + 18), fill=(255, 232, 132, 255))

    # Vivid chromatic spectrum ring on right (highlights P3 vs sRGB saturation rolloff)
    rcx, rcy = int(W * 0.74), int(H * 0.35)
    ring_colors = [
        (255, 28, 56), (255, 108, 18), (255, 206, 16), (92, 224, 48),
        (0, 204, 152), (0, 158, 255), (84, 92, 255), (192, 64, 248),
    ]
    for idx, col in enumerate(ring_colors):
        a0 = idx * 45 - 90
        a1 = a0 + 46
        ad.pieslice((rcx - 148, rcy - 148, rcx + 148, rcy + 148), a0, a1, fill=(col[0], col[1], col[2], 255))
    ad.ellipse((rcx - 84, rcy - 84, rcx + 84, rcy + 84), fill=(246, 247, 249, 255))
    ad.ellipse((rcx - 42, rcy - 42, rcx + 42, rcy + 42), fill=(128, 128, 128, 255))
    im = Image.alpha_composite(im, art)

    # Bottom 12-patch calibrated color bar positioned above the UI pill bar
    bar = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    bd = ImageDraw.Draw(bar)
    patches = [
        (232, 26, 52), (252, 92, 24), (252, 188, 20), (118, 214, 42),
        (0, 194, 126), (0, 178, 214), (10, 114, 252), (108, 76, 248),
        (224, 52, 168), (236, 186, 154), (248, 248, 248), (118, 118, 118),
    ]
    margin_x = 56
    bar_y0 = int(H * 0.67)
    bar_h = 84
    gap = 10
    total_w = W - margin_x * 2
    pw = (total_w - gap * (len(patches) - 1)) // len(patches)
    bd.rounded_rectangle(
        (margin_x - 16, bar_y0 - 14, margin_x + len(patches) * pw + (len(patches) - 1) * gap + 16, bar_y0 + bar_h + 14),
        radius=22,
        fill=(14, 18, 22, 168),
    )
    for i, col in enumerate(patches):
        x0 = margin_x + i * (pw + gap)
        bd.rounded_rectangle((x0, bar_y0, x0 + pw, bar_y0 + bar_h), radius=12, fill=(col[0], col[1], col[2], 255))
    im = Image.alpha_composite(im, bar)

    out = im.resize((OUT_W, OUT_H), Image.Resampling.LANCZOS)
    return save_deterministic_png(out, dst)


def generate_grayscale_21step(dst: Path) -> str:
    """21-step neutral grayscale ramp + shadow/highlight discrimination blocks."""
    im = Image.new("RGB", (W, H), (24, 26, 30))
    d = ImageDraw.Draw(im)

    # Top band: shadow (1..8%) and highlight (92..99%) near-black / near-white patches
    top_y0 = 40
    top_h = 112
    pad_x = 48
    mid_gap = 36
    half_w = (W - pad_x * 2 - mid_gap) // 2

    # Dark shadow steps: 4, 8, 14, 22, 32, 44
    dark_vals = [4, 8, 14, 22, 32, 44]
    d.rounded_rectangle((pad_x - 10, top_y0 - 10, pad_x + half_w + 10, top_y0 + top_h + 10), radius=20, fill=(0, 0, 0))
    dw = (half_w - 8 * (len(dark_vals) - 1)) // len(dark_vals)
    for i, v in enumerate(dark_vals):
        x0 = pad_x + i * (dw + 8)
        d.rounded_rectangle((x0, top_y0, x0 + dw, top_y0 + top_h), radius=10, fill=(v, v, v))

    # Highlight steps: 212, 224, 234, 242, 248, 253
    hi_vals = [212, 224, 234, 242, 248, 253]
    hx_base = pad_x + half_w + mid_gap
    d.rounded_rectangle((hx_base - 10, top_y0 - 10, hx_base + half_w + 10, top_y0 + top_h + 10), radius=20, fill=(255, 255, 255))
    for i, v in enumerate(hi_vals):
        x0 = hx_base + i * (dw + 8)
        d.rounded_rectangle((x0, top_y0, x0 + dw, top_y0 + top_h), radius=10, fill=(v, v, v))

    # Center primary 21-step neutral grayscale bar (0..255 in 20 exact intervals)
    ramp_y0 = 188
    ramp_y1 = int(H * 0.67)
    steps = 21
    span_w = W - pad_x * 2
    step_w = span_w / float(steps)
    for i in range(steps):
        v = int(round((255.0 * i) / float(steps - 1)))
        x0 = int(round(pad_x + i * step_w))
        x1 = int(round(pad_x + (i + 1) * step_w))
        d.rectangle((x0, ramp_y0, x1, ramp_y1), fill=(v, v, v))
    # Subtle outer frame
    d.rectangle((pad_x, ramp_y0, pad_x + span_w, ramp_y1), outline=(96, 96, 96), width=2)

    # Smooth continuous 0..255 neutral luminance gradient strip below 21 steps
    grad_y0 = ramp_y1 + 22
    grad_y1 = grad_y0 + 78
    px = im.load()
    for x in range(pad_x, pad_x + span_w):
        t = (x - pad_x) / float(max(1, span_w - 1))
        v = int(round(255.0 * t))
        for y in range(grad_y0, grad_y1):
            px[x, y] = (v, v, v)
    d.rectangle((pad_x, grad_y0, pad_x + span_w, grad_y1), outline=(88, 88, 88), width=2)

    out = im.resize((OUT_W, OUT_H), Image.Resampling.LANCZOS)
    return save_deterministic_png(out, dst)


def main() -> int:
    app_dir = Path(__file__).resolve().parent.parent
    out_dir = app_dir / "hap/entry/src/main/resources/rawfile/display_gallery"
    out_dir.mkdir(parents=True, exist_ok=True)
    assets = [
        ("portrait_skin.png", generate_portrait_skin),
        ("p3_botanical_chart.png", generate_p3_botanical_chart),
        ("grayscale_21step.png", generate_grayscale_21step),
    ]
    for fname, fn in assets:
        dst = out_dir / fname
        h1 = fn(dst)
        sz = dst.stat().st_size
        print(f"GENERATED {fname}: {OUT_W}x{OUT_H} bytes={sz} sha256={h1}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
