# Copyright (c) 2026 离雨 / Muse (GitHub: 3141156041-create)
# SPDX-License-Identifier: MIT · Watermark: MUSE-WM-4d0ff2ce-6b40ac08
"""Generate assets/icon.svg + icon.png (512) + icon.ico (multi-size).

Unified premium style with our other apps: soft diagonal gradient,
top micro-highlight, bottom micro-vignette, white line symbol
(shield + check = signature verified).
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#2FB8A6"/><stop offset="1" stop-color="#0B6E8C"/>
</linearGradient><clipPath id="c"><rect width="1024" height="1024" rx="232"/>
</clipPath></defs><g clip-path="url(#c)">
<rect width="1024" height="1024" fill="url(#g)"/>
<ellipse cx="512" cy="-145" rx="772" ry="475" fill="#fff" opacity="0.16"/>
<ellipse cx="512" cy="1210" rx="772" ry="450" fill="#000" opacity="0.10"/>
<rect x="14" y="14" width="996" height="996" rx="220" fill="none"
stroke="#fff" stroke-opacity="0.22" stroke-width="3"/></g>
<g stroke="#fff" stroke-width="52" stroke-linecap="round"
stroke-linejoin="round" fill="none">
<path d="M512 196 L764 276 C764 560 664 724 512 828
C360 724 260 560 260 276 Z"/>
<path d="M398 516 L482 600 L634 428" stroke-width="62"/></g></svg>
"""


def _lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def make_png(size=512):
    from PIL import Image, ImageDraw
    scale = 4
    img = Image.new("RGBA", (size * scale, size * scale), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    top, bottom = (47, 184, 166), (11, 110, 140)
    for y in range(size * scale):
        draw.line([(0, y), (size * scale, y)],
                  fill=_lerp(top, bottom, y / (size * scale)) + (255,))
    mask = Image.new("L", img.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [0, 0, img.size[0] - 1, img.size[1] - 1],
        radius=int(232 / 1024 * img.size[0]), fill=255)
    img.putalpha(mask)
    draw = ImageDraw.Draw(img)
    s = img.size[0] / 1024
    shield = [(512 * s, 196 * s), (764 * s, 276 * s)]
    draw.line(shield, fill=(255, 255, 255, 255), width=int(52 * s),
              joint="curve")
    # shield body via polygon outline approximation with arcs
    pts = []
    import math
    for i in range(41):  # right curve down to bottom point
        t = i / 40
        x = 764 - 252 * (t ** 1.6)
        y = 276 + 552 * t
        pts.append((x * s, y * s))
    for i in range(40, -1, -1):  # left curve back up
        t = i / 40
        x = 260 + 252 * (t ** 1.6)
        y = 276 + 552 * t
        pts.append((x * s, y * s))
    draw.line([(260 * s, 276 * s), (512 * s, 196 * s), (764 * s, 276 * s)]
              + pts + [(260 * s, 276 * s)],
              fill=(255, 255, 255, 255), width=int(52 * s), joint="curve")
    draw.line([(398 * s, 516 * s), (482 * s, 600 * s), (634 * s, 428 * s)],
              fill=(255, 255, 255, 255), width=int(62 * s), joint="curve")
    for cx, cy in ((398, 516), (482, 600), (634, 428)):
        r = 31 * s
        draw.ellipse([cx * s - r, cy * s - r, cx * s + r, cy * s + r],
                     fill=(255, 255, 255, 255))
    return img.resize((size, size), Image.LANCZOS)


def main():
    assets = os.path.join(ROOT, "assets")
    os.makedirs(assets, exist_ok=True)
    with open(os.path.join(assets, "icon.svg"), "w", encoding="utf-8") as f:
        f.write(SVG)
    png = make_png(512)
    png.save(os.path.join(assets, "icon.png"))
    png.save(os.path.join(assets, "icon.ico"),
             sizes=[(16, 16), (24, 24), (32, 32), (48, 48),
                    (64, 64), (128, 128), (256, 256)])
    print("assets written to", assets)


if __name__ == "__main__":
    main()
