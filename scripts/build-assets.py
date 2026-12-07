#!/usr/bin/env python3
"""
Builds the official EdgeLord asset suite for its two switchable personas:
  - Ruckus Ron (Option A: Hoodie & Cyber-Shades Red-Teamer) -> assets/ron-* (and default assets/*)
  - Ruckus Ronica (Option C: Cyberpunk Undercut & Chaos Goggles) -> assets/ronica-*
  - Dual-persona hero showcase -> assets/duo-hero.png

Matches the unified Crew 512x512 Serrated Tax-Stamp Verification Seal standard and NeckBeard's portrait specs:
  - logo.png / logo-dark.png: 677x845 RGBA (pure black ink alpha vs. smooth radial die-cut white sticker halo)
  - favicon.ico: Multi-resolution 16x16, 32x32, 48x48 RGBA Windows ICO
  - edgelord.icns: Native macOS app icon bundle + apple-touch-icon.png (180x180) + icon-16..512.png
  - badge.svg (456x28) & badge.png (912x56 Retina)
  - seal*.png / seal*.svg: 512x512 serrated tax-stamp verification medallions (dark default + light variant,
    exact PNG/SVG parity across ronica & ron plus legacy ronica-seal / ron-seal aliases)
"""

from __future__ import annotations

import argparse
import base64
import io
import math
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape, quoteattr as xml_quoteattr

try:
    from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageOps
except ImportError:
    Image = ImageDraw = ImageFilter = ImageFont = ImageOps = None

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "assets"
LOGO_W, LOGO_H = 677, 845


def _require_pillow() -> None:
    if Image is None:
        raise RuntimeError(
            "Pillow (PIL) is required to build raster assets. Install with: pip install Pillow"
        )


def validate_xml_comment(text: str) -> str:
    if not isinstance(text, str):
        raise ValueError(f"XML comment must be a string, got {type(text).__name__}")
    if "--" in text:
        raise ValueError("Invalid XML comment: '--' is forbidden inside XML comments")
    if text.endswith("-"):
        raise ValueError("Invalid XML comment: trailing '-' is forbidden before '-->'")
    return text


def validate_svg_xml(svg_text: str, label: str = "svg") -> str:
    if not isinstance(svg_text, str) or not svg_text.strip():
        raise ValueError(f"Invalid SVG XML ({label}): empty or non-string SVG")
    search_from = 0
    while True:
        start = svg_text.find("<!--", search_from)
        if start == -1:
            break
        end = svg_text.find("-->", start + 4)
        if end == -1:
            raise ValueError(f"Invalid SVG XML ({label}): unclosed XML comment at offset {start}")
        validate_xml_comment(svg_text[start + 4 : end])
        search_from = end + 3
    try:
        root = ET.fromstring(svg_text.encode("utf-8"))
    except ET.ParseError as exc:
        raise ValueError(f"Invalid SVG XML ({label}): {exc}") from exc
    local_tag = root.tag.rsplit("}", 1)[-1]
    if local_tag != "svg":
        raise ValueError(f"Invalid SVG XML ({label}): expected root <svg>, got <{root.tag}>")
    return svg_text


def load_mono_font(size: int, bold: bool = True) -> ImageFont.FreeTypeFont:
    _require_pillow()
    candidates = [
        # macOS
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Monaco.ttf",
        "/Library/Fonts/Courier New Bold.ttf" if bold else "/Library/Fonts/Courier New.ttf",
        # Linux
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf" if bold else "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-B.ttf" if bold else "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
        # Windows
        "C:/Windows/Fonts/consolab.ttf" if bold else "C:/Windows/Fonts/consola.ttf",
        "C:/Windows/Fonts/consola.ttf",
        "C:/Windows/Fonts/courbd.ttf" if bold else "C:/Windows/Fonts/cour.ttf",
        "C:/Windows/Fonts/cour.ttf",
    ]
    seen = set()
    for c in candidates:
        if c in seen:
            continue
        seen.add(c)
        if os.path.exists(c):
            try:
                idx = 1 if (bold and c.endswith(".ttc")) else 0
                return ImageFont.truetype(c, size=size, index=idx)
            except OSError:
                try:
                    return ImageFont.truetype(c, size=size)
                except OSError as exc:
                    print(
                        f"[build-assets] WARNING: failed to load monospace font {c}: {exc}",
                        file=sys.stderr,
                    )
                    continue
    print(
        f"[build-assets] WARNING: no system monospace font found (size={size}, bold={bold}); "
        "falling back to Pillow default font",
        file=sys.stderr,
    )
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def build_character_logos(src_path: Path):
    _require_pillow()
    raw = Image.open(src_path).convert("L")
    inv = ImageOps.invert(raw)
    mask_bbox = inv.point(lambda p: 255 if p > 35 else 0)
    bbox = mask_bbox.getbbox() or (0, 0, raw.width, raw.height)

    cropped = raw.crop(bbox)
    target_inner_w = int(LOGO_W * 0.88)
    target_inner_h = int(LOGO_H * 0.90)
    scale = min(target_inner_w / cropped.width, target_inner_h / cropped.height)
    new_w = max(1, int(round(cropped.width * scale)))
    new_h = max(1, int(round(cropped.height * scale)))
    resized = cropped.resize((new_w, new_h), Image.Resampling.LANCZOS)

    canvas_l = Image.new("L", (LOGO_W, LOGO_H), 255)
    ox = (LOGO_W - new_w) // 2
    oy = (LOGO_H - new_h) // 2
    canvas_l.paste(resized, (ox, oy))

    def to_ink_alpha(val: int) -> int:
        if val >= 235:
            return 0
        if val <= 55:
            return 255
        return int(round((235 - val) * 255.0 / (235 - 55)))

    ink_alpha = canvas_l.point(to_ink_alpha)
    zero_l = Image.new("L", (LOGO_W, LOGO_H), 0)
    logo_ink = Image.merge("RGBA", (zero_l, zero_l, zero_l, ink_alpha))

    binary_ink = ink_alpha.point(lambda a: 255 if a > 32 else 0)
    sealed = binary_ink.filter(ImageFilter.MaxFilter(15)).filter(ImageFilter.MinFilter(11))

    flood_img = sealed.copy()
    ImageDraw.floodfill(flood_img, (0, 0), 128)
    ImageDraw.floodfill(flood_img, (LOGO_W - 1, 0), 128)
    ImageDraw.floodfill(flood_img, (0, LOGO_H - 1), 128)
    ImageDraw.floodfill(flood_img, (LOGO_W - 1, LOGO_H - 1), 128)
    interior_mask = flood_img.point(lambda v: 0 if v == 128 else 255)

    base_silhouette = Image.frombytes(
        "L",
        (LOGO_W, LOGO_H),
        bytes(max(a, b) for a, b in zip(interior_mask.tobytes(), binary_ink.tobytes())),
    )
    blurred = base_silhouette.filter(ImageFilter.GaussianBlur(radius=9.5))
    halo = blurred.point(lambda v: 255 if v >= 22 else int(round(v * 255.0 / 22.0)) if v >= 8 else 0)

    white_rgba = Image.merge(
        "RGBA",
        (
            Image.new("L", (LOGO_W, LOGO_H), 255),
            Image.new("L", (LOGO_W, LOGO_H), 255),
            Image.new("L", (LOGO_W, LOGO_H), 255),
            halo,
        ),
    )
    logo_dark = Image.alpha_composite(white_rgba, logo_ink)

    white_bg = Image.new("RGBA", (LOGO_W, LOGO_H), (255, 255, 255, 255))
    logo_card = Image.alpha_composite(white_bg, logo_ink).convert("RGB")
    return logo_ink, logo_dark, logo_card


def crop_square_avatar(logo_dark: Image.Image, size: int, with_dark_badge_bg: bool = False) -> Image.Image:
    _require_pillow()
    alpha = logo_dark.getchannel("A")
    bbox = alpha.getbbox() or (0, 0, logo_dark.width, logo_dark.height)
    cropped = logo_dark.crop(bbox)

    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    if with_dark_badge_bg:
        bg = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        d = ImageDraw.Draw(bg)
        pad = max(1, size // 16)
        rad = max(3, size // 5)
        d.rounded_rectangle(
            [pad, pad, size - pad - 1, size - pad - 1],
            radius=rad,
            fill=(13, 18, 15, 255),
            outline=(239, 68, 68, 220),
            width=max(1, size // 24),
        )
        canvas = Image.alpha_composite(canvas, bg)
        margin = int(size * 0.14)
    else:
        margin = int(size * 0.04)

    avail = max(1, size - 2 * margin)
    scale = min(avail / cropped.width, avail / cropped.height)
    nw = max(1, int(round(cropped.width * scale)))
    nh = max(1, int(round(cropped.height * scale)))
    char_resized = cropped.resize((nw, nh), Image.Resampling.LANCZOS)
    canvas.alpha_composite(char_resized, ((size - nw) // 2, (size - nh) // 2))

    if size >= 24:
        d = ImageDraw.Draw(canvas)
        dot_r = max(2, int(round(size * 0.095)))
        cx = size - margin - dot_r - max(1, size // 32)
        cy = size - margin - dot_r - max(1, size // 32)
        d.ellipse([cx - dot_r - 1, cy - dot_r - 1, cx + dot_r + 1, cy + dot_r + 1], fill=(11, 16, 13, 255))
        d.ellipse([cx - dot_r, cy - dot_r, cx + dot_r, cy + dot_r], fill=(239, 68, 68, 255))

    return canvas


def build_badge(logo_dark: Image.Image) -> tuple[Image.Image, str]:
    _require_pillow()
    W, H = 912, 56
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    split_x = 216
    d.rounded_rectangle([1, 1, W - 2, H - 2], radius=12, fill=(11, 16, 13, 255))
    d.rounded_rectangle([split_x, 2, W - 3, H - 3], radius=10, fill=(19, 31, 24, 255))
    d.rectangle([split_x, 2, split_x + 12, H - 3], fill=(19, 31, 24, 255))
    d.rounded_rectangle([1, 1, W - 2, H - 2], radius=12, outline=(74, 222, 128, 145), width=2)
    d.line([(split_x, 2), (split_x, H - 2)], fill=(74, 222, 128, 120), width=2)

    avatar = crop_square_avatar(logo_dark, 48, with_dark_badge_bg=False)
    img.alpha_composite(avatar, (14, 4))

    font_brand = load_mono_font(21, bold=True)
    font_gate = load_mono_font(16, bold=True)
    d.text((70, 16), "EDGELORD", fill=(238, 242, 239, 255), font=font_brand)

    x = split_x + 16
    y = 19
    segments = [
        ("✓ BAD INPUTS BLOCKED", (34, 197, 94, 255)),
        (" · ", (148, 163, 155, 255)),
        ("RUSH-HOUR READY", (56, 189, 248, 255)),
        (" · ", (148, 163, 155, 255)),
        ("TESTED FOR REAL", (245, 158, 11, 255)),
    ]
    for text, color in segments:
        d.text((x, y), text, fill=color, font=font_gate)
        bbox = d.textbbox((x, y), text, font=font_gate)
        x = bbox[2]

    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    aria_label = "EdgeLord Stress-Tested: Bad Inputs Blocked, Rush-Hour Ready, Tested for Real"
    title_text = "EdgeLord Stress-Tested — Bad Inputs Blocked · Rush-Hour Ready · Tested for Real"
    href_value = f"data:image/png;base64,{b64}"
    svg = (
        f'<svg xmlns={xml_quoteattr("http://www.w3.org/2000/svg")} '
        f'width={xml_quoteattr("456")} height={xml_quoteattr("28")} viewBox={xml_quoteattr("0 0 456 28")} '
        f'role={xml_quoteattr("img")} aria-label={xml_quoteattr(aria_label)}>\n'
        f"  <title>{xml_escape(title_text)}</title>\n"
        f'  <image href={xml_quoteattr(href_value)} x={xml_quoteattr("0")} y={xml_quoteattr("0")} '
        f'width={xml_quoteattr("456")} height={xml_quoteattr("28")}/>\n'
        "</svg>\n"
    )
    return img, validate_svg_xml(svg, label="badge.svg")


def _star4_points(cx: float, cy: float, r_outer: float, r_inner: float) -> list[tuple[float, float]]:
    pts = []
    for i in range(8):
        ang = -math.pi / 2 + i * (math.pi / 4)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def _rosette_points(
    cx: float, cy: float, r_outer: float, notches: int, tooth_depth: float
) -> list[tuple[float, float]]:
    pts = []
    total = notches * 2
    r_inner = r_outer - tooth_depth
    for i in range(total):
        ang = -math.pi / 2 + i * (2 * math.pi / total)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def build_seal(
    logo_dark: Image.Image,
    tagline_persona: str = "Ruckus Ronica",
    theme: str = "dark",
) -> tuple[Image.Image, str]:
    """Build canonical 512x512 serrated tax-stamp verification medallion (2x supersampled)."""
    _require_pillow()
    if theme not in ("dark", "light"):
        raise ValueError(f"Unsupported seal theme {theme!r}; expected 'dark' or 'light'")

    S = 2  # 2x supersampling -> 1024x1024 downsampled to 512x512 via LANCZOS
    W = H = 512 * S
    cx = cy = 256 * S

    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    if theme == "dark":
        ground = (11, 16, 13, 255)         # #0B100D Red-Team Obsidian
        surface = (20, 29, 24, 255)        # #141D18 Deep Ops Surface
        ink = (241, 245, 242, 255)         # #F1F5F2 High-Contrast Ink (17.4:1 on ground)
        accent = (239, 68, 68, 255)        # #EF4444 EdgeLord Primary Crimson
        accent2 = (34, 197, 94, 255)       # #22C55E Bulletproof Signal Green
        ribbon_fill = (200, 30, 30, 255)   # #C81E1E Deep Crimson (WCAG AA 5.74:1 w/ #FFF)
        rim_outline = (241, 245, 242, 60)
        theme_label = "Dark"
    else:
        ground = (250, 247, 242, 255)      # #FAF7F2 Gallery Alabaster
        surface = (241, 236, 228, 255)     # #F1ECE4 Warm Parchment Surface
        ink = (17, 24, 20, 255)            # #111814 Obsidian Ink (16.9:1 on ground)
        accent = (220, 38, 38, 255)        # #DC2626 EdgeLord Crimson (Light)
        accent2 = (21, 128, 61, 255)       # #15803D Signal Emerald (Light)
        ribbon_fill = (185, 28, 28, 255)   # #B91C1C Deep Crimson (WCAG AA 6.47:1 w/ #FFF)
        rim_outline = (17, 24, 20, 64)
        theme_label = "Light"

    # 1. Outer 36-tooth serrated tax-stamp rosette (rOuter=238, rValley=222, toothDepth=16)
    rosette = _rosette_points(cx, cy, 238 * S, 36, 16 * S)
    d.polygon(rosette, fill=accent)

    # 2. Inner verification ring band (r=210 ground, r=203 stroke 5 accent2, r=182 stroke 2.5 accent)
    r_band = 210 * S
    d.ellipse([cx - r_band, cy - r_band, cx + r_band, cy + r_band], fill=ground)

    r_ring1 = 203 * S
    d.ellipse([cx - r_ring1, cy - r_ring1, cx + r_ring1, cy + r_ring1], outline=accent2, width=5 * S)

    r_ring2 = 182 * S
    d.ellipse([cx - r_ring2, cy - r_ring2, cx + r_ring2, cy + r_ring2], outline=accent, width=int(2.5 * S))

    # 3. 6 perimeter 4-point stars along the open left/right ring arcs
    #    (2, 3, 4, 8, 9, 10 o'clock — omitted behind top/bottom pills so zero clipping)
    for i in (0, 1, 5, 6, 7, 11):
        ang = i * (2 * math.pi / 12)
        sx = cx + math.cos(ang) * (192.5 * S)
        sy = cy + math.sin(ang) * (192.5 * S)
        star_col = accent2 if i in (0, 6) else accent
        d.polygon(_star4_points(sx, sy, 8.0 * S, 2.8 * S), fill=star_col)

    # 4. Centerpiece circular portrait medallion (r=156 surface, r=150 clipped sticker portrait)
    med_cx, med_cy = cx, 256 * S
    r_med = 156 * S
    d.ellipse([med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med], fill=surface)

    alpha = logo_dark.getchannel("A")
    bbox = alpha.getbbox() or (0, 0, logo_dark.width, logo_dark.height)
    cropped = logo_dark.crop(bbox)
    max_side = int(286 * S)
    scale = min(max_side / cropped.width, max_side / cropped.height)
    cw = max(1, int(round(cropped.width * scale)))
    ch = max(1, int(round(cropped.height * scale)))
    char_resized = cropped.resize((cw, ch), Image.Resampling.LANCZOS)

    portrait_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    px = int(med_cx - cw // 2)
    py = int(med_cy - ch // 2 + 8 * S)
    portrait_layer.alpha_composite(char_resized, (px, py))

    r_clip = 150 * S
    clip_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(clip_mask).ellipse(
        [med_cx - r_clip, med_cy - r_clip, med_cx + r_clip, med_cy + r_clip],
        fill=255,
    )
    r_ch, g_ch, b_ch, a_ch = portrait_layer.split()
    clipped_alpha = Image.composite(a_ch, Image.new("L", (W, H), 0), clip_mask)
    clipped_portrait = Image.merge("RGBA", (r_ch, g_ch, b_ch, clipped_alpha))
    img.alpha_composite(clipped_portrait)

    # Crisp 4.5px primary-accent outer rim + subtle 1.5px inner hairline (alpha-composited so surface stays opaque)
    d.ellipse(
        [med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med],
        outline=accent,
        width=int(4.5 * S),
    )
    r_inner_rim = 149 * S
    rim_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(rim_layer).ellipse(
        [med_cx - r_inner_rim, med_cy - r_inner_rim, med_cx + r_inner_rim, med_cy + r_inner_rim],
        outline=rim_outline,
        width=int(1.5 * S),
    )
    img.alpha_composite(rim_layer)

    # 5. Top identity pill: x=103..409 (w=306, h=40, rx=20), y=54..94
    top_w, top_h = 306 * S, 40 * S
    top_x = cx - top_w // 2
    top_y = 54 * S
    d.rounded_rectangle(
        [top_x, top_y, top_x + top_w, top_y + top_h],
        radius=20 * S,
        fill=ground,
        outline=accent,
        width=3 * S,
    )
    top_label = f"EDGELORD · {tagline_persona.upper()}"
    f_top = load_mono_font(15 * S, bold=True)
    tb = d.textbbox((0, 0), top_label, font=f_top)
    tw, th = tb[2] - tb[0], tb[3] - tb[1]
    if tw > top_w - 28 * S:
        f_top = load_mono_font(14 * S, bold=True)
        tb = d.textbbox((0, 0), top_label, font=f_top)
        tw, th = tb[2] - tb[0], tb[3] - tb[1]
    d.text(
        (cx - tw / 2 - tb[0], top_y + (top_h - th) / 2 - tb[1]),
        top_label,
        fill=ink,
        font=f_top,
    )

    # 6. Bottom verification ribbon pill: x=100..412 (w=312, h=44, rx=22), y=406..450
    bot_w, bot_h = 312 * S, 44 * S
    bot_x = cx - bot_w // 2
    bot_y = 406 * S
    d.rounded_rectangle(
        [bot_x, bot_y, bot_x + bot_w, bot_y + bot_h],
        radius=22 * S,
        fill=ribbon_fill,
        outline=ground,
        width=int(3.5 * S),
    )
    f_bot = load_mono_font(16 * S, bold=True)
    bot_label = "3-GATE VERIFIED"
    bb = d.textbbox((0, 0), bot_label, font=f_bot)
    bw, bh = bb[2] - bb[0], bb[3] - bb[1]
    check_w = 14 * S
    star_w = 14 * S
    gap = 11 * S
    total_w = check_w + gap + bw + gap + star_w
    start_x = cx - total_w / 2
    mid_y = bot_y + bot_h / 2

    # Geometric vector checkmark (left)
    ck_x = start_x
    d.line(
        [
            (ck_x, mid_y + 1 * S),
            (ck_x + 4.5 * S, mid_y + 5.5 * S),
            (ck_x + 13 * S, mid_y - 5.5 * S),
        ],
        fill=(255, 255, 255, 255),
        width=int(2.8 * S),
        joint="curve",
    )
    # Centered verification label
    text_x = start_x + check_w + gap
    d.text(
        (text_x - bb[0], mid_y - bh / 2 - bb[1]),
        bot_label,
        fill=(255, 255, 255, 255),
        font=f_bot,
    )
    # Geometric vector 4-point star (right)
    star_cx = text_x + bw + gap + star_w / 2
    d.polygon(_star4_points(star_cx, mid_y, 7.2 * S, 2.5 * S), fill=(255, 255, 255, 255))

    final_img = img.resize((512, 512), Image.Resampling.LANCZOS)

    buf = io.BytesIO()
    final_img.save(buf, format="PNG", optimize=True)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    aria_label = f"EdgeLord ({tagline_persona}) 3-Gate Verification Seal ({theme_label})"
    title_text = f"EdgeLord · {tagline_persona} — 3-Gate Verified ({theme_label})"
    href_value = f"data:image/png;base64,{b64}"
    svg = (
        f'<svg xmlns={xml_quoteattr("http://www.w3.org/2000/svg")} '
        f'width={xml_quoteattr("512")} height={xml_quoteattr("512")} viewBox={xml_quoteattr("0 0 512 512")} '
        f'role={xml_quoteattr("img")} aria-label={xml_quoteattr(aria_label)}>\n'
        f"  <title>{xml_escape(title_text)}</title>\n"
        f'  <image href={xml_quoteattr(href_value)} x={xml_quoteattr("0")} y={xml_quoteattr("0")} '
        f'width={xml_quoteattr("512")} height={xml_quoteattr("512")}/>\n'
        "</svg>\n"
    )
    return final_img, validate_svg_xml(svg, label=f"seal-{theme}.svg")


def build_icns(logo_dark: Image.Image, out_icns_path: Path) -> bool:
    iconutil_bin = shutil.which("iconutil")
    if not iconutil_bin:
        print(
            f"[build-assets] WARNING: 'iconutil' not found on PATH; skipping {out_icns_path}",
            file=sys.stderr,
        )
        return False
    _require_pillow()
    with tempfile.TemporaryDirectory() as tmp:
        iconset = Path(tmp) / "edgelord.iconset"
        iconset.mkdir(parents=True, exist_ok=True)
        pairs = [
            ("icon_16x16.png", 16),
            ("icon_16x16@2x.png", 32),
            ("icon_32x32.png", 32),
            ("icon_32x32@2x.png", 64),
            ("icon_128x128.png", 128),
            ("icon_128x128@2x.png", 256),
            ("icon_256x256.png", 256),
            ("icon_256x256@2x.png", 512),
            ("icon_512x512.png", 512),
            ("icon_512x512@2x.png", 1024),
        ]
        for fname, sz in pairs:
            tile = crop_square_avatar(logo_dark, sz, with_dark_badge_bg=True)
            tile.save(iconset / fname, format="PNG")
        try:
            res = subprocess.run(
                [iconutil_bin, "-c", "icns", str(iconset), "-o", str(out_icns_path)],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            print(
                f"[build-assets] WARNING: failed to execute iconutil for {out_icns_path}: {exc}",
                file=sys.stderr,
            )
            return False
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            print(
                f"[build-assets] WARNING: iconutil failed (exit {res.returncode}) for {out_icns_path}"
                + (f": {detail}" if detail else ""),
                file=sys.stderr,
            )
            return False
        return True


def build_duo_hero(ronica_dark: Image.Image, ron_dark: Image.Image) -> Image.Image:
    """Builds a clean transparent dual-character portrait banner pairing Ruckus Ronica (Option C, default) and Ruckus Ron (Option A)."""
    _require_pillow()
    W, H = 1200, 680
    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(canvas)

    # Dark card with subtle neon green/amber border matching NeckBeard's aesthetic
    d.rounded_rectangle([4, 4, W - 5, H - 5], radius=24, fill=(11, 16, 13, 255), outline=(34, 197, 94, 220), width=3)
    d.line([(W // 2, 28), (W // 2, H - 28)], fill=(34, 197, 94, 80), width=2)

    font_name = load_mono_font(24, bold=True)
    font_cmd = load_mono_font(15, bold=False)

    for idx, (char_img, title, cmd) in enumerate([
        (ronica_dark, "RUCKUS RONICA (Veronica)", "/edgelord persona ronica"),
        (ron_dark, "RUCKUS RON (Ronald)", "/edgelord persona ron"),
    ]):
        x_center = (W // 4) if idx == 0 else (3 * W // 4)
        alpha = char_img.getchannel("A")
        bbox = alpha.getbbox() or (0, 0, char_img.width, char_img.height)
        cropped = char_img.crop(bbox)
        max_w, max_h = 460, 510
        scale = min(max_w / cropped.width, max_h / cropped.height)
        nw = max(1, int(round(cropped.width * scale)))
        nh = max(1, int(round(cropped.height * scale)))
        scaled = cropped.resize((nw, nh), Image.Resampling.LANCZOS)
        canvas.alpha_composite(scaled, (x_center - nw // 2, 28 + (max_h - nh) // 2))

        tb1 = d.textbbox((0, 0), title, font=font_name)
        tw1 = tb1[2] - tb1[0]
        d.text((x_center - tw1 // 2, H - 102), title, fill=(238, 242, 239, 255), font=font_name)

        tb2 = d.textbbox((0, 0), cmd, font=font_cmd)
        tw2 = tb2[2] - tb2[0]
        d.rounded_rectangle(
            [x_center - tw2 // 2 - 14, H - 64, x_center + tw2 // 2 + 14, H - 30],
            radius=8,
            fill=(19, 31, 24, 255),
            outline=(56, 189, 248, 160),
            width=1,
        )
        d.text((x_center - tw2 // 2, H - 56), cmd, fill=(56, 189, 248, 255), font=font_cmd)

    return canvas


def write_persona_seals(prefix: str, logo_dark: Image.Image, display_name: str) -> None:
    """Emit canonical dark/light 512x512 seals + dark default + legacy alias for one persona."""
    for theme in ("dark", "light"):
        seal_img, seal_svg = build_seal(logo_dark, tagline_persona=display_name, theme=theme)
        png_buf = io.BytesIO()
        seal_img.save(png_buf, format="PNG", optimize=True)
        png_bytes = png_buf.getvalue()
        validated_svg = validate_svg_xml(seal_svg, label=f"seal-{prefix}-{theme}.svg")

        (ASSETS_DIR / f"seal-{prefix}-{theme}.png").write_bytes(png_bytes)
        (ASSETS_DIR / f"seal-{prefix}-{theme}.svg").write_text(validated_svg, encoding="utf-8")

        if theme == "dark":
            # Dark-identity default polarity for variant + legacy <prefix>-seal.{png,svg} alias
            (ASSETS_DIR / f"seal-{prefix}.png").write_bytes(png_bytes)
            (ASSETS_DIR / f"seal-{prefix}.svg").write_text(validated_svg, encoding="utf-8")
            (ASSETS_DIR / f"{prefix}-seal.png").write_bytes(png_bytes)
            (ASSETS_DIR / f"{prefix}-seal.svg").write_text(validated_svg, encoding="utf-8")


def build_persona_files(prefix: str, src_path: Path, display_name: str):
    logo_ink, logo_dark, logo_card = build_character_logos(src_path)
    logo_ink.save(ASSETS_DIR / f"{prefix}-logo.png", format="PNG", optimize=True)
    logo_dark.save(ASSETS_DIR / f"{prefix}-logo-dark.png", format="PNG", optimize=True)
    logo_card.save(ASSETS_DIR / f"{prefix}-hero.png", format="PNG", optimize=True)

    fav_base = crop_square_avatar(logo_dark, 64, with_dark_badge_bg=False)
    fav_base.save(ASSETS_DIR / f"{prefix}-favicon.ico", format="ICO", sizes=[(16, 16), (32, 32), (48, 48)])

    apple_touch = crop_square_avatar(logo_dark, 180, with_dark_badge_bg=True)
    apple_touch.save(ASSETS_DIR / f"{prefix}-apple-touch-icon.png", format="PNG", optimize=True)

    badge_img, badge_svg = build_badge(logo_dark)
    badge_img.save(ASSETS_DIR / f"{prefix}-badge.png", format="PNG", optimize=True)
    (ASSETS_DIR / f"{prefix}-badge.svg").write_text(
        validate_svg_xml(badge_svg, label=f"{prefix}-badge.svg"), encoding="utf-8"
    )

    write_persona_seals(prefix, logo_dark, display_name)

    return logo_ink, logo_dark, logo_card


def activate_default_seals(persona: str) -> None:
    p = "ron" if persona == "ron" else "ronica"
    # Dark-identity persona: seal.{png,svg} = DARK default, seal-dark.{png,svg} = DARK, seal-light.{png,svg} = LIGHT
    for ext in ("png", "svg"):
        shutil.copy2(ASSETS_DIR / f"seal-{p}-dark.{ext}", ASSETS_DIR / f"seal.{ext}")
        shutil.copy2(ASSETS_DIR / f"seal-{p}-dark.{ext}", ASSETS_DIR / f"seal-dark.{ext}")
        shutil.copy2(ASSETS_DIR / f"seal-{p}-light.{ext}", ASSETS_DIR / f"seal-light.{ext}")


def activate_default_persona(persona: str):
    _require_pillow()
    p = "ron" if persona == "ron" else "ronica"
    for suffix in ["logo.png", "logo-dark.png", "favicon.ico", "apple-touch-icon.png", "badge.png", "badge.svg"]:
        shutil.copy2(ASSETS_DIR / f"{p}-{suffix}", ASSETS_DIR / suffix)
    activate_default_seals(p)
    shutil.copy2(ASSETS_DIR / f"{p}-hero.png", ASSETS_DIR / "hero-character.png")

    logo_dark = Image.open(ASSETS_DIR / f"{p}-logo-dark.png").convert("RGBA")
    for sz in [16, 32, 64, 128, 256, 512]:
        icon_img = crop_square_avatar(logo_dark, sz, with_dark_badge_bg=(sz >= 64))
        icon_img.save(ASSETS_DIR / f"icon-{sz}.png", format="PNG", optimize=True)
    build_icns(logo_dark, ASSETS_DIR / "edgelord.icns")


def main():
    parser = argparse.ArgumentParser(description="Build EdgeLord Ruckus Ronica (Option C, default) and Ruckus Ron (Option A) assets")
    parser.add_argument("--persona", default="ronica", choices=["ronica", "ron"], help="Default persona to populate top-level assets/*")
    parser.add_argument("--seals-only", action="store_true", help="Rebuild only the 512x512 serrated tax-stamp verification seals")
    args = parser.parse_args()
    _require_pillow()

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    if args.seals_only:
        ron_dark = Image.open(ASSETS_DIR / "ron-logo-dark.png").convert("RGBA")
        ronica_dark = Image.open(ASSETS_DIR / "ronica-logo-dark.png").convert("RGBA")
        write_persona_seals("ron", ron_dark, "Ruckus Ron")
        write_persona_seals("ronica", ronica_dark, "Ruckus Ronica")
        activate_default_seals(args.persona)
        print(f"Rebuilt 512x512 serrated tax-stamp verification seals in {ASSETS_DIR} (default: {args.persona}, dark-identity)")
        return

    ron_src = ASSETS_DIR / "ron-hero.png"
    ronica_src = ASSETS_DIR / "ronica-hero.png"

    _, ron_dark, _ = build_persona_files("ron", ron_src, "Ruckus Ron")
    _, ronica_dark, _ = build_persona_files("ronica", ronica_src, "Ruckus Ronica")

    duo = build_duo_hero(ronica_dark, ron_dark)
    duo.save(ASSETS_DIR / "duo-hero.png", format="PNG", optimize=True)

    activate_default_persona(args.persona)
    print(f"Built Ruckus Ronica (Option C) and Ruckus Ron (Option A) asset suites in {ASSETS_DIR} (default: {args.persona})")


if __name__ == "__main__":
    main()
