#!/usr/bin/env python3
"""
Builds the official EdgeLord asset suite for its two switchable personas:
  - Ruckus Ron (Option A: Hoodie & Cyber-Shades Red-Teamer) -> assets/ron-* (and default assets/*)
  - Ruckus Ronica (Option C: Cyberpunk Undercut & Chaos Goggles) -> assets/ronica-*
  - Dual-persona hero showcase -> assets/duo-hero.png

Matches NeckBeard's exact specifications:
  - logo.png / logo-dark.png: 677x845 RGBA (pure black ink alpha vs. smooth radial die-cut white sticker halo)
  - favicon.ico: Multi-resolution 16x16, 32x32, 48x48 RGBA Windows ICO
  - edgelord.icns: Native macOS app icon bundle + apple-touch-icon.png (180x180) + icon-16..512.png
  - badge.svg (456x28) & badge.png (912x56 Retina)
  - seal.svg (380x182, viewBox 0 0 660 316) & seal.png (660x316)
"""

from __future__ import annotations

import argparse
import base64
import io
import os
import re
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
XML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)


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
    for match in XML_COMMENT_RE.finditer(svg_text):
        validate_xml_comment(match.group(1))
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


def build_seal(logo_dark: Image.Image, tagline_persona: str = "Ruckus Ronnie") -> tuple[Image.Image, str]:
    _require_pillow()
    W, H = 660, 316
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    d.rounded_rectangle([3, 3, W - 4, H - 4], radius=22, fill=(10, 14, 12, 255), outline=(34, 197, 94, 255), width=3)
    d.rounded_rectangle([11, 11, W - 12, H - 12], radius=16, fill=(14, 20, 17, 255), outline=(245, 158, 11, 110), width=1)
    d.rounded_rectangle([15, 15, W - 16, 61], radius=13, fill=(19, 31, 24, 255))

    font_header = load_mono_font(18, bold=True)
    font_title = load_mono_font(18, bold=True)
    font_item = load_mono_font(12, bold=False)
    font_pill = load_mono_font(13, bold=True)
    font_foot_link = load_mono_font(13, bold=True)
    font_foot = load_mono_font(12, bold=False)

    d.text((28, 28), "★ STRESS-TESTED & HARDENED WITH EDGELORD ★", fill=(34, 197, 94, 255), font=font_header)
    d.ellipse([610, 29, 628, 47], fill=(239, 68, 68, 255))

    alpha = logo_dark.getchannel("A")
    bbox = alpha.getbbox() or (0, 0, logo_dark.width, logo_dark.height)
    cropped = logo_dark.crop(bbox)
    max_mw, max_mh = 142, 176
    scale = min(max_mw / cropped.width, max_mh / cropped.height)
    mw = max(1, int(round(cropped.width * scale)))
    mh = max(1, int(round(cropped.height * scale)))
    mascot = cropped.resize((mw, mh), Image.Resampling.LANCZOS)
    img.alpha_composite(mascot, (22 + (max_mw - mw) // 2, 76 + (max_mh - mh) // 2))

    rx = 178
    d.text((rx, 74), "REAL-WORLD STRESS & EDGE-CASE CHECKED", fill=(238, 242, 239, 255), font=font_title)

    bullets = [
        "✓ Bad Inputs Blocked: weird text, files & links handled",
        "✓ Rush-Hour Ready: 0 double-charges or scrambled data",
        "✓ Private Data Stays Private: strict account guardrails",
        "✓ Tested for Real: proven on live features, 0 shortcuts",
    ]
    by = 108
    for b in bullets:
        d.text((rx, by), b, fill=(196, 212, 202, 255), font=font_item)
        by += 25

    d.rounded_rectangle([rx, 214, W - 26, 252], radius=9, fill=(24, 28, 18, 255), outline=(245, 158, 11, 230), width=2)
    d.text((rx + 14, 226), "CHECKED: TOUGH INPUTS · RUSH TRAFFIC · SAFE DEFAULTS", fill=(245, 158, 11, 255), font=font_pill)

    d.line([(26, 272), (W - 26, 272)], fill=(34, 197, 94, 90), width=1)
    d.text((28, 283), "openasocket/EdgeLord", fill=(56, 189, 248, 255), font=font_foot_link)
    d.text((198, 284), "· Pushed to the edge before your users find bugs", fill=(142, 154, 146, 255), font=font_foot)

    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    aria_label = "Stress-Tested and Hardened with EdgeLord: Tough Inputs, Rush Traffic, Safe Defaults"
    title_text = "Stress-Tested & Hardened with EdgeLord — Real-World Stress & Edge-Case Checked"
    href_value = f"data:image/png;base64,{b64}"
    svg = (
        f'<svg xmlns={xml_quoteattr("http://www.w3.org/2000/svg")} '
        f'width={xml_quoteattr("380")} height={xml_quoteattr("182")} viewBox={xml_quoteattr("0 0 660 316")} '
        f'role={xml_quoteattr("img")} aria-label={xml_quoteattr(aria_label)}>\n'
        f"  <title>{xml_escape(title_text)}</title>\n"
        f'  <image href={xml_quoteattr(href_value)} x={xml_quoteattr("0")} y={xml_quoteattr("0")} '
        f'width={xml_quoteattr("660")} height={xml_quoteattr("316")}/>\n'
        "</svg>\n"
    )
    return img, validate_svg_xml(svg, label="seal.svg")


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

    seal_img, seal_svg = build_seal(logo_dark, tagline_persona=display_name)
    seal_img.save(ASSETS_DIR / f"{prefix}-seal.png", format="PNG", optimize=True)
    (ASSETS_DIR / f"{prefix}-seal.svg").write_text(
        validate_svg_xml(seal_svg, label=f"{prefix}-seal.svg"), encoding="utf-8"
    )

    return logo_ink, logo_dark, logo_card


def activate_default_persona(persona: str):
    _require_pillow()
    p = "ron" if persona == "ron" else "ronica"
    for suffix in ["logo.png", "logo-dark.png", "favicon.ico", "apple-touch-icon.png", "badge.png", "badge.svg", "seal.png", "seal.svg"]:
        shutil.copy2(ASSETS_DIR / f"{p}-{suffix}", ASSETS_DIR / suffix)
    shutil.copy2(ASSETS_DIR / f"{p}-hero.png", ASSETS_DIR / "hero-character.png")

    logo_dark = Image.open(ASSETS_DIR / f"{p}-logo-dark.png").convert("RGBA")
    for sz in [16, 32, 64, 128, 256, 512]:
        icon_img = crop_square_avatar(logo_dark, sz, with_dark_badge_bg=(sz >= 64))
        icon_img.save(ASSETS_DIR / f"icon-{sz}.png", format="PNG", optimize=True)
    build_icns(logo_dark, ASSETS_DIR / "edgelord.icns")


def main():
    parser = argparse.ArgumentParser(description="Build EdgeLord Ruckus Ronica (Option C, default) and Ruckus Ron (Option A) assets")
    parser.add_argument("--persona", default="ronica", choices=["ronica", "ron"], help="Default persona to populate top-level assets/*")
    args = parser.parse_args()
    _require_pillow()

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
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
