"""Draw the plugin's original padlock icon at 4x and downsample it."""

from pathlib import Path

from PIL import Image, ImageDraw


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "icon.png"
PREVIEW = Path(__file__).resolve().parents[2] / ".tools" / "local-password-gate-icon-36.png"
SCALE = 4
SIZE = 256 * SCALE


def box(left, top, right, bottom):
    return tuple(round(value * SCALE) for value in (left, top, right, bottom))


def width(value):
    return round(value * SCALE)


def radius(value):
    return round(value * SCALE)


canvas = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))

# The shackle sits behind the body. It is a single rounded outline, with a
# transparent hole so the icon remains clean on both light and dark tiles.
shackle_mask = Image.new("L", (SIZE, SIZE), 0)
ImageDraw.Draw(shackle_mask).rounded_rectangle(
    box(84, 38, 172, 156),
    radius=radius(44),
    outline=255,
    width=width(26),
)
shackle = Image.new("RGBA", (SIZE, SIZE), (41, 75, 117, 255))
canvas.paste(shackle, mask=shackle_mask)

# Wide rounded padlock body.
body = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
ImageDraw.Draw(body).rounded_rectangle(
    box(44, 108, 212, 226),
    radius=radius(36),
    fill=(49, 91, 143, 255),
)
canvas.alpha_composite(body)

# Transparent keyhole: round top plus a short tapered stem.
cutout = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
cutout_draw = ImageDraw.Draw(cutout)
cutout_draw.ellipse(box(115, 143, 141, 169), fill=(255, 255, 255, 255))
cutout_draw.rounded_rectangle(box(120, 164, 136, 194), radius=radius(7), fill=(255, 255, 255, 255))
cutout_alpha = cutout.getchannel("A")
canvas.putalpha(Image.composite(Image.new("L", (SIZE, SIZE), 0), canvas.getchannel("A"), cutout_alpha))

icon = canvas.resize((256, 256), Image.Resampling.LANCZOS)
icon.save(OUTPUT, format="PNG", optimize=True)

PREVIEW.parent.mkdir(parents=True, exist_ok=True)
icon.resize((36, 36), Image.Resampling.LANCZOS).save(PREVIEW, format="PNG")

print(f"wrote {OUTPUT} ({OUTPUT.stat().st_size} bytes)")
print(f"wrote {PREVIEW.name} ({PREVIEW.stat().st_size} bytes)")
