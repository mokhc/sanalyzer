"""Generate installer/sanalyzer.ico — the SAnalyzer app and setup icon.

Build-time helper only; the app itself stays dependency-free.
Regenerate with:  py -3 installer\\make_icon.py   (needs Pillow, dev machine only)
"""
import os

try:
    from PIL import Image, ImageDraw
except ImportError:
    raise SystemExit(
        "Pillow is required to regenerate the icon (py -3 -m pip install pillow). "
        "The checked-in installer/sanalyzer.ico works without it."
    )

SIZE = 1024
TOP = (201, 99, 75)      # #C9634B  brownish-red highlight
BOTTOM = (107, 42, 30)   # #6B2A1E  deep brownish-red
INK = (255, 247, 242)    # #FFF7F2  accent ink


def build():
    img = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))

    # Vertical brownish-red gradient masked to a rounded square.
    grad = Image.new("RGBA", (SIZE, SIZE))
    gd = ImageDraw.Draw(grad)
    for y in range(SIZE):
        t = y / (SIZE - 1)
        gd.line(
            [(0, y), (SIZE, y)],
            fill=(
                round(TOP[0] + (BOTTOM[0] - TOP[0]) * t),
                round(TOP[1] + (BOTTOM[1] - TOP[1]) * t),
                round(TOP[2] + (BOTTOM[2] - TOP[2]) * t),
                255,
            ),
        )
    mask = Image.new("L", (SIZE, SIZE), 0)
    ImageDraw.Draw(mask).rounded_rectangle([36, 36, SIZE - 36, SIZE - 36], radius=196, fill=255)
    img.paste(grad, (0, 0), mask)

    # Shield outline + check mark.
    draw = ImageDraw.Draw(img)
    shield = [(512, 196), (744, 298), (744, 534), (512, 842), (280, 534), (280, 298)]
    inner = [(512, 268), (690, 346), (690, 512), (512, 750), (334, 512), (334, 346)]
    draw.polygon(inner, fill=INK + (34,))
    draw.line(shield + [shield[0]], fill=INK + (255,), width=58, joint="curve")
    check = [(398, 522), (490, 620), (656, 420)]
    draw.line(check, fill=INK + (255,), width=88, joint="curve")
    for x, y in check:
        draw.ellipse([x - 44, y - 44, x + 44, y + 44], fill=INK + (255,))

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sanalyzer.ico")
    img.resize((256, 256), Image.LANCZOS).save(
        out, format="ICO",
        sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (24, 24), (16, 16)],
    )
    print("wrote", out)


if __name__ == "__main__":
    build()
