# NEXOR installer graphics generator
# Produces: setup-icon.ico, wizard-bg.bmp (164x314 left banner), wizard-small.bmp (55x58)
# All in NEXOR style: black + silver atom. Sizes follow Inno Setup requirements.
from PIL import Image, ImageDraw, ImageFilter
import math, os

OUT = r"D:\NEXOR\installer"
os.makedirs(OUT, exist_ok=True)

SILVER_L = (245, 247, 250)
SILVER_M = (176, 182, 192)
SILVER_D = (108, 114, 124)
BLACK = (9, 10, 12)

SS = 4  # supersample factor

def draw_atom(size, orbit_w_scale=0.016, n_scale=1.0, alpha=210, tilt=-14):
    """Return RGBA image of the atom (orbits + N) at given square size."""
    W = size * SS
    atom = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    ad = ImageDraw.Draw(atom)
    cx = cy = W / 2.0
    orbit_rx = W * 0.46
    orbit_ry = W * 0.175
    orbit_w = max(2, int(W * orbit_w_scale))

    def silver_stroke(im, box, width, angle, a):
        layer = Image.new("RGBA", (W, W), (0, 0, 0, 0))
        ld = ImageDraw.Draw(layer)
        x0, y0, x1, y1 = box
        ld.ellipse([x0, y0, x1, y1], outline=(210, 215, 223, a), width=width)
        ld.ellipse([x0, y0, x1, y1], outline=(255, 255, 255, int(a * 0.4)), width=max(1, width // 3))
        layer = layer.rotate(angle, resample=Image.BICUBIC, center=(cx, cy))
        im.alpha_composite(layer)

    for ang in (0, 60, 120):
        box = [cx - orbit_rx, cy - orbit_ry, cx + orbit_rx, cy + orbit_ry]
        silver_stroke(atom, box, orbit_w, ang + tilt, alpha)

    # N nucleus
    nuc = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    nd = ImageDraw.Draw(nuc)
    s = n_scale
    n_top = cy - W * 0.165 * s
    n_bot = cy + W * 0.165 * s
    n_left = cx - W * 0.093 * s
    n_right = cx + W * 0.093 * s
    stroke = max(2, int(W * 0.0455 * s))

    def vert(x, y0, y1):
        nd.rounded_rectangle([x - stroke // 2, y0, x + stroke // 2, y1],
                             radius=stroke // 2, fill=(238, 241, 245, 255))

    vert(n_left, n_top, n_bot)
    vert(n_right, n_top, n_bot)
    nd.line([(n_left, n_top + stroke * 0.7), (n_right, n_bot - stroke * 0.7)],
            fill=(238, 241, 245, 255), width=max(1, int(stroke * 0.95)))

    glow = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gb = W * 0.14 * s
    gd.ellipse([cx - gb, cy - gb, cx + gb, cy + gb], fill=(170, 178, 190, 70))
    glow = glow.filter(ImageFilter.GaussianBlur(W * 0.03))
    nuc = Image.alpha_composite(glow, nuc)
    atom.alpha_composite(nuc)

    return atom.resize((size, size), Image.LANCZOS)

# ================= setup icon =================
S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
r = int(S * 0.235)
d.rounded_rectangle([0, 0, S - 1, S - 1], radius=r, fill=(BLACK[0], BLACK[1], BLACK[2], 255))
sheen = Image.new("RGBA", (S, S), (0, 0, 0, 0))
sd = ImageDraw.Draw(sheen)
for y in range(S):
    t = y / float(S)
    a = int(26 * (1.0 - t) ** 1.6)
    if a > 0:
        sd.line([(0, y), (S, y)], fill=(255, 255, 255, a))
sheen.putalpha(Image.composite(sheen.split()[3], Image.new("L", (S, S), 0), img.split()[3]))
img = Image.alpha_composite(img, sheen)
rim = Image.new("RGBA", (S, S), (0, 0, 0, 0))
rd = ImageDraw.Draw(rim)
w = max(2, int(S * 0.007))
rd.rounded_rectangle([w, w, S - 1 - w, S - 1 - w], radius=int(r * 0.96),
                     outline=(150, 156, 166, 150), width=w)
img = Image.alpha_composite(img, rim)
img = Image.alpha_composite(img, draw_atom(S, orbit_w_scale=0.016, n_scale=1.0, alpha=215))
final = img.resize((512, 512), Image.LANCZOS)
final.save(os.path.join(OUT, "setup-icon.ico"),
           sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256), (512, 512)])
print("setup icon done")

# ================= big wizard banner (left side, 164 x 314) =================
BW, BH = 164 * 3, 314 * 3   # 3x, then downsample
banner = Image.new("RGBA", (BW, BH), (0, 0, 0, 0))
bd = ImageDraw.Draw(banner)
# vertical gradient black -> slightly lighter
for y in range(BH):
    t = y / float(BH)
    c = lerp((12, 13, 16), (7, 8, 10), t) if False else (int(12 - 5 * t), int(13 - 5 * t), int(16 - 6 * t))
    bd.line([(0, y), (BW, y)], fill=(c[0], c[1], c[2], 255))
# subtle silver sheen from top
for y in range(int(BH * 0.5)):
    a = int(30 * (1.0 - y / (BH * 0.5)) ** 2)
    bd.line([(0, y), (BW, y)], fill=(220, 226, 234, a))
# big atom watermark centered, tuned to stay subtle behind the banner
atom_big = draw_atom(1150, orbit_w_scale=0.013, n_scale=1.0, alpha=150, tilt=-14)
ax = (BW - atom_big.width) // 2
ay = (BH - atom_big.height) // 2 - 10
banner.alpha_composite(atom_big, (ax, ay))
# thin silver border on right edge
for x in range(2):
    bd.line([(BW - 1 - x, 0), (BW - 1 - x, BH)], fill=(170, 176, 186, 120))
banner_rgb = Image.new("RGB", (BW, BH), (9, 10, 12))
banner_rgb.paste(banner, (0, 0), banner)
banner_rgb = banner_rgb.resize((164, 314), Image.LANCZOS)
banner_rgb.save(os.path.join(OUT, "wizard-bg.bmp"))
print("wizard banner done")

# ================= small wizard image (top-right, 55 x 58) =================
SW, SH = 55 * 3, 58 * 3
small = Image.new("RGBA", (SW, SH), (0, 0, 0, 0))
smd = ImageDraw.Draw(small)
# dark rounded plate
sr = int(SW * 0.18)
smd.rounded_rectangle([0, 0, SW - 1, SH - 1], radius=sr, fill=(11, 12, 15, 255))
# atom centered, no N nucleus overlap issue: use slightly larger N
atom_small = draw_atom(SW, orbit_w_scale=0.020, n_scale=0.92, alpha=235, tilt=-14)
small.alpha_composite(atom_small, (0, (SH - SW) // 2))
small_rgb = Image.new("RGB", (SW, SH), (9, 10, 12))
small_rgb.paste(small, (0, 0), small)
small_rgb = small_rgb.resize((55, 58), Image.LANCZOS)
small_rgb.save(os.path.join(OUT, "wizard-small.bmp"))
print("small image done")

print("ALL GRAPHICS DONE ->", OUT)
