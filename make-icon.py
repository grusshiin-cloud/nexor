from PIL import Image, ImageDraw, ImageFilter
import math, os

OUT = r"D:\NEXOR\NEXOR.ico"
S = 1024          # workspace
SS = 4            # supersample factor for smooth strokes

def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))

SILVER_L = (245, 247, 250)
SILVER_M = (176, 182, 192)
SILVER_D = (108, 114, 124)
BLACK = (8, 9, 11)

# ---------- base: black rounded square with a soft silver rim ----------
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
r = int(S * 0.235)
d.rounded_rectangle([0, 0, S - 1, S - 1], radius=r, fill=(BLACK[0], BLACK[1], BLACK[2], 255))

# very subtle vertical sheen so black doesn't look flat
sheen = Image.new("RGBA", (S, S), (0, 0, 0, 0))
sd = ImageDraw.Draw(sheen)
for y in range(S):
    t = y / float(S)
    # brighter at top
    a = int(26 * (1.0 - t) ** 1.6)
    if a > 0:
        sd.line([(0, y), (S, y)], fill=(255, 255, 255, a))
sheen.putalpha(Image.composite(sheen.split()[3], Image.new("L", (S, S), 0), img.split()[3]))
img = Image.alpha_composite(img, sheen)

# silver rim
rim = Image.new("RGBA", (S, S), (0, 0, 0, 0))
rd = ImageDraw.Draw(rim)
w = max(2, int(S * 0.007))
rd.rounded_rectangle([w, w, S - 1 - w, S - 1 - w], radius=int(r * 0.96),
                     outline=(150, 156, 166, 150), width=w)
img = Image.alpha_composite(img, rim)

# ---------- the atom: three orbits + N nucleus ----------
W = S * SS
atom = Image.new("RGBA", (W, W), (0, 0, 0, 0))
ad = ImageDraw.Draw(atom)

cx = cy = W / 2.0
orbit_rx = W * 0.335
orbit_ry = W * 0.128
orbit_w = max(2, int(W * 0.0165))

def silver_stroke(im, box, width, angle, alpha):
    """Draw an ellipse outline on its own layer, rotate it, composite back."""
    layer = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    ld = ImageDraw.Draw(layer)
    x0, y0, x1, y1 = box
    ld.ellipse([x0, y0, x1, y1], outline=(210, 215, 223, alpha), width=width)
    # gentle bright edge on top for a metallic feel
    ld.ellipse([x0, y0, x1, y1], outline=(255, 255, 255, int(alpha * 0.35)), width=max(1, width // 3))
    layer = layer.rotate(angle, resample=Image.BICUBIC, center=(cx, cy))
    im.alpha_composite(layer)

for ang in (0, 60, 120):
    box = [cx - orbit_rx, cy - orbit_ry, cx + orbit_rx, cy + orbit_ry]
    silver_stroke(atom, box, orbit_w, ang, 205)

img = Image.alpha_composite(img, atom.resize((S, S), Image.LANCZOS))

# ---------- N nucleus ----------
nuc = Image.new("RGBA", (W, W), (0, 0, 0, 0))
nd = ImageDraw.Draw(nuc)

n_top = W * 0.335
n_bot = W * 0.665
n_left = W * 0.407
n_right = W * 0.593
stroke = int(W * 0.0455)

def vert(x, y0, y1):
    nd.rounded_rectangle([x - stroke // 2, y0, x + stroke // 2, y1],
                         radius=stroke // 2, fill=(238, 241, 245, 255))

vert(n_left, n_top, n_bot)
vert(n_right, n_top, n_bot)
nd.line([(n_left, n_top + stroke * 0.7), (n_right, n_bot - stroke * 0.7)],
        fill=(238, 241, 245, 255), width=int(stroke * 0.95))

# small silver glow behind the nucleus to lift it off the orbits
glow = Image.new("RGBA", (W, W), (0, 0, 0, 0))
gd = ImageDraw.Draw(glow)
gb = W * 0.105
gd.ellipse([cx - gb, cy - gb, cx + gb, cy + gb], fill=(170, 178, 190, 60))
glow = glow.filter(ImageFilter.GaussianBlur(W * 0.028))
nuc = Image.alpha_composite(glow, nuc)

img = Image.alpha_composite(img, nuc.resize((S, S), Image.LANCZOS))

# ---------- supersample down ----------
final = img.resize((512, 512), Image.LANCZOS)
final.save(OUT, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256), (512, 512)])

final.resize((256, 256), Image.LANCZOS).save(r"D:\NEXOR\icon-preview.png")
print("icon written:", OUT, os.path.getsize(OUT), "bytes")