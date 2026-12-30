"""Draw app.ico: rounded indigo tile with two lifelines and ladder arrows.

Copyright (c) 2026 Nithin Eluvathingal. GPL-3.0 License - see LICENSE.
"""
from pathlib import Path
from PIL import Image, ImageDraw

S = 512
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.rounded_rectangle((16, 16, S - 16, S - 16), radius=110, fill=(59, 91, 219))
W = (255, 255, 255)
for x in (150, 362):
    d.line((x, 110, x, 402), fill=W, width=26)
d.line((150, 200, 340, 200), fill=W, width=20)
d.polygon([(362, 200), (318, 170), (318, 230)], fill=W)
d.line((172, 312, 362, 312), fill=(140, 233, 233), width=20)
d.polygon([(150, 312), (194, 282), (194, 342)], fill=(140, 233, 233))
d.ellipse((330, 380, 410, 460), fill=(217, 48, 37), outline=W, width=10)
d.rectangle((365, 397, 375, 428), fill=W)
d.rectangle((365, 436, 375, 446), fill=W)
out = Path(__file__).resolve().parent.parent / "app.ico"
img.save(out, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("wrote", out)
