#!/usr/bin/env python3
"""Draws tab's app icons. Standard library only - run it to rebuild icons/.

    python3 make_icons.py

The mark is a bill split three ways: one circle, three coloured wedges, gaps
cut between them. It reads at 48px on a home screen, which a wordmark wouldn't.

Everything is drawn 4x oversampled and averaged down, because these are round
shapes on a small canvas and hard pixel edges would look obviously homemade.
Icons are full-bleed rather than rounded: `maskable` means the platform applies
its own mask (circle on Android, squircle on iOS), so the art has to fill the
square and keep anything important inside the middle 80%.
"""

import math
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "icons")

BG = (0x13, 0x5C, 0x48)          # forest-green Tab mark
WEDGES = [
    (0xBA, 0xEA, 0xCB),          # pale mint
    (0x70, 0xCC, 0xA5),          # --green
    (0xF9, 0xC8, 0x8A),          # apricot
]

SS = 4                            # supersampling factor per axis
RADIUS = 0.295                    # wedge radius as a fraction of the canvas
EXPLODE = 0.038                   # how far each wedge slides out from the middle

# RADIUS + EXPLODE stays under 0.40, which keeps the whole mark inside the
# middle 80% that a maskable icon is allowed to rely on.


def color_at(x, y, size):
    """Colour of the image at a point, in canvas coordinates.

    Each wedge is drawn as its own circle sector shifted outward along its own
    bisector. Pushing them apart, rather than just cutting gaps in one pie, is
    what makes the mark read as a bill being divided instead of a chart.
    """
    cx = cy = size / 2.0
    for i in range(3):
        start = i * 120.0
        # Angles run clockwise from 12 o'clock, so wedge one starts at the top.
        bisector = math.radians(start + 60.0)
        ox = math.sin(bisector) * EXPLODE * size
        oy = -math.cos(bisector) * EXPLODE * size

        dx, dy = x - cx - ox, y - cy - oy
        if math.hypot(dx, dy) > RADIUS * size:
            continue
        ang = (math.degrees(math.atan2(dx, -dy))) % 360.0
        if start <= ang < start + 120.0:
            return WEDGES[i]
    return BG


def render(size):
    rows = []
    inv = 1.0 / (SS * SS)
    for py in range(size):
        row = bytearray()
        for px in range(size):
            r = g = b = 0
            for sy in range(SS):
                y = py + (sy + 0.5) / SS
                for sx in range(SS):
                    x = px + (sx + 0.5) / SS
                    c = color_at(x, y, size)
                    r += c[0]; g += c[1]; b += c[2]
            row += bytes((int(r * inv + 0.5), int(g * inv + 0.5), int(b * inv + 0.5)))
        rows.append(row)
    return rows


def write_png(path, size, rows):
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    # filter byte 0 (None) in front of every scanline - these are flat colour
    # fields, so a smarter filter would buy almost nothing
    raw = b"".join(b"\x00" + bytes(r) for r in rows)
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 9))
           + chunk(b"IEND", b""))
    with open(path, "wb") as f:
        f.write(png)
    return len(png)


def main():
    os.makedirs(OUT, exist_ok=True)
    for size in (192, 512):
        path = os.path.join(OUT, "%d.png" % size)
        written = write_png(path, size, render(size))
        print("wrote %s (%d x %d, %d bytes)" % (path, size, size, written))


if __name__ == "__main__":
    main()
