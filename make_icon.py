"""Zero-dependency analytical SDF 512x512 PNG Store icon generator for Mycelia Actor #1."""
from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path


def clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else (hi if v > hi else v)


def blend(bg: tuple[float, float, float], fg: tuple[float, float, float], a: float) -> tuple[float, float, float]:
    a = clamp(a)
    inv = 1.0 - a
    return (bg[0] * inv + fg[0] * a, bg[1] * inv + fg[1] * a, bg[2] * inv + fg[2] * a)


def sd_seg(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    d2 = vx * vx + vy * vy
    t = clamp((wx * vx + wy * vy) / d2) if d2 else 0.0
    return math.hypot(wx - t * vx, wy - t * vy)


def sd_rbox(px: float, py: float, cx: float, cy: float, hw: float, hh: float, r: float) -> float:
    qx = abs(px - cx) - (hw - r)
    qy = abs(py - cy) - (hh - r)
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r


def png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def generate_icon(out_path: Path, size: int = 512) -> None:
    rows = bytearray()
    cx, cy = 242.0, 270.0
    bx, by = 372.0, 142.0

    for y in range(size):
        rows.append(0)
        py = y + 0.5
        for x in range(size):
            px = x + 0.5
            # 1. Deep slate-navy background + radial cyan/emerald ambient glow
            rg = clamp(1.0 - math.hypot(px - 256.0, py - 256.0) / 340.0)
            col = (9.0 + 14.0 * rg * rg, 15.0 + 34.0 * rg * rg, 28.0 + 56.0 * rg * rg)

            # 2. Subtle inner rounded frame border
            d_frame = abs(sd_rbox(px, py, 256.0, 256.0, 224.0, 224.0, 64.0)) - 1.5
            col = blend(col, (34.0, 62.0, 96.0), clamp(0.5 - d_frame) * 0.65)

            # 3. Domain radar sweep glow + concentric rings
            dx, dy = px - cx, py - cy
            dist_c = math.hypot(dx, dy)
            if dist_c < 156.0:
                ang = (math.degrees(math.atan2(dy, dx)) + 360.0) % 360.0
                if 275.0 <= ang <= 355.0:
                    sweep = ((ang - 275.0) / 80.0) * (1.0 - dist_c / 156.0)
                    col = blend(col, (6.0, 182.0, 212.0), sweep * 0.34)

            d_r1 = abs(dist_c - 154.0) - 5.0
            col = blend(col, (14.0, 165.0, 233.0), clamp(0.6 - d_r1) * 0.92)
            d_r2 = abs(dist_c - 108.0) - 2.2
            col = blend(col, (20.0, 184.0, 166.0), clamp(0.6 - d_r2) * 0.50)

            # 4. Ascending 3-bar lead-spend signal core (cyan -> teal -> emerald)
            bars = [
                (cx - 48.0, cy + 26.0, 16.0, 38.0, (56.0, 189.0, 248.0)),
                (cx, cy + 8.0, 16.0, 56.0, (45.0, 212.0, 191.0)),
                (cx + 48.0, cy - 14.0, 16.0, 78.0, (52.0, 211.0, 153.0)),
            ]
            for bcx, bcy, bhw, bhh, bcol in bars:
                db = sd_rbox(px, py, bcx, bcy, bhw, bhh, 12.0)
                col = blend(col, bcol, clamp(0.6 - db))

            # 5. Top-right dark halo cutout + emerald verified badge + crisp white checkmark
            dist_b = math.hypot(px - bx, py - by)
            col = blend(col, (9.0, 15.0, 28.0), clamp(0.6 - (dist_b - 70.0)))
            col = blend(col, (16.0, 185.0, 129.0), clamp(0.6 - (dist_b - 58.0)))
            d_chk = min(
                sd_seg(px, py, bx - 25.0, by + 2.0, bx - 6.0, by + 21.0),
                sd_seg(px, py, bx - 6.0, by + 21.0, bx + 28.0, by - 16.0),
            ) - 9.5
            col = blend(col, (255.0, 255.0, 255.0), clamp(0.6 - d_chk))

            rows.extend((int(clamp(col[0], 0, 255)), int(clamp(col[1], 0, 255)), int(clamp(col[2], 0, 255))))

    sig = bytes([137, 80, 78, 71, 13, 10, 26, 10])
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    png = sig + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + png_chunk(b"IEND", b"")
    out_path.write_bytes(png)
    print(f"Wrote {out_path} ({len(png):,} bytes)")


if __name__ == "__main__":
    generate_icon(Path(__file__).with_name("store_icon_512.png"))
