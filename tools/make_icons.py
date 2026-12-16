"""Draws the FlowLink icon (two linked rings on a blue-violet tile) with no third-party libs.

Writes:
  windows/FlowLink.ico                       (16/24/32/48 as DIB, 256 as PNG)
  android/res/mipmap-*/ic_launcher.png
  android/res/drawable/ic_stat.png           (white silhouette for the status bar)
"""
import math, os, struct, sys, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def render(size, tile=True, mono=False):
    ss = 4 if size <= 64 else 2
    px = []
    rings = [(0.385, 0.5), (0.615, 0.5)]
    r_mid, half_w = 0.175, 0.052
    for y in range(size):
        row = []
        for x in range(size):
            acc_tile = acc_ring = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    u = (x + (sx + 0.5) / ss) / size
                    v = (y + (sy + 0.5) / ss) / size
                    # rounded square
                    m, rad = 0.04, 0.22
                    qx = max(abs(u - 0.5) - (0.5 - m - rad), 0)
                    qy = max(abs(v - 0.5) - (0.5 - m - rad), 0)
                    if math.hypot(qx, qy) <= rad:
                        acc_tile += 1
                    for cx, cy in rings:
                        if abs(math.hypot(u - cx, v - cy) - r_mid) <= half_w:
                            acc_ring += 1
                            break
            n = ss * ss
            t, ring = acc_tile / n, acc_ring / n
            if mono:
                row.append((255, 255, 255, int(255 * ring)))
                continue
            g = (x + y) / (2 * size)
            br, bg, bb = int(37 + (124 - 37) * g), int(99 + (58 - 99) * g), int(235 + (237 - 235) * g)
            if not tile:
                t = 1.0
            r = int(br * (1 - ring) + 255 * ring)
            gg = int(bg * (1 - ring) + 255 * ring)
            b = int(bb * (1 - ring) + 255 * ring)
            row.append((r, gg, b, int(255 * t)))
        px.append(row)
    return px


def png(px):
    h, w = len(px), len(px[0])
    raw = b"".join(b"\x00" + bytes(c for p in row for c in p) for row in px)

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def dib(px):
    h, w = len(px), len(px[0])
    hdr = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    xor = b"".join(bytes((p[2], p[1], p[0], p[3])) for row in reversed(px) for p in row)
    stride = ((w + 31) // 32) * 4
    andm = b"\x00" * (stride * h)
    return hdr + xor + andm


def ico(entries):
    out = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    blobs = []
    for size, data in entries:
        d = 0 if size >= 256 else size
        out += struct.pack("<BBBBHHII", d, d, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
        blobs.append(data)
    return out + b"".join(blobs)


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def main():
    entries = [(s, dib(render(s))) for s in (16, 24, 32, 48)] + [(256, png(render(256)))]
    write(os.path.join(ROOT, "windows", "FlowLink.ico"), ico(entries))
    for name, s in (("mdpi", 48), ("hdpi", 72), ("xhdpi", 96), ("xxhdpi", 144), ("xxxhdpi", 192)):
        write(os.path.join(ROOT, "android", "res", "mipmap-" + name, "ic_launcher.png"), png(render(s)))
    write(os.path.join(ROOT, "android", "res", "drawable-nodpi", "ic_stat.png"), png(render(96, mono=True)))
    print("icons written")


if __name__ == "__main__":
    sys.exit(main())
