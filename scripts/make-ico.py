#!/usr/bin/env python3
"""Rebuilds the Windows icon assets/logo/krado.ico from the logo in assets/logo.

    python3 -I scripts/make-ico.py

First renders krado-48.png from krado-small.svg with `rsvg-convert -w 48 -h 48` (the one size
the logo set does not ship; assets/logo/README.md), then packs the six sizes 16, 32, 48, 64,
128 and 256 px as PNG-compressed entries (read by Windows Vista and later), taken unchanged from
assets/logo/krado-<size>.png. Run it after every change of the logo. kd-buildinfo links the ICO
into the Windows executables.
"""
import os
import struct
import subprocess
import sys

SIZES = (16, 32, 48, 64, 128, 256)
LOGO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets", "logo")


def png_size(data, name):
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        sys.exit(f"{name}: not a PNG file")
    return struct.unpack(">II", data[16:24])


def main():
    small = os.path.join(LOGO, "krado-small.svg")
    out48 = os.path.join(LOGO, "krado-48.png")
    try:
        subprocess.run(["rsvg-convert", "-w", "48", "-h", "48", "-o", out48, small], check=True)
    except (OSError, subprocess.CalledProcessError) as e:
        sys.exit(f"rsvg-convert (librsvg) failed for {small}: {e}")
    images = []
    for s in SIZES:
        name = os.path.join(LOGO, f"krado-{s}.png")
        with open(name, "rb") as f:
            data = f.read()
        if png_size(data, name) != (s, s):
            sys.exit(f"{name}: not {s}x{s}")
        images.append((s, data))
    out = bytearray(struct.pack("<HHH", 0, 1, len(images)))
    offset = 6 + 16 * len(images)
    for s, data in images:
        dim = 0 if s == 256 else s  # 0 stands for 256 in an ICO directory entry
        out += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    for _, data in images:
        out += data
    with open(os.path.join(LOGO, "krado.ico"), "wb") as f:
        f.write(out)


if __name__ == "__main__":
    main()
