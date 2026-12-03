#!/usr/bin/env python3
"""Write a regenerated `VK_C` into the consensus constants and the Python reference.

Usage: python3 -I scripts/set_vk_c.py KEYGEN_OUTPUT

Reads the `pub const VK_C: [u8; 48] = [...];` line that `epoch-tool keygen` prints and writes it
into `crates/kd-consensus/src/params.rs` and, as twelve little-endian u32 field elements, into
`refimpl/kd_ref/epoch.py` (both must hold the same `VK_C`, 04 §4.5.5).
"""
import re
import sys

out = open(sys.argv[1]).read()
m = re.search(r"pub const VK_C: \[u8; 48\] = \[([^\]]*)\];", out)
if not m:
    sys.exit("no VK_C line in the keygen output")
vals = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))]
if len(vals) != 48:
    sys.exit("VK_C must have 48 bytes")
b = bytes(vals)

p = "crates/kd-consensus/src/params.rs"
s = open(p).read()
arr = ", ".join(f"0x{x:02x}" for x in b)
s2, n = re.subn(r"pub const VK_C: \[u8; 48\] = \[[^\]]*\];", f"pub const VK_C: [u8; 48] = [{arr}];", s)
if n != 1:
    sys.exit("params.rs: VK_C not found")
open(p, "w").write(s2)

els = [int.from_bytes(b[i:i + 4], "little") for i in range(0, 48, 4)]
p = "refimpl/kd_ref/epoch.py"
s = open(p).read()
body = ", ".join(str(e) for e in els[:7]) + ",\n        " + ", ".join(str(e) for e in els[7:])
s2, n = re.subn(r"VK_C = \([^)]*\)", f"VK_C = ({body})", s)
if n != 1:
    sys.exit("epoch.py: VK_C not found")
open(p, "w").write(s2)
print("VK_C", b.hex())
