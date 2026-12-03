# krado logo

The krado (XKD) mark: the letter K in superposition (a solid K and its periwinkle outline shifted to the right) on a heavy-hex qubit lattice, on a dark coin.

| File | Use |
|---|---|
| `krado.svg` | the mark, 128 px and larger |
| `krado-small.svg` | simplified mark (coarser lattice) for 64 px and smaller: favicon, tray icon, small icon sizes |
| `krado-{512,256,128}.png` | renders of `krado.svg` |
| `krado-{64,48,32,16}.png` | renders of `krado-small.svg` |
| `krado.ico` | Windows icon of the executables: the PNGs of 16, 32, 48, 64, 128 and 256 px as PNG entries, rebuilt with `python3 -I scripts/make-ico.py` (renders `krado-48.png`, then packs) after every change of the logo; linked into every `.exe` by `crates/kd-buildinfo` |

Colours: coin `#0c0d10`, lattice `#4d5b99` / `#23252b`, letter `#d6d2c4`, outline K `#9db0ff`. Flat colours only.
The PNGs are rendered with `rsvg-convert -w N -h N <svg>`.
