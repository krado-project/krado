# Authorization signature (D152): interpretations made by `check_authsig_vectors.py`

Written from spec 01 §1.2 ("Authorization signature"), 02 §2.8 and 07 §7.14 only. The vector
file `crates/kd-core/tests/vectors/authsig.json` matches all of the readings below (all 83
comparisons pass). None of them is a disagreement with the vectors. They are points where the
spec text leaves the choice open, and the vectors settled it.

1. **Level index of `N(l, a, b)`.** The spec says "`l < 20` the level" and "the verifier hashes
   up `h` levels". Read as: `l` is the level of the children, so leaves are at level 0, and the
   node combining two leaves uses `l = 0`. The root of a height-`h` tree is made with
   `l = h − 1`. This is the only reading consistent with `l < 20` and `h ≤ 20`. Suggested spec
   wording: "`l` the level of `a` and `b` (leaves are level 0)".
2. **Path direction.** "hashes up `h` levels by the bits of `q`" is read as: at level `l`,
   bit `l` of `q` (least significant first). Bit 0 means the current node is the left input,
   `N(l, cur, path_l)`. Bit 1 means `N(l, path_l, cur)`. `path_l` is the sibling at level `l`.
   The spec does not state the bit order or which side the current node takes.
3. **`+ acc_t` in the leaf compression** is read as element-wise addition mod `p` of two
   8-element vectors (feed-forward). The spec does not say so explicitly.
4. **Decoder strictness.** The verifier here treats these signatures as invalid: `h > 20`
   (H_MAX, 02 §2.8), `q ≥ 2^h` (01 §1.2 "with `q < 2^h`"), a length different from
   `4 + 1 + 16 + 152·32 + 32·h`, and any 4-byte element `≥ p` (01 §1.2 states these rules for
   decoders). Each key's `malformed` list exercises them: a trailing byte, a truncation, `h = 21`
   (padded to its length), `q = 2^h`, and `ρ[0] + p` in place of `ρ[0]`. The trailing byte and the
   non-canonical element are encodings of a valid signature that a lax decoder would accept;
   the vector generator asserts that `Signature::from_bytes` rejects every one, and this checker
   that its own decoder does.
5. **Accounts: `d`.** The file gives `d` as an input, and `pd = H(DS_PD, ok ‖ d)` is checked
   with it. `d` is not the subaddress-0 diversifier `KDF_F("div", view_a, 0, 4)`; it appears
   to be arbitrary test data. Nothing in 02 §2.8 is affected.
