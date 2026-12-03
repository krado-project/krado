# Ambiguities found while implementing M1b from the spec (refimpl/kd_ref)

Sources: `spec/01-primitives.md` §1.1–1.3 and §1.6, `spec/02-keys-addresses.md`,
`spec/03-transactions.md`, `spec/04-circuit.md` §4.2/§4.5, `spec/05-consensus.md` §5.3, and the
data file `crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json` (until D191 the
Poseidon2 file `poseidon2_koalabear_w24_constants.json`). The Rust code
under `crates/` was not read. Implementation: `kd_ref/poseidon1.py`, `kd_ref/protocol.py`;
checker: `check_m1b_vectors.py`.

**Result against `crates/kd-core/tests/vectors/m1b.json`: every section matches.** None of the
readings below differ from the vectors. Each one is a place where the spec text alone allows
more than one reading; the vectors now fix the choice listed. Points marked **[spec fix]** are
ones where adding a sentence to the spec would help.

## Permutation (01 §1.2; Poseidon1 since D191)

1. **Round structure.** Spec 01 §1.2 states the textbook round order (no linear layer before
   the first round; 4 full, 23 partial, 4 full rounds; every round adds 24 constants; one MDS
   matrix `M` in every round) and the JSON `structure` field repeats it. The file's own test
   vectors and the `permutation` entries of m1b.json all match.
2. **The matrix** is the Cauchy matrix `M[i][j] = 1/(x_i + y_j)` of the file's `x`, `y` (the
   authors' reference instance, D191); `y = M · x` with `M` read row by row. (In the first D191
   draft it was Plonky3's circulant, given by its first row.)
3. **Round constants and Cauchy points.** `kd_ref.poseidon1` re-generates the 31 × 24 constants
   (rejection-sampled) and then the 48 Cauchy points (reduced mod p, as the authors' script does)
   from the Grain LFSR of the Poseidon paper and refuses a file that differs. They agree.
4. *(Before D191, Poseidon2: the initial `M_E` layer came only from the file's `structure`
   field; `M4` was Plonky3's `MDSMat4`; the internal diagonal was checked against its symbolic
   form.)*

## Hs / H2 (01 §1.2)

4. **`len(x)` counts field elements** (not bytes) and is absorbed as one element. Inputs are
   exact element sequences: `ok` absorbs `[0] ‖ ak ‖ nk` (len 17), `cm` absorbs
   `pd ‖ limbs(v) ‖ rho ‖ rcm` (len 28), `rho_out` absorbs `nf_0 ‖ [j]` (len 9).
5. **Block boundary.** `[len] ‖ x` of exactly 14 elements (len(x) = 13) takes **one**
   permutation, with no extra padding block; 15 elements take two. Padding is plain zeros with
   no `10*` marker. That is injective only because `len` is absorbed first. The vectors cover
   len 0, 1, 13, 14, 15, 28, 29.
6. **Digest and wide outputs share a prefix.** `Hs(ds, x, 8)` is the first 8 elements of
   `Hs(ds, x, 10)`; the output length is not domain-separated. That is safe because each `DS_*`
   is used with only one output length. **[spec fix]** say that a `ds` value MUST have a single
   output length.
7. **Hs/H2 cross-construction equality (observation, not a mismatch).** For any `ds`:
   `Hs(ds, [], 10) = H2(0^10, (0,0,0,0,ds,0,0,0,0,0))`, and `Hs(0, [], ·)` is a prefix of
   `E_1 = H2(0,0)`. I checked this numerically. The reason: a one-block Hs state with `len = 0`
   is the H2 input `a ‖ b ‖ 0^4` with `a = 0`, and the H2 feed-forward adds 0 in the first 10
   positions. The protocol never calls Hs with an empty input, and `ds = 0` is not assigned, so
   nothing exploitable follows today. **[spec fix]** forbid empty-input Hs and `ds = 0` (and
   10–15, which are unassigned but not listed as reserved), or note the relation.
8. **H2 feed-forward** adds the whole 24-element input to `π`'s output and keeps the first 10
   elements (literal reading of `first10(π(s) + s)`).

## Keys (02 §2.2, 01 §1.3, §1.6)

9. **KDF inputs.** Indices `a, i, j, n` are u32le; a digest input (`rho`, `nf_0`) is its 32-byte
   canonical encoding (4-byte LE per element); `KDF("self", out_a, 32)` and
   `KDF_F("internal-div", out_a, 4)` have a single input. `KDF_F` reduces mod the KoalaBear `p`.
10. **IVK/FVK HRP network.** The vectors give mainnet strings only (`kdv`, `kdx`, `kdd`, `kds`);
    full addresses are given for both networks. When decoding an FVK, kd_ref recomputes `ok_a`
    with owner type 0, as 01 §1.6 says ("`ok_a` is recomputed").
11. **Seed phrase and master** reuse the M1a code. They match for both wallets, including the
    passphrase `"correct horse"` and a non-zero birthday.

## Notes, coinbase, channels (03)

12. **Coinbase `limbs(h)`.** `h` is the height taken as a u64 (vectors reach `2^64 − 1`), split
    into 4 limbs; `k` is a single element. `cm` of a coinbase note uses `limbs(v)` for v up to
    `2^64 − 1`.
13. **`mask` / `rcm` take `rho` as bytes** (32-byte digest encoding), not as field elements.
    `enc_v = u64le(v) XOR mask`. `n` covers 0, 1 and `2^32 − 1`.
14. **`eseed`** = `KDF("encaps", out_a, nf_0 (32 B), u32le(j), SHA3-256(FullAddress) (unlabelled),
    r, 64)`. It matches. X-Wing itself is out of scope: the link
    `(ct, ss) = EncapsDerand(xwing_pk, eseed)` and `xwing_pk = KeyGen(kemseed)` are **not**
    checked here. Only `K = KDF("contact", ss, 32)`, `tag_0`, and everything downstream are.

## Statements (04 §4.2, §4.5)

15. **Element order.** Spec 04 §4.2 gives the public inputs as a table and does not say that
    the table order is the serialization order. kd_ref uses table order: `pool_id ‖ root ‖
    nf[0..n_in] ‖ cm_out[0] ‖ cm_out[1] ‖ limbs(fee) ‖ pack_fixed(txid)`, which is 62 elements
    (2→2) or 110 (8→2). It matches. **[spec fix]** state "in table order".
16. **`s_i = Sponge12([DS_STMT, len] ‖ elements)`** (D46). `len` counts field elements (62 for
    2→2, 110 for 8→2) and is an ordinary input element at position 1, after `DS_STMT` at
    position 0; the domain constant is *not* placed in the capacity as in `Hs`. Since
    `Sponge12` has no padding and no length prefix of its own, this explicit `len` is what keeps
    the two statement shapes apart. The `DS_*` table in 01 §1.2 lists `DS_STMT`/`DS_STMTROOT`
    next to the `Hs` constants; the "via `Sponge12`" note there is what says how they are used.
17. **`Sponge12` boundary cases.** Read from the 01 §1.2 row: overwrite (not add), a partial
    last chunk replaces only its own positions and the rest of the rate keeps the previous
    permutation output, no permutation after an exact chunk boundary, none at all for an empty
    input. A statement-tree node absorbs 24 elements (exactly two permutations); `S_E'` absorbs
    `[DS_STMTROOT] ‖ S_E ‖ [m]` (14 elements: one full chunk, then a 2-element chunk that
    overwrites `state[0..2]` only). The `sponge12` section of m1b.json (lengths 0, 1, 11, 12, 13,
    23, 24, 25, 37, 62) checks these cases directly.
18. **`S_E` padding and order.** Leaves `s_1..s_m` are left to right and padded with the zero
    12-element digest (the value `0^12`, not a hash) to the next power of two (m = 3 → 4,
    m = 5 → 8); a node is `Sponge12(left ‖ right)`. `m = 0` gives `S_E = 0^12` (one zero leaf)
    and `m = 1` gives `S_E = s_1`. `m` in `S_E'` is one element.
19. **Byte form of digests** in the vectors: wide digests (`root`, `cm_out`, `empty_roots`) are
    10 × 4-byte LE in element order; proof digests (`hash`, `merkle_root`, `statement_root`)
    are 12 × 4-byte LE (48 bytes).
20. **Independence of the D46 update.** The `Sponge12` / statement code in `kd_ref` was written
    from the 01 §1.2 `Sponge12` row and 04 §4.5, but by the same agent that changed the Rust
    code in the same commit series, so it is a weaker cross-check than the original M1b work.
    Its `Sponge12` agrees with Plonky3's `PaddingFreeSponge<π, 24, 12, 12>` (π = `Poseidon1KoalaBear<24>` since D191)
    through the vectors (the Rust side tests `sponge12` against that type directly).

## Note tree (05 §5.3)

21. `E_0 = 0^10`, `E_{k+1} = H2(E_k, E_k)`, for k = 0..32 (33 entries). The genesis root is
    `E_32`. It matches.
