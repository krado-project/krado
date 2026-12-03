# Ambiguities found while implementing M1a from the spec (refimpl/kd_ref)

Sources: `spec/01-primitives.md`, `spec/02-keys-addresses.md`, `spec/05-consensus.md` §5.2,
`docs/m1a-brief.md`, ZIP 316, BIP 173/350. For each point: what is unclear, and what
`kd_ref` does (usually the most literal reading). Points marked **[vector]** are covered by
an entry in `vectors/m1a_ref.json` or `vectors/m1a_ref_extra.json`, so a different Rust
choice shows up as a mismatch.

## KDF / KDF_F / labelled hash

1. **Length prefix endianness in `enc`.** Spec 01 §1.3 only says "4-byte length". The brief
   says `u32le(len)`. kd_ref: little-endian (brief; also README "integers are little-endian").
2. **Zero inputs vs. one empty input.** `KDF(label, [])` hashes `prefix‖label‖0x00`;
   `KDF(label, [b""])` appends `00000000`. They differ. **[vector]** (`kdf` #0, #1, #2)
3. **Empty label.** Not forbidden. kd_ref accepts `""`. **[vector]** (`kdf` entry with label `""`)
4. **Label contents.** "ASCII" is required; a NUL byte in the label would make the 0x00
   separator ambiguous. kd_ref rejects non-ASCII and NUL labels.
5. **`outlen` is not hashed.** `KDF(..., 32)` is a prefix of `KDF(..., 64)` for the same
   label/inputs (SHAKE). Literal reading; noted because callers must never derive two
   different secrets from the same label/inputs with different lengths. `outlen = 0` returns
   the empty string. **[vector]**
6. **Integer inputs.** The brief encodes `a`, `i`, `j` as 4-byte u32le, then `enc` wraps them
   again (`04000000 ‖ u32le(a)`). kd_ref: exactly that. The brief also lists "counter n" as a
   u32 input; in `KDF_F(..., n)` the `n` is the element count, not a hashed input. kd_ref
   does not hash `n`.
7. **`KDF_F` element count 0** returns `[]` (8·0 = 0 output bytes). **[vector]**
8. **`sha3_labeled` has no separator** between label and data (unlike KDF's 0x00), and no
   length prefix. Safe only because no label in use is a prefix of another (`txid`, `wtxid`,
   `block`, `epoch`, `coinbase`, `registry`, `seed-checksum`, `leaf`, `node`, `root`).
   *(D132: `registry` is retired and reserved; kd_ref rejects it like `bucket-offset`.)*
   Future labels must keep that property. **[vector]** (extra: `sha3_labeled`)
9. 05 §5.2 writes `SHA3("krado/v1/coinbase" ‖ coinbase)` where it means SHA3-256. kd_ref
   assumes SHA3-256 (`sha3_labeled("coinbase", ·)`).

## varint

10. **Trailing bytes.** "Decoding rejects overlong, > u64::MAX and truncated input". It does
    not say whether a vector `hex` must be exactly one varint. kd_ref: `varint_decode`
    returns (value, offset) and accepts trailing data; `check_vectors.py` uses the exact
    decoder (whole buffer = one varint) for both `varint` and `varint_invalid_hex`. The main
    file only lists strings that are invalid under both readings. Strings that are invalid only
    under the exact reading (`0000`, `0100`, ...) are in the extra file
    (`varint_invalid_exact_hex`).
11. **The 10th byte.** In canonical form the 10th byte must be exactly `0x01`: `0x00` is
    overlong, `>= 0x02` overflows u64, and a set continuation bit means an 11th byte. kd_ref
    reports `ffffffffffffffffff81` as "longer than 10 bytes" without reading further.
    **[vector]**
12. **Empty input** (`""`) is "truncated". **[vector]** (`varint_invalid_hex[0]`)

## Packing, limbs, canonical check

13. **Variable-length prefix = byte length** (not element count). Empty input → `[0]`.
    **[vector]**
14. **Length limit.** Spec 01 gives none; the brief says `< 2^24`. kd_ref rejects byte strings
    of length ≥ 2^24 (a 2^24 − 1 byte string is accepted).
15. **Fixed-length packing for lengths other than 32.** The spec defines it for `txid` (32 B).
    kd_ref accepts any length, zero-pads the last chunk, and maps empty input to `[]`.
    **[vector]**
16. **`is_canonical` on lengths other than 32/40.** Undefined. kd_ref raises an error (typed)
    instead of returning false. Not representable in the brief's vector format; covered by
    the extra file's `canonical` section only for 32/40-byte inputs.
17. **No canonicality check in address decoding.** 01 §1.1 says decoders MUST reject
    non-canonical field-element encodings. `pd` (inside full and deposit addresses) is a
    digest. The brief's address decoding checks only HRP, checksum and length, and the
    address layer has no `p`. kd_ref does **not** check `pd` canonicality in `address.decode`.
    A higher layer should do it (`is_canonical(pd, p)`), or the brief should require it.

## Merkle (05 §5.2)

18. **Padding leaf** = 32 raw zero bytes, **not** `leaf(0^32)`. The brief confirms it. A real
    leaf can never be zero (it is a SHA3 output), but `merkle_root` does not check that.
    `[x, 0, 0]` and `[x, 0, 0, 0]` share a tree root and differ only by the length in
    `root()`. **[vector]** (`merkle` entries with all-zero leaves)
19. **Empty list** → tree root `0^32`, `len = 0`. **Single leaf** → the tree root is the leaf
    itself (no `node`). **[vector]**
20. `len(list)` in `root()` is the unpadded count, as u64le. **[vector]**

## Seed (02 §2.1)

21. **Checksum input.** Spec: `SHA3-256("krado/v1/seed-checksum" ‖ payload)` where the
    payload is 253 bits. The brief: hash the 32-byte MSB-first packing with 3 zero pad bits.
    kd_ref follows the brief. **[vector]**
22. **Bit order.** MSB-first for the entropy bytes, birthday (10 bits, big-endian) and
    features (3 bits). This is the opposite of the README default ("little-endian unless
    stated"), but the brief states it explicitly. **[vector]**
23. **Encoding features ≠ 0.** Decoding must reject them ("unsupported version"). Whether
    *encoding* may produce them is not stated. kd_ref: `to_words` accepts features 0..7;
    `from_words` raises `UnsupportedVersion` for features ≠ 0, and only after the checksum
    passes (a bad checksum is reported first). The main file has features = 0 only; the extra
    file has features 1..7 (`seed_features`).
24. **Word matching.** BIP-39 wallets often accept 4-letter prefixes, upper case and extra
    whitespace. The spec says nothing. kd_ref accepts exact lower-case words only (a list of
    24 strings, or one string split on single spaces). **[vector]** (extra: `seed_invalid`)
25. **Passphrase normalisation.** BIP-39 applies NFKD; the spec and brief say
    "passphrase_utf8". kd_ref: raw UTF-8, no normalisation. **[vector]** (a seed entry with
    passphrase `pässwörd ☃` in precomposed form)
26. **Birthday range.** `floor((t − GENESIS_TIME)/2629746)` overflows 10 bits after
    ~85 years and is negative before genesis. Neither case is specified (clamp? error?).
    kd_ref's helper `birthday_from_time` raises on both. GENESIS_TIME is not yet defined.
27. `master` uses the 30 entropy bytes only (not the birthday or features), as stated.
    Entropy is passed as a 30-byte input (`1e000000 ‖ entropy`). **[vector]**

## F4Jumble (ZIP 316)

28. **Minimum length.** ZIP 316 revision 2 defines F4Jumble for `38 ≤ ℓ_M ≤ 4 194 368`
    (revision 0 used 48). kd_ref implements 38..4194368. Addresses only jumble payloads
    longer than 48 bytes, so this matters only for the raw function. Lengths 38..47 are in the
    extra file only.
29. **"Longer than 48 bytes"** (01 §1.6): a 48-byte payload is **not** jumbled, 49 is.
    None of today's payloads (32/64/1248) is near the boundary, but viewing keys may be.
    kd_ref: strictly greater than 48.
30. **No HRP padding.** Zcash appends the HRP, zero-padded to 16 bytes, *before* F4Jumble,
    and checks it after F4Jumble⁻¹. That redundancy is what ZIP 316 relies on against
    malleation, and it binds the HRP. Neither the spec nor the brief mentions padding.
    kd_ref (literal): **no padding**; the payload is jumbled as is. The only redundancy left
    is the exact length check. **This is a likely point of divergence and a possible design
    issue.** With padding, a deposit address would be 80 bytes before jumbling.
31. **Short addresses (32 B) are never jumbled.** So a partial match of a `kds` string does
    imply a partial match of `reg_key`. That is acceptable (`reg_key` is a hash), but it
    differs from the "partial match" rationale in 01 §1.6. *(Moot since D132: the short
    address was removed; every remaining kind is a long, jumbled encoding.)*

## bech32m / addresses

32. **No witness version.** Unlike BIP 350 segwit addresses, the data part is just the payload
    regrouped 8→5 bits (as for Zcash UAs). Padding: ≤ 4 zero bits on encode; on decode,
    non-zero padding or a whole extra 5-bit group of padding is rejected (BIP 173
    `convertbits` rules). **[vector]** (extra: `address_invalid` 63/65-byte payloads)
33. **Case.** BIP 173 requires decoders to accept all-upper-case strings and reject mixed
    case. kd_ref follows BIP 173 (upper case accepted, mixed rejected) and always encodes in
    lower case. (extra: `address_valid_uppercase`, `address_invalid` "mixed case")
34. **No length limit at all**, including for the HRP (the BIP 350 "84-character HRP" string
    is accepted). The other BIP 173 character rules (33..126) still apply. bech32m's
    error-detection guarantees do not hold beyond 89 characters; this is inherited from Zcash
    and is a known property.
35. **Order of checks in decode.** Brief: "checks HRP, checksum and exact payload length".
    kd_ref verifies the checksum first (bech32m decode), then the HRP, then the length, then
    F4Jumble⁻¹. Only the error type/message differs.
36. **Viewing-key payloads (`kdv`, `kdx`).** HRPs are given but the payload layout and length
    are not (02 §2.3 lists the contents: IVK = view_a ‖ ok_a = 64 B?, FVK = IVK ‖ out_a ‖ ak_a
    ‖ nk_a = 160 B?). kd_ref encodes and decodes them with any length (no length check). No
    vectors.
37. **Vector `kind` names.** The brief's example uses `"deposit"`; kd_ref assumes `"full"`,
    `"short"`, `"deposit"` (and `"ivk"`, `"fvk"`), and `"mainnet"`/`"testnet"` for `network`.
38. **FIPS 203 check for full addresses.** Spec 01 §1.4: public keys received from addresses
    MUST pass the encapsulation-key check. The brief puts that check in the KEM wrapper, not in
    address decoding. kd_ref (no KEM) does not check it. Callers decoding a `kdf` address must.
39. **Short address of a full address.** `reg_key = SHA3-256("krado/v1/registry" ‖
    FullAddress)`, where `FullAddress` is the raw 1248-byte payload (not the jumbled bytes or
    the string). kd_ref hashes the raw payload. **[vector]** (`address` short entries are
    `reg_key` of the matching full entries; extra: `registry`) *(Removed by D132: no short
    address, no `reg_key`; the `short` kind, the `registry` extra section and the short
    vectors are gone, `kds`/`kdst` are unknown HRPs.)*

## Address checksum (D103, D108; 01 §1.6)

41. **HRP in `chk` for upper-case strings.** `chk` takes "`hrp` (as written, testnet suffix
    included)". bech32m strings may be all upper case (BIP 173), and the HRP of `KDF1…` is then
    written `KDF`. kd_ref computes `chk` over the **lower-case** HRP that bech32m decoding
    yields (`kdf`, `kdft`, …), so an upper-case string decodes to the same payload. Reading "as
    written" literally (hashing `KDF`) would make every upper-case long string invalid.
    **Suggest:** "the lower-case HRP, testnet suffix included".
42. **Order of decoding checks.** bech32m checksum, HRP, exact encoded length (payload + 8),
    F4Jumble⁻¹, `chk`; the first failure is reported. All are failures of the same kind.
43. **`chk` only for long encodings.** The rule is "payloads longer than 48 bytes": a 32-byte
    short-address string that carries 8 more bytes (40 bytes) is a length error, not a
    checksum error. `encode_raw(hrp, x)` applies the same threshold to any length (tests only).
44. **m1b.json.** Its `keys` section contains IVK and FVK strings, which change with D103 (126 /
    228 characters on mainnet instead of 113 / 215). The m1b vectors need regenerating as well;
    until then `tests/test_m1b.py` skips the Rust file (it detects the old lengths).

## Vector-file format

40. Decimal strings for `value` (u64) are parsed as base-10 integers; hex is accepted in either
    case on input and emitted in lower case. Unknown sections are reported as SKIPPED (not a
    failure); missing sections are reported as MISSING (not a failure). Since D103 the main
    sections include `addr_checksum`, `address_invalid` (`name` or `reason`) and
    `sha3_labeled`; a `sha3_labeled` label outside the 01 §1.3 table, or a retired one
    (`bucket-offset`, `epoch-key`), is a failure.
