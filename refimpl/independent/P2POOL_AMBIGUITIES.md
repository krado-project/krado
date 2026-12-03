# Ambiguities found by `p2pool_ref.py` (P2Pool share chain, 06 §6.12, 02 §2.7)

Written from spec 06 §6.12, 01 §1.1/§1.3/§1.6, 02 §2.2/§2.7, 03 §3.6 and 05 §5.2 only. No Rust
source and no `docs/design/p2pool.md` were read. Each entry quotes the spec text, says what is
unclear and gives the reading `p2pool_ref.py` implements. **V** marks the points the vector schema
can expose (a mismatch with the Rust vectors there settles the reading).

## Resolution (after the cross-check with the Rust vectors, 2026-11-13)

Every vector section of `crates/kd-p2pool/tests/vectors/p2pool.json` matched this reference on the
first run. The spec (06 §6.12) was then made explicit where these notes found it open:

- A1: 6.12.1 now states the parameter ranges (`T_S, K ≥ 1`, `1 ≤ W_MAX ≤ 2^16`,
  `UNCLE_DEPTH ≤ 64`, `MAX_UNCLES ≤ 16`, `UNCLE_PENALTY ≤ 100`, `MIN_SHARE_DIFFICULTY ≥ 1`,
  `1 ≤ Q ≤ 512`), as the Rust `ChainParams::check` enforces.
- A2: 6.12.2 now says a `SideData` breaking those field constraints is malformed (rule 1), the
  reading implemented here and in Rust.
- A3: 6.12.2 now fixes the decoding bound at 16 uncles; `n_uncles ≤ MAX_UNCLES` is rule 2. The
  reference's decoding default was changed from `MAIN.max_uncles` (4) to 16 accordingly.
- A4: the pruned coinbase is encoded with exactly `n_pay` outputs (6.12.2).
- A6: an uncle has `side_height ≥ 1` (6.12.3 rule 2): a competing first share is never an uncle
  (the Rust reading; the `uncles` vectors include no height-0 candidate).
- A15: D165 now reads `min(W_MAX, P.side_height + 1)`, as 6.12.4.
- A16: the `Share` bound is "256 KiB + 2 B (type byte included)"; `PoolTip` is bounded at 62 B.
- A17: the anti-spam window is the `W_MAX` shares ending at the tip, the tip included.
- The other entries are accepted readings (no spec change): A5, A7–A14, A18–A20.

## Encoding and identity

**A1. Parameter ranges are not stated (6.12.1).** The table gives values; `chain_params` encodes
every parameter as a `varint` (u64) except `varint_u128(MIN_SHARE_DIFFICULTY)`, but the spec
never says which values are allowed. Several values break other rules: `UNCLE_PENALTY > 100`
makes `c(U) = ⌊U.difficulty · (100 − UNCLE_PENALTY) / 100⌋` negative; `UNCLE_PENALTY = 100` gives
`c(U) = 0` for every uncle (see A9); `MAX_UNCLES > 255` cannot be used, because `n_uncles` is a `u8`;
`Q = 0` makes every split with `M > 0` invalid; `W_MAX = 0` means the stop rule `n = W_MAX` never
fires; `MIN_SHARE_DIFFICULTY = 0` allows `retarget` to return 0, against `1 ≤ difficulty`; and
`T_S`, `K`, `SPLIT_VERSION` have no stated minimum.
*Implemented:* only the name rule ("1–32 bytes of printable ASCII (0x21–0x7e)") and the u64/u128
ranges are checked. *Suggest:* state `1 ≤ T_S, K, W_MAX, Q`, `UNCLE_PENALTY ≤ 100`,
`MAX_UNCLES ≤ 255`, `MIN_SHARE_DIFFICULTY ≥ 1`, and `SPLIT_VERSION = 1` as the only defined value.

**A2. Which 6.12.2 constraints are decoding rules (V: `side_data_invalid`).** Rule 1 is "Canonical
encodings with exact lengths and every count within its bound". The SideData bullet of 6.12.2
also states field constraints: "`1 ≤ difficulty ≤ cum_difficulty`", "`parent` is … `0^32`
exactly for the chain's first share (`side_height = 0`, which has no uncles)". It is unclear
whether a SideData that breaks them is a decoding failure (rule 1) or fails only rules 2 and 3
(which in any case force `difficulty = retarget(P) ≥ 1` and the link to the parent).
*Implemented:* `decode_side(strict=True)` rejects all of them: `difficulty = 0`,
`difficulty > cum_difficulty`, `side_height = 0` with a non-zero parent or with uncles, and
`parent = 0^32` with `side_height ≠ 0`. `strict=False` applies only the byte-level checks: version,
`n_uncles ≤ MAX_UNCLES`, strictly ascending uncle ids, canonical varints (u64 ≤ 10 bytes, u128 ≤ 19
bytes, no overlong form, value in range), canonical `pd`, exact length. The checker prints a
`note:` line for every `side_data_invalid` vector that only the strict checks reject.

**A3. The `n_uncles` bound needs the chain (V).** "`n_uncles ≤ MAX_UNCLES`" makes SideData
decoding depend on a chain parameter, but a SideData carries no chain identifier. The vector
schema gives no `max_uncles` either.
*Implemented:* a `max_uncles` argument, by default 4 (`main`). The checker accepts an optional
`max_uncles` key per entry.

**A4. The pruned coinbase is underspecified (6.12.2, 6.12.7).** "the coinbase with only its first
`n_pay` outputs … The receiver recomputes the miner outputs (6.12.5), appends them". The spec does
not say whether the `n_out` varint of the pruned coinbase is `n_pay` (a self-consistent coinbase
encoding) or the original count. It also does not say whether a pruned coinbase with
`n_out ≠ Σ_i P(n_i)` is malformed. The receiver can only check that after it has read the claims,
which come after the outputs.
*Implemented:* not modelled (no pruned vectors). *Suggest:* "`n_out = n_pay` in the pruned form;
any other value makes the message malformed".

**A5. `0x50 ‖ 0x01` is unexplained (6.12.2).** The two prefix bytes of the 34-byte `extra_nonce`
are not named (a tag `'P'` and a version?). The spec also does not say whether a future
SideData version changes the second byte. *Implemented:* literal bytes `50 01`, then
`side_commit`. The value is the 34-byte field content; the coinbase encodes it as
`0x22 ‖ 34 bytes` (03 §3.6 "u8 length ≤ 64, then bytes").

## Rule 2: uncles

**A6. An uncle at `side_height = 0` (V: `uncles`).** "`U`'s parent is the ancestor of `S` at height
`U.side_height − 1`". For `U.side_height = 0` (a competing first share, possible while
`S.side_height ≤ UNCLE_DEPTH`) that ancestor does not exist.
*Implemented:* the "ancestor at height −1" is taken to be `0^32`, so a competing first share whose
parent is `0^32` is eligible. The other reading, never eligible, is equally plausible.
*Suggest:* say so explicitly.

**A7. Ancestors below the sync base.** The ancestor-based checks of rule 2 need up to
`UNCLE_DEPTH + 1` ancestors of `S`. The sync-base paragraph says such a share is accepted on "the
parts of rule 2 that concern stored shares". It does not list those parts when an ancestor is
missing. For example, is "`U` is not an uncle of one of the `UNCLE_DEPTH` nearest ancestors"
skipped, or checked over the stored ones only?
*Implemented:* `uncle_eligible` returns `False` ("ancestor … is not stored"). The abstract graphs
of the vectors are assumed complete.

## Window and split (6.12.5)

**A8. Zero-weight entries force the sampled mode (V: `split`).** "summed per `pd` into **entries**
`(pd_i, w_i)`, `i = 1 … m`" counts an entry with `w_i = 0` in `m`. Exact mode requires "every
`v_i ≥ MIN_COINBASE_OUTPUT`", and such an entry has `v_i = 0`, so one zero-weight entry switches the
whole split to sampled mode, where the entry gets no output. A zero contribution comes from
`out += (U.pd, c(U))` with `c(U) = 0`. That happens only if `U.difficulty · (100 − UNCLE_PENALTY)
< 100`, which is impossible with `MIN_SHARE_DIFFICULTY ≥ 2` and `UNCLE_PENALTY = 10`, but happens
for every uncle if `UNCLE_PENALTY = 100` (A1). *Implemented:* literally: the window emits
`(U.pd, 0)`, the entry counts in `m`, and exact mode fails. *Suggest:* drop zero contributions, or
cap `UNCLE_PENALTY < 100` and `MIN_SHARE_DIFFICULTY ≥ 2`.

**A9. Sort order of the entries (V: `split`).** "sorted by `pd` ascending as 32-byte strings" is
unambiguous (lexicographic over the bytes, so byte 0 is the least significant byte of element 0).
It is not the digest order of 05 §5.3 (D82 B6: element order, element 7 most significant). An
implementation that reuses the D65 digest ordering would be wrong. *Implemented:* byte-string
order (Python `bytes` comparison). *Suggest:* add "(not the element order of 05 §5.3)".

**A10. "`E[n_i] = Q_eff · w_i / T` exactly".** This is exact only for `u` uniform on `[0, T)`.
`u = int_le(seed) mod T` has a modulo bias of at most `T / 2^256`. That is negligible, but `T`
can in principle approach `2^256`: `L = K · D_main` with `D_main` up to `2^256`. The self-test
checks the exact statement by enumerating every `u` for small `T` (`Σ_u n_i(u) = Q_eff · w_i`).

**A11. The empty window.** `split` divides by `T`, and `T ≥ 1` because the window always contains
`S` with `difficulty ≥ 1`. The spec does not state this, but it relies on A2 (`difficulty ≥ 1`)
being enforced. *Implemented:* an error for `T = 0` with `M > 0`.

**A12. The remainder entry.** "then `r` is added to the entry with the most quanta (the lowest
index among equals)". *Implemented:* the index is in the sorted entry order (`i = 1 … m`), not in
output order. The two differ only through entries with `n_i = 0`, which cannot have the most
quanta, so both readings agree. Recorded for completeness.

## Retarget (6.12.4)

**A13. `Δt := max(t2 − t1, |kept| − 1, 1)` mixes units.** The middle term is a count of points used
as seconds (at least one second per point interval). This looks intended, a guard against
compressed timestamps, but it is unusual and not explained.
*Implemented:* literally. A self-test with all timestamps equal gives `Δt = |kept| − 1 = 11`.

**A14. The trimming is by value, not by count.** "kept := the points of pts with `t1 ≤ timestamp ≤
t2`" keeps every point whose timestamp equals `t1` or `t2`, so more than `n − 2c` points can be
kept. D165 confirms the by-value reading ("every point whose timestamp lies between …").
*Implemented:* by value.

**A15. The point count in D165.** D165 says "a fixed count of `min(W_MAX, height)` shares", the spec
says "`min(W_MAX, P.side_height + 1)`". These are the same count only if "height" means the
child's `side_height`. *Implemented:* the spec formula (P included).

## Other remarks (not modelled)

**A16. The `Share` message bound is off by one (6.12.7).** "`0x71` `Share` | `flags: u8 ‖ Share` |
256 KiB + 1". In 6.7 the bounds count the type byte (`Ping` 9 B = type + `u64le`, `GetPeers` 1 B),
so the payload is at most `1 + 1 + 256 KiB` = **256 KiB + 2**. Read as "body", the stated value is
right, but then it uses a different convention from every other row. Also, `PoolTip` has no size
bound: its bound column holds a timing rule ("after the handshake, then on every tip change").

**A17. The anti-spam rule (6.12.9).** "stored only if `2 · difficulty` is at least the difficulty of
some share among the tip's `W_MAX` most recent ancestors" does not say whether the tip itself
counts as one of them.

**A18. A share difficulty above `D_main`.** Rule 6 checks `pow ≤ ⌊(2^256 − 1) / difficulty⌋`, while
the main target is `target(h)` with `D_main = ⌊2^256 / (target + 1)⌋`. No rule bounds the share
difficulty by `D_main`. A header that meets the main target but not the share target would be a
valid main block whose share the pool rejects. That is harmless for payouts (the block pays the
window anyway) but contradicts the sentence "a share that meets the main target *is* that main
block". It can happen only when the share difficulty exceeds the main difficulty, which a sane
`T_S` makes unlikely.

**A19. `kd_ref/kdf.py` is behind the label table.** `SHA3_LABELS` lacks `p2pool-side` and
`p2pool-split` (01 §1.3). The extended list is still prefix-free, and `p2pool_ref` self-tests that.
`kd_ref` was not edited.

**A20. The vector schema cannot check one part of rule 1.** The `share` entries carry no
`consensus_id`, so the checker can verify `coinbase.extra_nonce = 0x50 ‖ 0x01 ‖ side_commit`
only for entries that add an optional `consensus_id` key. It also reports, as a `note:`, a share
whose `header.tx_root` is not the root of its coinbase and txids, or whose `coinbase.height`
differs from `header.height`.
