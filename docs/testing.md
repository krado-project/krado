# Testing

- In the core checkout, `./scripts/check.sh` runs fmt, clippy (`-D warnings`), all default
  core-workspace tests and independent references. Arguments pass to its `cargo test`.
- In the separate krado-lite checkout, `./scripts/check.sh` runs its no-TLS-1.2, fmt,
  clippy and test gates; arguments pass to its `cargo test`, for example `--release`.
  Both repository gates must pass before a compatible release pair is prepared. A passing
  core gate never claims the independent wallet gate passed. The private combined tree's
  former helper aliases are omitted from these newly published separate repositories.
  The Cargo package name remains `kd-wallet-gui`; its executable is `krado-lite`.
- Each repository has `./scripts/deny.sh`; core covers root/fuzz, Lite covers its own lock.
  Its exact canonical Git pin is separately audited. The advisory database needs the network
  unless `--offline`. Dependency audit is separate from the deterministic quality gate.
- Heavy tests are `#[ignore]`d and run explicitly:
  - `cargo test -p kd-pow -- --ignored` — RandomX v2 fast mode (allocates ~2 GiB).
  - `cargo test -p kd-pow --features upstream-salt -- --include-ignored` — official RandomX v2 vectors (1a–1e) and the upstream commitment test with the upstream salt.
  - Vector regeneration tests (`generate*`) are also ignored; they rewrite committed vector files.
  - Devnet of real processes (DoD 1, 8, bandwidth of 10), see below.
- Independent references (Python, stdlib only, all run by `scripts/check.sh`; see
  "Conformance vectors" below):
  - `python3 -I refimpl/poseidon_params/check_poseidon_params.py` — the port of the Poseidon
    authors' parameter script (D191): reproduces two parameter sets and a test vector the authors
    published, and krado's parameter file byte for byte; the file equals the constants JSON.
  - (not a gate) `python3 -I refimpl/mds/poseidon1_mds_check.py` — provenance and structure of the
    Poseidon1 MDS matrix (D191: GRS21 Algorithms 1–3, invariant subspaces, minors, round numbers);
    exits 1 because the matrix is not MDS over KoalaBear (`docs/reviews/poseidon1-mds-provenance.md`,
    O17). `refimpl/mds/minors.c` is the exhaustive minor search used for that report.
  - `python3 -I refimpl/check_vectors.py` — M1a crypto vectors.
  - `python3 -I refimpl/check_m1b_vectors.py` — M1b vectors (the Poseidon1 permutation, keys, notes, channels, statements).
  - `python3 -I refimpl/check_consensus_vectors.py` — consensus integer math.
  - `python3 -I refimpl/check_bch_asert.py` — our ASERT formula against Bitcoin Cash's aserti3-2d vectors.
  - `python3 -I refimpl/check_m9_vectors.py` — M9 vectors: wire encodings, ids, roots, fees, chain, P2P.
  - `python3 -I refimpl/independent/sponge12_check.py` — second, independently written check (own Poseidon1, no other refimpl module) of `Sponge12`, the protocol sponge `H`, statement hashes, the statement tree, `S_E'` and the 44-element epoch statement (m1b `permutation`, `sponge12`, `sponge`, `statements`; m9 `epoch_proof`); ambiguities in `refimpl/independent/AMBIGUITIES.md`.
  - `python3 -I refimpl/independent/check_d65_vectors.py` — independent D65 reference
    (`refimpl/independent/d65_ref.py`: header, `σ`/`state_root`, nullifier IMT, coinbase queue,
    header-derived economics, payee lists and split, leaves limit, `rec_h`/`P_E`/`A_E`, chain
    statement). It runs the reference's self-tests, then checks
    `crates/kd-consensus/tests/vectors/d65.json`. It skips that file while it does not exist, and
    fails on any unknown section. The expected schema is in the checker's docstring; ambiguities
    are in `refimpl/independent/D65_AMBIGUITIES.md`.
  - `python3 -I refimpl/independent/check_p2pool_vectors.py` — independent P2Pool reference
    (`refimpl/independent/p2pool_ref.py`, written from 06 §6.12 and 02 §2.7 only: `chain_params`,
    `consensus_id`, side data and its commitment, shares, the split seed and the exact / sampled
    split, the PPLNS window, the retarget, uncle eligibility, the mining key and its
    destinations). It runs the reference's self-tests (including a statistical test of the sampled
    split), then checks `crates/kd-p2pool/tests/vectors/p2pool.json`; ambiguities in
    `refimpl/independent/P2POOL_AMBIGUITIES.md`.
  - `python3 -I refimpl/tests/run_all.py` — refimpl self-tests.

## Definition-of-done tests (GOAL §2)

- DoD 3, wrong fee tier — `kd-wallet/tests/real_proofs.rs::wrong_fee_tier_is_rejected_with_real_proofs`:
  a real-proof transaction whose tier is changed after proving (every other tier, and in-memory
  tiers outside `FEE_TIERS`) is rejected by the mempool and in blocks.
- DoD 3, every node verifies every proof — `kd-wallet/tests/net_real_proofs.rs`: three nodes over
  TLS, all with `StarkVerifier`; a tampered proof and a proof of another statement are rejected,
  not relayed, and their peers banned; a valid payment is verified by every node and mined.
- DoD 7, deep reorg — `kd-wallet/tests/deep_reorg.rs`: a 71-block reorg, deeper than coinbase
  maturity and a test-local 20-block anchor window (within the undo horizon
  `max(anchor_window, 60, 2·epoch_len)`, 80 there); state equal to nodes that only saw the
  winning chain, mempool (dead anchors dropped, the payment anchored before the fork
  re-admitted), wallet balances.
- I2P removed (D139) — `kd-p2p` `handshake::tests::address_rules` and
  `invalid_address_bytes_on_the_wire_are_rejected`, `tests/message.rs` (kind `0x11` and `.i2p`
  hosts are invalid encodings), the m9_p2p invalid `Hello` / `Peers` vectors, `kd-node`
  `config::tests::anonymity_options` (the I2P options are gone).
- Onion address gossip (D140) — `kd-node/tests/net.rs::onion_addresses_spread_and_new_nodes_connect_over_tor`
  (three nodes behind a fake Tor SOCKS5 proxy whose onion services forward with Tor's PROXY
  header: A dials B and names its onion in `Hello`, B's feeler verifies it, B relays it after its
  own onion address, C learns it from B and connects to A through the proxy),
  `onion_and_clearnet_addresses_never_share_a_reply` (over clearnet: no onion address in `Hello`
  or `Peers`, onion addresses received from a clearnet peer neither dialled nor relayed; over Tor:
  own onion first, no IP address next to it), `net::addrbook::tests::onion_entries_are_capped`,
  `inbound_onion_claims_are_capped_and_verified_ones_kept`, `config::tests::onion_address_option`.
- Seeds and genesis overrides (D127, D128) — `kd-node` `seeds::tests::*` (parsing; empty list
  selects nothing; anonymity rules: onion only with Tor, no clearnet seed
  with `--tx-proxy-only`), `config::tests::seeds_are_disabled_only_by_exclusive_peers`,
  `config::tests::genesis_overrides_only_on_devnet`, `tests/net.rs::empty_address_book_bootstraps_from_seeds`
  (a node without peers connects to its seed and syncs), `tests/daemon.rs::genesis_overrides_are_refused_outside_devnet`
  and `daemon_mines_on_devnet_and_shuts_down_on_sigterm` (a devnet started now with
  `--genesis-time`/`--genesis-btc-hash` mines; the printed genesis id equals
  `genesis_block` of those inputs); `kd-wallet` `genesis_override_tests`,
  `kd-wallet-cli`/`kd-wallet-rpc` `tests/genesis_flags.rs`.
- DoD 11, no floating point — `kd-consensus/tests/no_float.rs` scans the sources of kd-crypto,
  kd-core, kd-consensus, kd-circuit, kd-pow and kd-storage for `f32`/`f64` and float literals
  outside comments and strings; each of these crates also denies the clippy float lints.

## Conformance vectors (GOAL DoD 9)

Every vector file is generated by the Rust code (an `#[ignore]`d `generate*` test rewrites it; a
default test `committed_vectors_match` regenerates in memory and fails if the committed file is
stale) and recomputed by an independent Python reference in `refimpl/` that was written from the
spec only (no Rust sources read; spec ambiguities found that way are in `refimpl/*AMBIGUITIES.md`).
Invalid-encoding sections are asserted to be rejected by the Rust decoders when generated, and by
the Python decoders when checked.

| Vector file | Generator (`cargo test … -- --ignored`) | Checker |
|---|---|---|
| `crates/kd-crypto/tests/vectors/m1a.json` | `-p kd-crypto --test vectors generate_vectors` | `refimpl/check_vectors.py` |
| `crates/kd-crypto/tests/vectors/xwing-draft-11.json` | upstream (draft-connolly-cfrg-xwing-kem) | Rust only (`xwing_draft_vectors.rs`) |
| `crates/kd-crypto/tests/vectors/poseidon1_koalabear_w24_constants.json` | Rust export (D191; equals the authors' script output reproduced by `refimpl/poseidon_params/`) | Rust (`poseidon1_constants`), `kd_ref.poseidon1` (self-test, Grain re-generation of the round constants), `independent/sponge12_check.py`; MDS analysis `refimpl/mds/poseidon1_mds_check.py` |
| `crates/kd-core/tests/vectors/m1b.json` | `-p kd-core --test vectors generate_vectors` | `refimpl/check_m1b_vectors.py` |
| `crates/kd-core/tests/vectors/authsig.json` (D151, D152) | `-p kd-core --test authsig_vectors generate_vectors` | `refimpl/independent/check_authsig_vectors.py` (written from spec 01 §1.2, 02 §2.8, 07 §7.14 only; `AUTHSIG_AMBIGUITIES.md`) |
| `crates/kd-consensus/tests/vectors/math.json` | `-p kd-consensus --test vectors generate` | `refimpl/check_consensus_vectors.py` |
| `refimpl/vectors/bch_asert/*` | Bitcoin Cash upstream | `refimpl/check_bch_asert.py` |
| `crates/kd-consensus/tests/vectors/m9.json` | `-p kd-consensus --test m9_vectors generate_vectors` | `refimpl/check_m9_vectors.py` |
| `crates/kd-p2p/tests/vectors/m9_p2p.json` | `-p kd-p2p --test m9_vectors generate_vectors` | `refimpl/check_m9_vectors.py` |
| `crates/kd-pow/tests/vectors/m9_pow.json` | `-p kd-pow --test m9_vectors generate_vectors` | `refimpl/check_m9_vectors.py` |
| `crates/kd-pow/tests/vectors.json` | RandomX v2 hash and commitment (project salt; `-p kd-pow --test project regenerate_vectors`) | Rust only (RandomX is not re-implemented in Python); the commitment is cross-checked with RustCrypto Blake2b in `tests/project.rs` |
| `crates/kd-consensus/tests/vectors/d65.json` | `-p kd-consensus --test d65_vectors generate_vectors` | `refimpl/independent/check_d65_vectors.py` (independent D65 reference `d65_ref.py`) |
| `crates/kd-p2pool/tests/vectors/p2pool.json` | `-p kd-p2pool --test vectors generate_vectors` | `refimpl/independent/check_p2pool_vectors.py` (independent P2Pool reference `p2pool_ref.py`) |

Vector-format conventions not stated in each file:

- A statement-root entry with count `m` (m1b `statements.roots[]`, `epoch_statement.json`
  `cases[]`) covers the **first `m` entries** of the file's statement list
  (`statements.statements` resp. `statement_hashes`), in order; `m = 0` gives `S_E = Z_0`.
- Field elements are canonical JSON integers; digests that appear as hex are the canonical
  4-byte little-endian encodings of their elements (12 elements = 48 bytes for proof digests);
  u64 values that can exceed 2^53 are decimal strings.

`check_m1b_vectors.py` reports a `links` section that is not in `m1b.json`: it is not a file
section but a derived cross-section consistency check (the first-contact address and `out_a`
come from the `keys` section, channel secrets and `pd`s of the `channels` outputs are the
deposit / self / contact values of `keys`). It is computed from the other sections and passes;
neither side needed a fix.

### Coverage map: every derivation and encoding of spec 01–07

| Spec | Derivation / encoding | Vector section(s) |
|---|---|---|
| 01 §1.1 | field element bytes, canonical check | m1a `canonical`; every `*_invalid` with a non-canonical digest |
| 01 §1.1 | var-length / fixed-length bytes → elements, u64 limbs | m1a `pack_var`, `pack_fixed`, `limbs` |
| 01 §1.1, README | canonical varint | m1a `varint`, `varint_invalid_hex`; m9 `*_invalid` (overlong varints inside structures) |
| 01 §1.2 | Poseidon1 permutation (D191), `Sponge12`, the protocol sponge `H` (D64), `H2` | m1b `permutation`, `sponge12`, `sponge`, `h2` |
| 01 §1.2, 04 §4.5 | statement hash / statement root (`Sponge12`, D46) | m1b `statements` (owned by M8) |
| 04 §4.5, 05 §5.10 | `Z_k`, `d(m)`, 44-element epoch statement (D57) | `epoch_statement.json` |
| 01 §1.3 | `KDF`, `KDF_F`, labelled SHA3 | m1a `kdf`, `kdf_field`, `sha3_labeled` |
| 01 §1.4 | X-Wing keygen / encaps / decaps | upstream draft vectors (Rust only); derived values in m1b `keys`, `channels` |
| 01 §1.6 | bech32m, F4Jumble, address payloads and decoders | m1a `address`, `f4jumble`; `refimpl/vectors/m1a_ref_extra.json` `address_invalid` (Python-generated); m1b `keys` |
| 02 §2.1 | seed words, checksum, master, birthday bits | m1a `seed`; m1b `keys` (birthday is an input; the wall-clock → month mapping is wallet-only) |
| 02 §2.2–2.5 | key hierarchy, `pd`, IVK/FVK, subaddresses, deposit addresses | m1b `keys` |
| 03 §3.1 | `cm`, `nf`, output `rho`, coinbase `rho` / `rcm` / `cm` | m1b `notes`, `coinbase` |
| 03 §3.2–3.3 | tags, masks, `rcm`, `enc_v`, `eseed`, contact `K` | m1b `channels` |
| 03 §3.4–3.5 | output / transaction encoding (all 8 kinds; kind bit 3 reserved since D132), size table | m9 `tx`, `tx_invalid` |
| 03 §3.5 | `txid`, witness encoding, `wtxid` | m9 `tx`, `witness`, `witness_invalid`, `wtxid` |
| 03 §3.5 | anchor resolution | m9 `anchor` |
| 03 §3.6 | coinbase encoding, coinbase hash leaf | m9 `coinbase`, `coinbase_invalid` |
| 05 §5.2 | header encoding, `block_id` | m9 `header`, `header_invalid` |
| 05 §5.2 | SHA3 Merkle `leaf` / `node` / `root` | m1a `merkle`; m9 `block` |
| 05 §5.2 | `tx_root`, `witness_root`, `epoch_root`, permanent body, witness body | m9 `block`, `body_invalid`, `witness_body_invalid` |
| 05 §5.3 | note tree (`E_k`, append, root, paths) | m1b `empty_roots`; m9 `note_tree` |
| 05 §5.3–5.4 | D65 state σ per block (note tree with delayed coinbase insertion, nullifier tree, coinbase queue), `state_root`, header and body rules | m9 `chain` (checked with `refimpl/independent/d65_ref.py`); d65.json |
| 05 §5.5 | PoW target comparison, cumulative work | m9 `pow_check`; math `work` |
| 05 §5.5 | RandomX seed height | m9_pow `seed_height` (RandomX hashes: Rust only) |
| 05 §5.6 | ASERT | math `asert`; BCH aserti3-2d vectors |
| 05 §5.6 | median time past, timestamp rule | m9 `mtp`; m9 `chain` |
| 05 §5.7 | `base_full`, `base` (slow start) | math `base`; m9 `reward` |
| 05 §5.7 | reward split (`agg`, `miner`), supply update `G` | m9 `reward`, `supply`, `chain` |
| 05 §5.8 | penalty, medians, LTW, `F_min`, nominal weight | math `penalty`, `median`, `padded_median`, `long_term_weight`, `f_min`, `nominal_weight` |
| 05 §5.8 | implied fee per tier, all kinds, both shapes | m9 `implied_fee`; m9 `chain` |
| 05 §5.8 | block weight and limits | m9 `chain` |
| 05 §5.10 | epoch proof encoding, `epoch_proof_id` | m9 `epoch_proof`, `epoch_proof_invalid`, `block` |
| 05 §5.10 | epoch claims in order, positional payee lists, `n_leaves = n(E)`, payout split per position (D76, D81, D83) | m9 `chain` (mock chain proofs = encoded chain statement); d65.json |
| 05 §5.11 | genesis block | m9 `genesis`; m9 `chain` block 0 |
| 06 §6.7 | every message type, peer addresses, bounds | m9_p2p `message`, `message_invalid` |
| 06 §6.7 | `Hello`, network id over the genesis id (D53, D134) | m9_p2p `hello`, `hello_invalid`, `network_id` (with the genesis inputs; the Python reference recomputes the genesis) |
| 06 §6.7 | compact-block short ids | m9_p2p `short_id` |
| 06 §6.9, 05 §5.3 | snapshot checks: chunk roots and `nf_root`, sorted leaf list, note frontier, `σ` / `state_root`, coinbase queue `cbq_root` | m9_p2p `snapshot_chunk`, `snapshot_nf_root`, `snapshot_frontier`, `snapshot_state` |
| 06 §6.12 | P2Pool `consensus_id`, side data, share encoding, split seed and split, window, retarget, uncles (non-consensus, D164–D166) | p2pool `consensus_id`, `side_data`, `side_data_invalid`, `share`, `split_seed`, `split`, `window`, `retarget`, `uncles` |
| 02 §2.7, 01 §1.6 | mining key, `mdiv`, mining destinations, `kdm`/`kdmt` (D167) | p2pool `mining_key`; m1a `address` (kind `mining`) |
| 06 §6.1 | TLS 1.3 / `X25519MLKEM768` | integration tests (`kd-p2p/tests/transport.rs`); no byte vectors (rustls) |
| 07 | wallet rules (anchor tip − 9, counters, gap limits, payment proofs) | behaviour, no new derivation: payment proofs reuse m1b `channels` |
| 07 §7.6 | wallet file encryption (Argon2id, XChaCha20-Poly1305) | implementation-local format, not vectorised |
| 05 §5.2 (D67) | header with `state_root`, `weight`, `fees` (u128), `generated` (u128), `epochs_proven`; size bounds 191 / 263 B | d65 `header`, `header_invalid` |
| 05 §5.3 (D68, D69) | `σ`, `R_h`, `R_0`; nullifier indexed Merkle tree; coinbase queue `q_j`, `cbq_root` | d65 `genesis`, `state_root`, `note_tree`, `nullifier_tree`, `cbq`, `cbq_root` |
| 03 §3.6, 05 §5.10 (D76, D80, D83) | coinbase claims section (leaf counts), payee section size, weight part; epoch proof with leaf count and positional list, `Y` | d65 `coinbase`, `coinbase_invalid`, `epoch_proof`, `epoch_proof_invalid` |
| 04 §4.5.3, §4.5.7 (D83) | packing v1 and `n(E)`; `d(n)`, task level, payee positions in level-major order, units per position; positional digest `Y` and node digests | d65 `packing`, `payee_positions`, `payee_digest` |
| 05 §5.7–5.8 (D67, D81, D82, D83) | header-derived economics, header rules 2–5, payout split per payee position and remainder | d65 `economics`, `split` |
| 04 §4.5.1, 4.5.4 | `rec_h`, `P_E`, `A_E`, 56-element chain statement | d65 `header_record`, `economics` (`records`, `p_e`, `a_e`), `chain_statement` |
| 05 §5.10 (D75) | epoch leaf limit | d65 `leaves` |

The `chain` vector is a 67-block devnet-parameter chain built through `ChainState` (real
Poseidon hashing, placeholder transaction proofs accepted by a test verifier, epoch proofs
whose bytes are the encoded chain statement): coinbases maturing at `h + 60` (two outputs from
block 1, an empty coinbase, partially claimed rewards), ten transactions of both shapes with
first-contact outputs, every fee tier and anchors back to genesis, and three
epoch claims in order (epochs 0, 1, 2 at heights 22, 45, 63, with 2, 3 and 1 payees). Per block
it carries the header, body, witness body, `block_id`, `state_root`, `sigma` (σ_h, 160 bytes),
`generated` (`G(h)`), `f_min` (`F_min(h)`), `fees`, `weight`, `cb_total` and `k` (`k_h`); the
`d65_params` object holds the overrides of the D65 reference's parameters. The Python checker
(`kd_ref.chain.ChainState`, which takes σ, the header economics and the payout split from the
independent `refimpl/independent/d65_ref.py`) re-derives per block: genesis (with `R_0` and the
weight fixed point), linkage, MTP, header rules 2–5 and `fees_h ≤ G(h)` (D82), roots, the
number and epochs of the epoch proofs, anchors, witness format and size, implied fees with
`F_min` of the anchor height, coinbase rules (payee groups, split, miner outputs, `cb_total`),
block weight, the epoch leaf limit and `state_root`/σ. Proof verification and RandomX are out
of its scope.

### `d65.json` schema (D65 / D76 native parts)

Generated by `crates/kd-consensus/tests/d65_vectors.rs` with real Poseidon hashing (mock proofs:
a transaction proof is its statement hash, an epoch proof the 224-byte encoded chain statement;
neither enters any vector). Checked by `refimpl/independent/check_d65_vectors.py`, which fails on
unknown sections. Conventions: digests are hex of their canonical 4-byte little-endian elements;
u64/u128 values are decimal strings; `statement` is a list of 56 integers; byte strings are hex.
Top level: `description`, `p` (the field modulus); parameters are mainnet (05 §5.1) unless an
entry has `params` (lower-case 05 §5.1 names, overriding mainnet; the devnet set is
`slow_start 10, epoch_len 20, epoch_min_depth 3, prune_depth 100`).

| Section | Entry keys |
|---|---|
| `genesis` | object: `note_root`, `nf_root`, `q_0`, `cbq_root`, `sigma` (160 B), `state_root` (`R_0`) |
| `header[]` | `name`, `hex`, `block_id`, `size`, every header field (`version` … `nonce`) |
| `header_invalid[]`, `coinbase_invalid[]`, `epoch_proof_invalid[]` | `name`, `hex`: must be rejected by the decoder |
| `state_root[]` | `name`, `height`, `sigma` (160 B), `state_root` |
| `running_state[]` | `name`, `height`, `sigma` (160 B), `acc` (absent for a closed state: `fees_acc`, `weight_acc`, `cb_acc`, `out_index`, `phase`, `q_new`, `q_mat`, `matured_left`, `grp`, `grp_n`, `grp_acc`), `digest` (`D(ρ)`, 04 §4.5.3: `R_h` if closed, else `S12(DS_RUNSTATE, …)`) |
| `note_tree[]` | `name`, `cms[]`, `root`, `count` |
| `nullifier_tree[]` | `name`, `inserts[]` (in order, from the sentinel-only tree), `roots[]` (after each insert), `root`, `count`, `initial_root`, `rejects[]` (values whose insertion must fail afterwards) |
| `cbq[]` | `name`, `height`, `outputs[{pd, v}]`, `cms[]` (coinbase `cm` of output `k` at `height`), `q` |
| `cbq_root[]` | `name`, `slots[{slot, q}]` (unlisted slots are `0^12`), `root` |
| `coinbase[]` | `name`, `hex`, `height`, `outputs[{pd, v}]`, `claims[]` (leaf counts), `extra_nonce`, `payee_section_size`, `weight_part` (`PERM_MULT · (varint_len(n_out) + Σ_miner (32 + varint_len(v)) + |extra_nonce|)`), `hash` |
| `epoch_proof[]` | `name`, `hex`, `epoch`, `n_leaves`, `payees[]` (`P(n_leaves)` pd, positional order), `system_id`, `proof`, `id`, `y` |
| `payee_positions[]` | `name`, `n`, `d`, `k_task`, `task_count`, `count` (`P(n)`), `positions[[k, i]]` (level-major, the root `(d, 0)` last; the chain step has no position of its own, D145), `units[]` (`P(n)` values; the root's entry is `U_INNER + U_CHAIN`), `total_units` (`U(n)`) |
| `payee_digest[]` | `name`, `n`, `payees[]`, `y` (the chain statement's `Y`), `nodes[{k, i, y}]` (every payee tree position) |
| `split[]` | `name`, `payout`, `n`, `units[]` (of the positions of `n`), `values[]` |
| `packing[]` | `name`, `blocks[{height, n_matured, shapes[], n_out}]` (`s(E) … last(E)`), `units[]` (`B`/`C`/`T2`/`T8`), `leaves[{template, first_unit, n_units}]` (`L2`/`L8`/`BL`/`CL`), `n_leaves` (`n(E)`) |
| `economics[]` | `name`, `params`, `headers[]` (hex, from genesis), `rows[]` (by `height`: `G`, `raw`, `base_full`, `base`, `M_L`, `M_S`, `base_p`, `fees`, `agg`, `F_min`, `k_h`, `claimed`, `miner_cap`, `cb_total`, `W_prime`, `header_size`, `block_id`, `state_root`, `claims[{epoch, AGG, incl, payout}]`, `valid`), `records[]` (`rec_h` per height), `p_e[{epoch, root}]`, `a_e[{epoch, root}]`; entries after the first end in one tampered header with `valid: false`, except `fees = G(h) (valid)` (the edge of header rule 4, D82) and `next header (valid)` |
| `header_record[]` | `name`, `height`, `block_id`, `state_root`, `f_min`, `w_prime`, `fees`, `cb_total`, `k_h`, `payouts[]`, `rec` |
| `chain_statement[]` | `name`, `epoch`, `state_root`, `a_e`, `vk`, `n_leaves`, `y` and/or `payees`, `statement[56]` |
| `leaves[]` | `name`, `params`, `blocks[{height, shapes[]}]` (`n_in` per transaction), `valid[]` (a block that would exceed `MAX_EPOCH_LEAVES` is invalid and not counted) |

### Address-checksum vectors (D103, D108)

- `m1a.json` (`refimpl/check_vectors.py`): `address[]` with the 8-byte payload checksum in the
  long encodings (no `short` kind since D132); `addr_checksum[] {hrp, payload_hex, chk_hex}`;
  `address_invalid[] {name, kind, network, encoded}` (valid bech32m, MUST fail: flipped payload
  or checksum byte, checksum of another HRP, missing checksum, length ± 1, the retired HRP
  `kdst`); `sha3_labeled[]` includes `addr-checksum`, `vkey` and none of the retired labels
  (`bucket-offset`, `epoch-key`, `registry`).
- Rust tests: `kd-crypto` `payload_checksum_catches_corruption`,
  `long_encoding_character_substitutions`.

The short-address registry (D101–D113) and its vectors were removed by D132: no
`registry_record`, `registry_bucket`, `registry_set`, `bucket_proof`, `snapshot_reg_chunk`,
`snapshot_reg_root`, `registry_tree` or `registry_leaf` sections, no `params.registry_mult`, no
`reg_root` / `reg_count` in `σ`; the checkers report any of them as stale.

## Transaction circuit (`kd-circuit`)

All circuit tests run in the default suite (`cargo test -p kd-circuit`, ~20–45 s on 16 cores
with the workspace test profile, `opt-level = 2`, depending on load); none is ignored except
`tests::selectors::list_selector_mutants` (a listing for `scripts/layout_mutate.py`) and
`tests::selectors::selector_mutation_baseline` (a reference run, below). They prove
with the consensus parameters (`ProofParams::V1`) and fixed seeds (`StarkProver::insecure_seeded`).

- `poseidon::tests` — the 5-row Poseidon1 decomposition reproduces `kd_crypto::poseidon::permute` (`rows_reproduce_native_permutation`) and the vector of the Poseidon authors' reference instance (`rows_reproduce_reference_vector`; D191: Plonky3's own Poseidon1 instance is not used).
- `tests::circuit_hashes_agree_with_native` — transactions built only with the native `H`/`H2`
  (`kd_core`, `kd_crypto`) give exactly the statement the circuit computes, and satisfy the AIR.
- `honest_2_to_2`, `honest_8_to_2`, `honest_with_dummies` — prove and verify through
  `TxProver` / `ProofVerifier`.
- `tests::coverage::coverage_2_to_2`, `coverage_8_to_2` — **constraint coverage**. Constraints
  are identified by their evaluation index (as reported by `p3_air::check_all_constraints`;
  1 022 for 2→2, 1 070 for 8→2 with the signature slot, D153, of which 298 are the slot's).
  1 751 (2→2) / 1 799 (8→2) tampered traces, grouped by
  family (permutation rounds: every `S`/`A` cell of one permutation; hash inputs: every phase-0
  cell of every permutation kind — sponge length, domain, capacity, padding, absorbed registers,
  chaining; register initial values and carries, including input-side `V` jumps after CM1.4
  (`Tamper::VJumpIn`, the inflation attack); Merkle node placement by either bit, feed-forward,
  H2 padding and position bits at every one of the 32 levels, dummy rules; public `root`,
  `nf[i]`, `cm_out[j]`; range-check bits and limb
  bindings; `ACC` start and step, balance with valid carries, carry bits; the owner-type flag;
  every cell of a copy gap and the Merkle bit carried across a gap; the signature slot: every
  phase-0 cell of each slot permutation kind, where the randomizer, chain values and siblings
  are free, and at least one tamper per remaining slot constraint in `slot_cases` — register
  jumps `Tamper::SlotJumps` of `MU`, `REM`, `CSUM`, `KC`, `β`, `PEND`, `ACCW`, `Q`, `LEFT`, the
  path flags, `QACC`, `NPASS` and `AR` that the slot generator's register machine carries into
  everything computed from them, non-boolean quotient bits and inverse cells of the QB row,
  chain ends and node placements by a changed permutation input, the base signature with
  leaf 4 or height 19). The base transaction's input 0 is an authorized note (owner type 1) of
  a height-3 key signing with leaf 5. Each tamper keeps every derived value consistent
  (`trace::Tamper`, or edits of the witness, of cells nothing else reads, or of public values).
  The test asserts that each tamper violates **exactly one** constraint (witness inputs and
  free cells: none), and that every constraint index, the slot's 298 included, is the unique
  catcher of some tamper; it fails listing uncovered indices. No constraint is excluded as
  redundant (the Q18 merge blocker of `docs/state-of-project.md` is closed). The slot's cells are also covered by
  the two censuses below and by `tests::hwslot`. Only constraint evaluation, no proofs.
- `tests::coverage::single_cell_census` — automated under-constraint check (spec 04 §4.4):
  every cell of the honest trace is changed alone; the cells that violate nothing are exactly
  the documented free cells (`layout` docs; register lifetimes written down independently in
  `live_registers`, including every slot register, the gap rows and the idle permutations).
- `tests::coverage::lifetime_suffix_census` — every register lifetime (`sk`, `nk`, `pd`, `rho`,
  32 feed-forward lifetimes, the Merkle position bit carried across a gap, `V`, `DM` of every
  input; `rho_out`, `V` of every output; written down from the documentation, not from
  `logical_columns`), every row `r` after its first and every register cell `k`: the register
  shifted by `e_k` from `r` to the end of its lifetime must violate exactly the carry of cell
  `k` on the transition `(r − 1, r)` (6 372 jumps for 2→2, 24 504 for 8→2; window evaluation only). This is the
  check the single-cell census cannot make: a carry missing on one transition (audit 2,
  `circuit-audit-2.md`).
- `tests::selectors::slot_lifetime_suffix_census` — the same for every slot register and the
  auth-root register `AR` (review Q18, `docs/reviews/hw-slot-q18.md` finding 1): every live
  transition (`Q`, the `MU` shift register up to each element's load, `REM`, `CSUM`, `KC`,
  `PEND`, `ACCW`, `LEFT`, `BITP`, `PASS`, `QACC`, `NPASS` per path level, `AR` from AUTH to the
  last input's AK.4), including the transitions a selector writes (`MSG.4`, the QB row, chain
  steps, compressions, path levels, AUTH), written down from the slot semantics and not from
  `logical_columns`, must catch a jump of the register with a constraint of the slot group
  (24 349 transitions for 2→2, 36 637 for 8→2).
- `tests::selectors::rows_*` — row tampers, each asserting a violation on one named row, on
  the coverage base and on a second base (the same transaction with a synthetic height-20 slot:
  every path level real with bit 1, the randomizer chosen so that every checksum bit is 0 in one
  of the two signatures): `rows_permutation_inputs` (the input header of every slot permutation:
  digest, 152 chain steps, 76 compressions, 20 levels, AUTH), `rows_chain_ends` (every chain end
  with `β = 0` in one base), `rows_remainders` (every step's remainder relation: the loaded value,
  and the next remainder with the next bit raised), `rows_path` (every level in both bases:
  `LEFT`, the node placement, the root and `h` into AUTH), `rows_copy_gaps` (every copy gap of the
  slot, of an input and of both outputs: the next permutation's input changed while the gap
  keeps its own value) (804 row tampers for 2→2: 250 headers, 111 chain ends, 259 remainder
  relations, 84 path, 100 copy gaps; 805 for 8→2).
- `tests::selectors::selector_mutation_sweep` — see "Selector mutation" below.
- `tests::coverage::segment_uniformity` — on two random traces, the set of nonzero constraints
  of every row (the selectors that are on) is the same at every offset of every input segment
  and of both output segments, up to the per-segment `nf[i]` / `cm_out[j]` bindings; so the
  tampers of the dummy input and output 1 speak for every segment.
- `tests::coverage::negative::*` — named negative tests for constraints 1–11 of spec 04 §4.2
  (plus register carries, sponge headers and a partial-round S-box), for **both** shapes. Each
  asserts that its trace violates exactly one constraint (index) of the expected group
  (`c11_balanced_only_mod_p`: only carry-range constraints), that a proof made against the AIR
  without that constraint (`TxAir::without_constraint`, which replaces it by `0 = 0` and keeps
  all other indices) verifies there, and that the real verifier rejects it.
- `every_statement_field_is_bound` — changing `pool_id`, `root`, each `nf[i]`, each `cm_out[j]`,
  each fee limb or `txid` bytes makes an honest proof fail, for both shapes.
- `malformed_proofs_never_panic` — truncated, extended, random and 300 mutated proofs are
  rejected without a panic; `degree_bits` re-encoded as a three-byte varint (accepted by
  bincode 1) is rejected as `NonCanonical`.
- `tests/proof_vectors.rs` (D199) — the proof encoding vectors `tests/vectors/tx_proof_2to2.bin`
  and `tx_proof_8to2.bin` (real proofs of `testkit::honest(n_in, 199)`, written by the bincode
  1.3.3 encoder that defined the format) have their pinned SHA-256, decode, re-encode to the
  same bytes and verify.
- `tests/codec_differential.rs` (D199) — the codec (`codec::wire`, the project's own serde data
  format) against bincode 1.3.3 as the oracle (the former options, decode then re-encode and
  compare): the vectors encode identically (also every part size), 2 × 1 200 mutations of them
  (bit flips, bytes, truncation, insertion, deletion, varint markers) and longer forms of
  `degree_bits` get the same verdict, value and error class; property tests (512 cases each)
  over a structure with every supported part of the serde data model and KoalaBear elements:
  random values encode identically, mutated encodings and random bytes are judged identically,
  every longer varint form is `NonCanonical`, field elements `≥ p` are rejected. `codec::wire`
  unit tests: varint widths, zigzag, each rejection.
- `separate_randomizer_commitment_is_rejected` — V1 proofs have two commitments (the randomizer
  in the quotient tree, 04 §4.1); an honest proof with a separate randomizer commitment, and a
  V1 proof with a grafted randomization commitment, are rejected, and a V1 proof does not verify
  under the separate layout (both shapes).
- `stark::tests::cached_analysis_matches_symbolic` — the cached degree / constraint layout used
  to skip Plonky3's per-call symbolic analysis equals the real one.
- `layout::tests::factorisation_is_cheap` — the factored selectors reproduce every logical
  selector on every row (checked in `Factored::new`) and their periods sum to 32 096 (2→2) /
  77 152 (8→2), the in-circuit verifier's Horner work (design `hw-wallets-multisig.md` §12).
- `tests::hwslot::*` (D151–D153) — a signer's signature verifies in the AIR in both shapes and
  in a real proof; the dummy slot is a valid one-time signature; forgeries are rejected (other
  `txid`, other key, changed chain value, `ρ`, path, leaf index, height, index beyond `2^h`,
  type flag cleared, a flipped chain bit, a jump of `AR`); `authorized_spend_end_to_end`
  (prover API, both shapes: proves and verifies; missing, foreign or replayed signature and a
  cleared type flag are refused); `authorized_and_plain_spends_look_alike` (statement layout,
  degree, opened-value layout and proof size of a type-1 and a type-0 spend agree; the dummy
  depends on the prover's seed).
- `kd-epoch/tests/leaf_counts.rs` (ignored, measurement) — ALU, Poseidon1 (D191 step 2) and constant counts of
  the four leaf circuits against the leaf profile.

Mutation analysis: `python3 -I crates/kd-circuit/scripts/mutate.py <scratch copy of the
repository> [target dir]` disables one constraint line of `TxAir::eval_constraints` (a line in
a loop disables all constraints it emits) or one register-carry entry at a time and runs the
`kd-circuit` unit tests (the coverage tests first). Never run it on a working tree you edit.

| suite | mutants | killed | survived |
|---|---|---|---|
| before the coverage tests (group oracle `assert_only_group`; audit run, 53 lines + 5 carries) | 58 | 18 | 40 |
| with `tests::coverage` (`mutate.py`: 55 lines + 5 carries) | 60 | 60 | 0 |
| after D64 (rate-12 sponge wiring; `mutate.py`: 55 lines + 5 carries, `docs/benchmarks/circuit-raw/d64-mutate.log`) | 60 | 60 | 0 |

| after audit 2 (`circuit-raw/audit2-mutate.log`) | 60 | 60 | 0 |

Selector mutation. With the block layout of D153, `layout::Factored` makes every selector the
same in all blocks of a region (`Factored::new` panics otherwise), so the smallest selector
change that reaches the verifier is one *pattern entry* of one region, or one segment offset in
every input or in both outputs (a single segment fails `segment_uniformity`).
`tests::selectors::selector_mutation_sweep` (default suite, both shapes) clears every such entry
of every logical selector that is not a global phase column, in the slot regions (head, element
start / middle / end, checksum, path), the inputs, the outputs and the tail, and replays every
test that can see it against the mutated AIR by window re-evaluation: the honest traces of both
bases, the row tampers, both lifetime censuses, every `coverage_*` tamper (exact violation
sets) and the single-cell census. The tamper evaluations are computed once per process and shared
with `coverage_*` and `single_cell_census`. Every mutant must be killed except the 21 listed in
`EQUIVALENT` (per shape): carries of `REM` and `KC` over chain rows where the value is never read
before it is rewritten (before an element's first step, after its last bit, around the checksum
load, after the last chain step), which change nothing. `selector_mutation_baseline` (ignored)
replays only the tests that existed before `tests::selectors` and reports the survivors.
The sweep takes about half a minute for both shapes on 6 threads (test profile).

The replay is checked against real test runs by
`python3 -I crates/kd-circuit/scripts/layout_mutate.py <scratch copy> [--target DIR] [--jobs N]
[--sample N] [--mutants FILE] [--lock FILE]` (`--lock`: the build under `flock -o FILE`): it patches a test-only hook (`KD_LAYOUT_MUTANT`) into
`layout::logical_columns` of the copy, builds the unit-test binary once and runs the whole
suite per mutant (prover and verifier see the same mutant, as with a source edit). Mutants are
written `<Selector>@<kind>:<offset>` as the sweep prints them; the six representative mutants of
the Q18 review always run, `--sample N` adds evenly spaced ones from
`tests::selectors::list_selector_mutants`. A mutant counts as killed only if a test other than
`transcript_seed_and_order_are_pinned` fails (that pin notices only a changed number of periodic
columns and is re-pinned with every layout change).

| suite (selector mutants, 2→2 / 8→2) | mutants | survived |
|---|---|---|
| block layout before the selector-row tests (`selector_mutation_baseline`: the same mutants, only the earlier tests; review Q18 finding 1) | 2 119 / 2 125 | 1 080 / 1 081 (21 / 21 equivalent): 49 % killed |
| with `tests::selectors` (`selector_mutation_sweep`) | 2 119 / 2 125 | 21 / 21, all in `EQUIVALENT`: every other mutant killed |

| suite (source-level, `layout_mutate.py`, whole `kd-circuit` suite) | mutants | killed by a test other than the transcript pin |
|---|---|---|
| block layout before the selector-row tests (review Q18) | 6 | 0 (3 caught only by the transcript pin) |
| with `tests::selectors` (the six, and 12 sampled with `--sample 12`) | 18 | 18 (the AR carry, `AbsOut` and the `ACCW` carry by `slot_lifetime_suffix_census`, the OK1 → OK2 gap by `rows_copy_gaps`, `PathIn` at level 17 by `rows_path` and `rows_permutation_inputs`, `StepIn` by `rows_permutation_inputs`) |

The old `layout_mutate.py` (selector stages `audit` / `one` / `all` / `extend` on the pre-D153
layout's `periodic_columns`) no longer applies; its results on that layout:

| suite (pre-D153 layout) | mutants | killed | survived |
|---|---|---|---|
| before audit-2 fixes (audit's ten source edits) | 10 | 2 | 8 |
| after (`circuit-raw/audit2-layout-mutate.log`): audit / one / all / extend | 10 / 2 903 / 987 / 44 | 3 944 | 0 |
| after: the ten source edits | 10 | 10 | 0 |

`mutate.py` also mutated the (pre-D64) `PD` padding line and the shared register-carry `gate!` line,
which the audit run listed separately; under the old suite the former survived and the
latter (all carries at once) was caught by the register test, i.e. 19 / 60 before.

The coverage tests are finer than line mutants: since every constraint index is the unique
catcher of some tamper, removing any single constraint (`TxAir::without_constraint`) accepts
that tamper.

Benchmarks and parameter reports: `cargo run --release -p kd-circuit --example circuit -- info|bench`,
`crates/kd-circuit/scripts/size_sweep.py`, `crates/kd-circuit/scripts/server_bench.sh`
(see `docs/benchmarks/circuit.md`).

## Devnet of processes (`kd-node/tests/devnet_processes.rs`, ignored)

`devnet_of_processes_with_wallets` starts three `kradod` processes on 127.0.0.1 (devnet,
**real** `StarkVerifier`, real RandomX: light-mode mining, light-mode verification), connected
over the PQ TLS transport; node 1 mines to wallet A, node 2 to a burn address, node 3 only
relays. It checks that the nodes converge, then drives `kd-wallet-cli` processes with **real**
STARK proofs: a first-contact payment (2→2, with a KEM ciphertext), a payment on the
confirmed contact channel (2→2, no ciphertext) and a 100-coin payment that needs three notes
(8→2); B's balance must be exactly 105 coins. `kd-wallet-rpc` then serves wallet B over HTTP
JSON-RPC with bearer-token authentication (unauthenticated requests refused; `get_balance`,
`get_address`, `create_address`, `transfer` back to A, `refresh`, `get_transfers`). Finally the
miners are restarted without mining and all three nodes must report the same height, tip,
`G`, note count and target; A's balance must equal its coinbase total minus payments and fees.
It prints `get_net_stats` of every node (bytes per block, per transaction, per message group)
and a `DEVNET_REPORT {json}` line. Every child process is killed on every exit path (drop
guard), also when the test panics; the last log lines of every node are printed then.

```sh
cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc --bins
cargo test --release -p kd-node --test devnet_processes -- --ignored --nocapture
```

The wallet binaries prove with the STARK prover unless started with `--insecure-mock-proofs`
(even when a workspace-wide `cargo test` compiled the `mock-prover` feature in through
dev-dependency feature unification); the test also checks that no binary uses the mock.
Environment: `KD_BIN_DIR` (directory of
the wallet binaries; default next to `kradod`), `KD_DEVNET_DELAY_MS` (each miner pauses
this long after its own block, `--mining-delay-ms`; default 0, the devnet minimum difficulty of
D118 paces the two light-mode miners at ≈ 5–15 s per block each), `KD_DEVNET_REPORT` (write the
JSON report to this file), `KD_DEVNET_KEEP` (keep the temporary data directory). About 2–3
minutes on a 16-core desktop before D118; expect ≈ 10–20 minutes with the devnet difficulty. Results: `docs/benchmarks/bandwidth.md`.

The same network for manual experiments: `scripts/devnet.sh start|status|cli|rpc|wrpc|stop`
(see `docs/testnet.md`).

## v1 end to end with real proofs (`kd-node/tests/v1_e2e.rs`, ignored; S8 of D65)

`v1_end_to_end_with_real_proofs` runs v1 as a whole with **real** transaction and epoch
proofs and nothing mocked (every daemon verifies with `StarkVerifier` and the pinned epoch keys
of `EpochVerifier::v1`, real RandomX in light mode at the devnet minimum difficulty, the wallets
prove with the real prover), on devnet parameters (`epoch_len` 20, `PRUNE_DEPTH` 100):

1. three `kradod` processes on 127.0.0.1 over PQ TLS (node 1 mines to wallet A, node 2
   burns, node 3 is `--archive` and serves the aggregator); `kd-wallet-cli` wallets with
   deterministic seeds pay a first contact (2→2, KEM ciphertext), a payment on the contact
   channel, a first contact to B's second subaddress, a deposit address and an 8→2 payment;
   B's balance
   and transfers are exact;
2. the aggregator (`tests/e2e/aggregator.rs`, `KD_E2E_AGGREGATOR`) proves every epoch with
   the V1 relations and submits in epoch order; epochs 0…3 must be claimed. Default: the S5
   `krado-aggregator` binary in real mode against node 3, with `--payout-wallet-rpc`
   pointing at a `kd-wallet-rpc` of wallet G (HTTP Basic credentials in the URL): a fresh
   payout subaddress per epoch (07 §7.8; the test checks one distinct `pd` per claimed epoch
   and that G's wallet holds every payout). `KD_E2E_AGGREGATOR=harness` runs an in-process
   harness instead (`ChainTracker` over the node's RPC with boundary checkpoints and rewinds,
   `Prover::prove_epoch` with `C_E` over its own `C_{E−1}`, one fixed `pd`): it records every
   epoch proof's time with the leaf / inner / chain split and the load average (the clean
   per-epoch cost), and holds submissions without pausing its prover (the binary is paused
   with `SIGSTOP` instead). A background hook (`tests/e2e/claims.rs`) checks every claiming
   block of the main chain while `F_min(h)` is in the anchor window: the leaf count, `P(n)`
   payee outputs in positional order, one `pd` per claim, values
   `= payee::split(AGG[E] − min(AGG[E], F_min(h) · EPOCH_PROOF_WEIGHT), n)` with `AGG[E]`
   read while the epoch was complete and unclaimed (`get_epoch_info` reports 0 afterwards);
3. pruning: once the claim of the first payment's epoch is `PRUNE_DEPTH` deep, nodes 1 and 2
   no longer serve its witnesses and report the epoch pruned; the archival node does;
4. a fresh default node and a `--state-only` node join: the logs must show the chain proof of
   the latest claimed epoch verified, the manifest and the nullifier chunks verified,
   "synced from a state snapshot"; both reach the common tip and `σ` of a common block equals
   that of the old nodes;
   the default node's `HISTORY` replay completes (old bodies served), the state-only node
   holds no body below its base;
5. wallet B restored from its seed against the fresh node finds every note (balance and
   transfers equal), and verifies the payment proofs created by A;
6. a **stall** of the proofs (05 §5.10, D71): the aggregator is held (the binary `SIGSTOP`ped)
   once no proof is pending, the miners mine with `KD_E2E_FAST_THREADS` threads, and the
   chain grows until the last claim is `PRUNE_DEPTH` deep, the highest claimed boundary is
   outside the regular snapshot window (`undo_horizon + EPOCH_LEN`), a block of an unproven
   epoch is `PRUNE_DEPTH` deep and the proof lag exceeds 3 epochs (`get_info.proof_lag`,
   `proof_lag_warning`); nothing is claimed; nodes 1 and 2 prune the last claimed epoch but
   keep the witnesses of every unproven epoch (`get_witnesses`, `get_epoch_info.pruned`).
   During the stall a payer wallet D, funded by A, pays B's second subaddress (first contact, KEM
   ciphertext). A fresh default node (6) syncs from the snapshot of the last claimed boundary
   (base = epoch `e_c − 1`, more than `undo_horizon + EPOCH_LEN` below the tip) plus a tail of
   more than `PRUNE_DEPTH` blocks with witnesses, and reaches the same `σ`. Then the
   aggregator resumes: every eligible epoch is claimed in epoch order (the claim checker of
   step 2 checks every payout), and pruning resumes: once the claim of D's funding epoch is
   `PRUNE_DEPTH` deep nodes 1, 2 and 6 delete its witnesses, node 3 keeps them;
7. a reorganisation across an epoch boundary after a claim and **below a snapshot base**:
   submissions are held until the next epoch's proof is ready, node 2 is isolated (new port,
   no peers) and mines a private branch with 3 threads; the proof is released and claimed on
   the public branch, which crosses an epoch boundary and also claims the first epoch `e_b`
   whose last block is above the fork; node 1 stops mining and a fresh node (7) syncs from
   the snapshot of `e_b` (base above the fork); once the private branch is ≥ 3 blocks longer
   node 2 reconnects and all other nodes switch to it (logged reorganisation), the
   disconnected claims return to the pending pool and are claimed again, the aggregator
   rewinds (harness record or "node reorganised" in the binary's log); node 7 logs "the best
   chain forks below the snapshot base: syncing again" and syncs again from an older claimed
   boundary of the common chain (05 §5.10), ending on the winning branch;
8. final agreement of all seven nodes (height, tip, `G`, note count, target,
   `epochs_proven`); the overlay manifests (`get_epoch_manifest`, 06 §6.10.2) of epoch 0 and
   of every epoch whose start boundary the nodes keep: node 3's answer is re-packed and its
   `manifest_id` recomputed (`kd_agg_net::manifest::manifest_from_json`), its leaf count is
   the consensus `n(E)`, nodes 1 and 4 (and the others where they keep the start state)
   answer the same id, and the binary aggregator logged the same manifest when it proved
   the epoch; every claim of the final chain was checked; balances of A (coinbase −
   payments − fees), B (also the restored copy), D and the aggregator's wallet (= the payee
   outputs). Timings, `get_net_stats` of every node, data-directory sizes and the per-epoch
   proving records go to `report.json`.

On the build server (≈ 50–65 min with `RUSTFLAGS="-C target-cpu=native"`, which halves the
proving time; ≈ 15 GB RAM; key generation ≈ 4–6 min on first use):

```sh
cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc -p kd-aggregator --bins
RAYON_NUM_THREADS=32 KD_E2E_DIR=/path/run KD_E2E_OUT=/path/out \
  cargo test --release -p kd-node --test v1_e2e -- --ignored --nocapture
```

Environment: `KD_E2E_AGGREGATOR` (`binary`, default, or `harness`), `KD_E2E_AGG_JOBS`
(`--jobs` of the binary, default 2), `RAYON_NUM_THREADS` (prover threads; also inherited
by the daemons and wallets), `KD_E2E_DELAY_MS` (`--mining-delay-ms` of the miners, default 0),
`KD_E2E_FAST_THREADS` (mining threads of nodes 1 and 2 from the stall until pruning resumes,
default 6), `KD_E2E_DIR` (work directory, kept; else a temporary one, kept with `KD_E2E_KEEP`), `KD_E2E_OUT`
(`report.json`, `e2e.log`, `aggregator.log`, the node logs; default `<work dir>/out`),
`KD_BIN_DIR` (directory of `kd-wallet-cli`, `kd-wallet-rpc` and
`krado-aggregator`), `KD_E2E_NODE_LOG` (`RUST_LOG` of the daemons, default `info`). Every child
process is killed on every exit path (drop guard), and on a panic the last log lines of every
node are printed. Results: `docs/benchmarks/v1-e2e.md`.

## Real-proof rollback past maturity and the anchor window (ignored)

`kd-node/tests/v1_deep_reorg.rs` uses two independently verifying in-process nodes,
real RandomX, v1 wallet proofs and a recursive epoch proof. A test-only Devnet
profile keeps undo for 102 blocks so the rollback can exceed the stock 60-block
maturity and 100-block anchor windows without modifying any shipped profile.
It measures the disconnected count against the actual common ancestor, checks
both wallets' state against canonical winning outputs, and confirms a replacement
payment and epoch re-claim. It does not exercise daemon-to-daemon network or
snapshot recovery and does not replace the process E2E or bandwidth checks.

```sh
cargo test --locked --release -p kd-node --test v1_deep_reorg -- --ignored --nocapture
```

[Verified 101-block result](benchmarks/v1-deep-reorg-20261128.md).

## Network traffic counters

- `net::stats::tests::counts_frames_and_messages` (unit) — bytes through the counting stream
  wrapper and per-type message counters, totals kept after a peer disconnects.
- `tests/net.rs::traffic_is_counted_per_peer_and_served_over_rpc` — two in-process nodes: what
  one sends is what the other receives, every byte but the `Hello` exchange belongs to a counted
  message, and `get_net_stats` serves the same numbers over JSON-RPC (an error without a
  networking service).

## Redundant downloads (each witness at most once per node)

Spec 06 §6.3/§6.4, decisions D55/D56; asserted with the traffic counters.

- `net::sync::tests::local_witnesses_are_not_downloaded_again` (unit) — a fully downloaded body
  with local witnesses: complete without a request; a missing suffix paged with `GetWitness`
  from its first index; gaps fetched by index with `GetBlockTxs` (in prefixes); prefill applies
  once.
- `net::sync::tests::wrong_block_txs_and_foreign_local_witnesses` (unit) — a `BlockTxs`
  transaction that is not the body's, too many / empty / oversized replies; a local witness
  that differs from the committed one (`witness_root` mismatch) makes the node fetch every
  witness from the peer (no penalty); local witnesses above `WITNESS_MAX` are not used.
- `tests/net.rs::stem_transactions_complete_blocks_announced_by_peers_that_know_them` —
  scenario (a): stem path C → B → A, A mines the transaction; B and C complete the compact
  block from their stem pools (no `GetBlockTxs`), the stem pools are empty afterwards, and the
  witness-carrying messages received are exactly A 1, B 1, C 0.
- `tests/net.rs::full_block_download_takes_witnesses_from_the_mempool` — scenario (b): three
  nodes download a 3-transaction block in full (header-first sync) holding transactions
  {0, 2}, {0, 1} and all: they receive exactly one `BlockTxs` with transaction 1, one
  `Witness` page with witness 2, and nothing (byte counts checked).
- `tests/net.rs::reorg_takes_witnesses_from_the_replaced_blocks` — a competing branch that
  repeats a transaction of the node's own (replaced) main-chain block: no witness downloaded.
- `tests/net.rs::known_transactions_are_not_requested_again` — `InvTx` of a mined transaction
  and of an own stem transaction announced by its stem relay: no `GetTx`; the stem phase ends.
- `tests/net.rs::stem_transactions_stay_hidden_until_fluffed` — the privacy side: towards a
  peer that does not know we hold it, a stem transaction is still requested (`GetBlockTxs`,
  `GetTx`).

## Wallet RPC

- `kd-wallet-rpc` unit tests: access control (token, HTTP Basic, Host filter, token file mode)
  and every method without a node.
- `kd-wallet-rpc/tests/with_node.rs::wallet_rpc_pays_through_a_node` — `kd-wallet-rpc` over a
  wallet whose node is an in-process `NodeCore` behind the daemon's HTTP JSON-RPC (mock proofs
  and PoW): `refresh`, `get_height`, `get_balance`, `get_address`, `create_address`, `transfer`
  (and its error paths), `get_transfers`; the recipient wallet sees the payment.

## Authorized accounts in the wallet (owner type 1, 02 §2.8, 07 §7.13–7.14)

- `kd-wallet` unit tests: `signer::tests::*` (checked signing requests including the account
  index, persistent high-water mark, restore floor, exhaustion, the trait status;
  `parallel_key_generation_matches_the_reference`: the multi-threaded key generation gives the
  reference `SigningKey::generate` root), `prover::tests::implied_auth_root_is_what_verify_checks`
  (the native slot computation `check_witness` uses for type-1 inputs), `records::tests` (the
  `signed` flag of sent records, old records decode with `signed = false`).
- `kd-wallet/tests/authorized.rs` (mock proofs, in-process node):
  `authorized_account_receives_spends_and_is_seen_by_its_fvk` — an authorized wallet file
  receives coinbase, pays a type-0 wallet twice (every spend signed, one leaf each, the mark in
  `<wallet>.signer`), balances on both sides; a view-only wallet from the type-1 `kdx` sees the
  same notes, spends and history and cannot spend; reopen (mark from the state file, next leaf),
  reopen without the state file (the wallet's own copy of the mark);
  `restored_signer_starts_at_the_restore_floor` — a restore from seed signs first with leaf
  `restore_floor(highest confirmed self counter) = 512`, once;
  `counters_of_signed_transactions_are_never_released` — a signed transaction whose proof
  fails, a signer transport failure and the abandon of a signed transaction keep their self
  counters reserved, a declined request releases its counter; a signer of another key and a
  signer for a type-0 wallet are refused;
  `an_authorized_account_pays_a_full_address_by_first_contact_every_time` — two payments of an
  authorized account to the same address are both first contacts (a type-0 wallet's second
  one uses the contact channel; D183 amended 2026-11-16).
- `kd-wallet` signer unit tests of 2026-11-16: `a_contact_channel_payment_is_refused` (a
  contact-channel payment with every field right is refused, no leaf used; the same payment as
  a first contact is signed), `counters_at_the_bound_are_refused` (deposit and change counters
  `2^20` refused, `2^20 − 1` signed; D190), `the_step_limit_bounds_change_counters` (a change
  counter at `mark + W_self/2 + 1` refused, at `mark + W_self/2` signed; D190 amended),
  `a_restore_raises_the_counter_mark_from_the_chain`; `kd-wallet/tests/authorized.rs::
  a_restored_signer_counter_mark_follows_the_chain` (a restored wallet's fresh signer signs the
  next change counter 801 after the chain's 800).
- `kd-wallet/tests/deep_scan.rs` (D190, mock proofs, in-process node):
  `a_deep_scan_finds_a_deposit_payment_at_the_last_counter` — a deposit payment on counter
  `2^20 − 1` is missed by the normal scan, found and credited by a deep scan of the address,
  spendable, and kept across a full rescan; the payer's next payment (counter `2^20`) is refused;
  `contact_channels_deep_scan_and_bound` — the same on a contact channel (a deep scan of the
  subaddress's received channels), and at the bound the payer makes a new first contact;
  `deep_scan_targets_are_checked` — the self channel needs the full viewing key, an unwatched
  deposit address is an error; `a_tag_indexed_after_its_block_is_still_found` — a missed
  payment whose tag another payer's later payments bring into the window is still found;
  `a_contact_payment_before_its_first_contact_is_not_reported` — an output mined before its
  channel's first contact (which no rescan can credit) is not reported.
  `kd-wallet-rpc/tests/with_node.rs` calls `deep_scan` and checks
  its parameters.
- `kd-wallet/tests/real_proofs.rs::authorized_account_spends_with_real_proofs` — the same spend
  with the STARK prover (signature in the slot) verified by a node with the real verifier.
- `kd-wallet-rpc/tests/with_node.rs::authorized_wallet_rpc_signs_transfers` — `transfer` over
  the wallet RPC signed by the software signer, `get_signer_status` before and after.

## Stratum bridge (`kd-stratum`)

- Unit tests: nonce layout and template validation (`job::tests`), share/network target
  conditions and the network-target cap, vardiff steps and bounds (`vardiff::tests`), the
  bounded line reader and the submit token bucket (`server::tests`).
- `tests/fake_daemon.rs::share_flow_against_a_scripted_daemon` — a scripted daemon RPC and a
  test Stratum client mining with light-mode RandomX: login and first job (`rx/xkd`, seed,
  target, blob), a valid share, duplicate, bad hash, malformed nonce, unknown job, wrong
  session, keepalive, unknown method; a tip change pushes a new job and makes the old one stale
  (`Block expired`); a share meeting the network target is submitted as the exact solved
  header and the next height's job follows; distinct extra-nonces per job; low-difficulty
  rejection (second bridge, start difficulty 2^62); unsupported `algo`, malformed JSON and
  over-long lines close the connection.
- `tests/fake_daemon.rs::connection_limits_and_login_timeout` — per-IP connection cap, login
  timeout, slots released.
- `tests/with_node.rs::blocks_mined_through_the_bridge_reach_the_node` — in-process `kd_node`
  RPC with real light-mode RandomX on the devnet target: shares through the bridge become
  blocks on the node paying `--miner-pd`; the bridge follows the tip.
- `tests/with_node.rs::real_daemon` (ignored) — against a running
  `kradod --network devnet`:
  `KD_STRATUM_DAEMON=http://127.0.0.1:38481 KD_STRATUM_MINER_PD=<pd> cargo test -p kd-stratum -- --ignored real_daemon`.

## Epoch circuits (`kd-epoch`, D65 / S4)

Default suite (`--release`; run-only witness generation for the rule tests, `ParamSet::TEST`
proofs where a proof is needed):

- Native model and data: `rho_vectors` (`D(ρ)` = the `d65.json` vectors), `native_packing`
  (packing v1 on hand-made unit streams, the streaming packer, differential against
  `kd_agg_net::packing`), `native_chain` (epochs of `ChainState` chains replay to the
  consensus σ, `D_0 = R_{s(E)−1}`, `D_n = R_{last(E)}`, `n = n(E)`),
  `native_synth`, `native_txs` (synthetic epochs of every coinbase shape, real transaction
  proofs, native rejection of each data rule), `fixture_chain` (real-proof devnet chains:
  `ChainTracker` epoch data is consistent with kd-consensus).
- Leaf circuits: `leaf_gadgets` (every gadget against kd-core / kd-consensus: note append, IMT
  insertion of nullifiers, queue, `P_E` openings, coinbase `cm`, varint, fee,
  window, limb edges; devnet = mainnet for every hard-coded constant), `leaf_templates`
  (preparation under V1 and TEST, all-inactive leaves prove for every class of `d`),
  `leaf_items`, `leaf_tx` (`L2` / `L8` with real transaction proofs proven and verified;
  tampering), `leaf_bounds` (accumulator bounds, non-canonical output limbs),
  `leaf_replay` (synthetic epochs: every leaf runs and exports the native statement).
- `negative_rules`: one violated transition rule per case (04 §4.5.2, D87; maturity, item order,
  anchors, fees and kinds (including the reserved kind bit 3), nullifiers, coinbase groups, Close sums, `R_h`, `h`
  overflow, `d`, `pd`); each must make the leaf circuit fail while the honest witness passes.
- `differential`: every complete epoch of real-proof devnet chains — native replay = kd-consensus
  σ and `n(E)`, packing = `kd_consensus::packing`, every leaf run through its circuit exports the
  native statement (seeds 2, 3 with `--ignored`).
- Tree and chain: `tree::tests` (canonical shape, padding, bounded-memory schedule, positional
  `Y` = the native digest), `inner` (every `I_k` rule violated once, classes, padding, pinning),
  `chain`, `cycle` (the P0 cycle table, the boundary pin of `C` (D86), the root-key list,
  `prev.vk`), `verifier` (every statement field, B/C keys, `ChainStatement` entry point),
  `decode` (truncations, bit flips, hostile lengths, random bytes: errors, never a panic),
  `keys` (deterministic keys, pins, embedded V1 keys = pins, `VK_C`, regeneration of the leaves
  and `I02`), `patches` (vendored Plonky3-recursion patch regression tests).

Ignored (heavy; `cargo test --release -p kd-epoch -- --ignored`): `prover_epoch`
(`B_0 → C_1 → C_2` over a devnet chain from `ChainTracker` data under `ParamSet::TEST`, verified
against the consensus `ChainStatement`, wrong statements rejected, resumable store),
`keys::v1_keys_regenerate_to_their_pins` (all 29 V1 relations, ≈ 10 min),
`keys::all_29_test_relations_generate_and_pin`, `differential` seeds 2 and 3,
`bench_nodes` (measurement, `docs/benchmarks/epoch-aggregation.md` §11).

Tools: `cargo run --release -p kd-epoch --bin epoch-tool -- keygen|bench`. Upstream
Plonky3-recursion test shards on the patched tree: `vendor/README.md`. `kd-aggregator` uses the
D65 interface since S5 (`crates/kd-aggregator/tests/real_solo.rs`, `real_overlay.rs`).

## Aggregator overlay (`kd-agg-net`, 06 §6.10)

- `kd-node/tests/manifest_rpc.rs` (default): the node RPC `get_epoch_manifest` on a 270-block
  devnet chain with real Poseidon hashing (development proof verifier): transactions of both
  shapes, maturing coinbases, claims with payee outputs. Every published manifest is read
  through `RpcManifestSource` (re-packing, canonical digests, `manifest_id`) and equals the
  manifest of a native replay from genesis with witnesses (the aggregator's path); its leaf
  count is the consensus `n(E)`, `D_0 = R_{s(E)−1}`, `D_n = R_{last(E)}`; `null` before
  `MANIFEST_DEPTH`; an error once the start boundary is no longer kept. The overlay
  participants of `kd-aggregator` start an epoch only on the node's manifest and require it to
  equal their own replay's (`tests/real_overlay.rs`, heavy).

All default tests; the mock backend (`MockProver`, hash stand-in) replaces the D65 epoch prover.

- Unit tests (`src/*.rs`): packing v1 (empty epoch = 23 `BL` leaves, mixed streams, every leaf
  active and the stream covered, non-consecutive heights rejected); positions (padding ≤ 1 per
  level, `U(k, i)` against a brute-force count for `n < 300`, `k_task` examples, the structural
  bound `S + T(S) + 1 ≤ 128` for sampled `n ≤ 2^23`); positional payees (payee positions ≤ 128
  with units summing to the epoch total, `compose` per position, wrong children refused, codec
  bounds); manifest (deterministic, branch-bound id, task/checkpoint structure, JSON round trip,
  tampered id / leaves / digests rejected, RPC client); mock proofs (subtree root verifies,
  tampering and wrong keys detected, chain credit); codec (round trip, every strict prefix and
  trailing byte rejected, every count/hops/lease/level/relation bound, non-canonical varints,
  oversize `AggNode` refused by the size policy, main-network types refused, `decode` never
  panics and re-encodes canonically on random input — proptest); token buckets, ban decay,
  bounded sets, inbound limits; claim table (lease caps, extension by the task's proof, renew once, claim age,
  assembly leases waiting for inputs, per-position and per-peer bounds, release); proof store
  (alternatives, quota, own proofs kept); address book (non-routable refused, per-source bound,
  forgotten after 5 failures).
- `tests/sim.rs` (deterministic simulator, no sockets):
  `happy_path_eight_participants_prove_every_position_once` (every node of the tree and the
  chain step proven exactly once, one chain proof, every participant paid exactly its
  positional units); `randomized_large_overlays_complete_within_the_payee_bound` (100
  participants of mixed speed and worker counts on sparse meshes, 3 seeds: completion, ≤ 128
  positional payees, units sum to the epoch total, nobody paid more than its work, duplication
  ≤ 25 %); `crashed_claimant_is_taken_over` (a crash mid-epoch); `fake_claim_flooding_does_not_stall` (two griefers
  claiming every position with fresh claim ids every 20 s and serving nothing: completion within
  `1.5 × honest + 2 · lease`, no griefer paid); `withheld_fake_proofs_do_not_stall` (the griefers
  also announce fake task proofs as held and never serve them: completion within 5 × the honest
  time, measured ≈ 4×); `closed_group_coordinator_assigns_and_assembles`;
  `claim_flood_is_bounded`; `wrong_payee_count_and_unsolicited_proofs_cost_points`.
- `tests/overlay_tls.rs` (real TLS 1.3 `X25519MLKEM768`, ALPN `krado-agg/1`, 127.0.0.1):
  `eight_participants_share_one_epoch_over_tls` (discovery from one configured peer, one epoch
  shared by 8 participants: exactly one chain proof, every position proven once, every payee
  entry with the expected units); `alpn_service_bit_and_oversize_frames` (a `krado/1`
  client is refused, a `Hello` without `AGGREGATOR` is disconnected, an oversize frame gets the
  peer disconnected and banned).
- `kd-p2p`: the transport's ALPN is configurable (`TransportConfig::alpn`); the existing
  transport tests cover the main-network ALPN.

## DoD 5: sync from epoch proofs (05 §5.10, 06 §6.9)

- With real transaction and epoch proofs: `kd-node/tests/v1_e2e.rs` (ignored, above): fresh
  default and `--state-only` nodes sync from the snapshot of the latest claimed boundary of
  pruning peers (same `σ` and tip), and a wallet restored from its seed on the
  fresh node finds every note and verifies payment proofs. (The former M8-era test
  `kd-aggregator/tests/epoch_e2e.rs` was removed with the D65 rewrite of the aggregator.)
- Snapshot sync (05 §5.10, 06 §6.9, D72, D90–D93; the D61/D62/D66 sync without witnesses and
  its tests are removed):
  - `kd-node/tests/snapshot_sync.rs` (node level, mock proofs):
    `fresh_node_syncs_from_a_snapshot_restarts_and_replays_history` (header sync, `E*` and the
    lower candidates, chain proof, manifest, chunks, `StateFields`, install as the base, the
    node serves the same snapshot, tail with witnesses, restart in the middle of the tail,
    HISTORY replay with a body not matching `tx_root` refused, same state as the source),
    `a_node_that_is_not_far_behind_does_not_need_a_snapshot`,
    `every_part_of_a_snapshot_is_checked_on_install` (forged chain proof, proof of another
    epoch, σ, frontier, queue, chunk roots, leaf order, missing leaf, state vectors),
    `history_replay_detects_an_invalid_old_body` (an old body below the base that this node's
    rules refuse — the chain was produced under another top fee tier, so the block's implied
    fees differ from its header's `fees`; the chain proofs are mocks, so only the replay
    notices: the node falls back to the state before it, no template on the invalid chain),
    `reorgs_across_a_boundary_and_below_the_base_after_a_snapshot_sync` (boundary record
    rebuilt on the new branch; a fork below the base sets `needs_resync`, the node syncs again
    from the new chain's snapshot).
  - `kd-node/tests/snapshot_net.rs` (over TLS): `fresh_node_syncs_from_a_snapshot_over_the_network`
    (pruning peers only, old witnesses never downloaded, HISTORY replay from the peers, follows,
    restart), `forged_chain_proof_is_penalised`, `forged_manifest_is_penalised` (100 points, the
    node syncs from a lower claimed epoch), `corrupted_chunk_is_penalised_and_fetched_elsewhere`
    (50 points, the chunk comes from an honest peer), `snapshot_data_is_served_to_at_most_four_peers_at_once`
    (06 §6.8 slots; chain proofs and state vectors to anyone).
  - `kd-node/tests/header_rules.rs`: economic header rules on every header of a batch and on side
    branches, a claiming block without its pruned epoch proofs (`n_ep = 0`) is not wrong data,
    the stored queue slots are checked at startup.
  - Units: `kd-consensus` `imt::tests::snapshot_chunks_of_a_two_chunk_tree`,
    `cbq::tests::genesis_and_updates_match_definition` (snapshot form at every height, also
    below 63), `tests/state.rs::state_rebuilt_from_a_boundary_snapshot_continues_like_the_live_one`
    (and the `FullProofsOptional` / `History` validation modes); `kd-core`
    `tree::tests` (frontier snapshot form); `kd-storage` `boundary_records_and_next_logs`;
    `kd-node` `net::sync::tests::claiming_block_without_its_pruned_epoch_proofs_is_accepted`.
  - `kd-wallet/tests/scenarios.rs::blocks_the_node_has_not_checked_are_scanned_only_against_their_state`
    (D92: without `σ_h` the wallet stops, with it it scans and checks its note tree, a wrong `σ_h`
    is refused).

Ignored (heavy; `cargo test --release -p kd-epoch -- --ignored`):

- The current list is in "Epoch circuits" above, among them `tests/keys.rs::v1_keys_regenerate_to_their_pins`
  (all 29 V1 relations, ≈ 10 min on 16 threads) and `tests/leaf_counts.rs::leaf_counts` (leaf
  table counts). The M8-era `tests/tree.rs` (`tree_m3`, …), `regenerated_keys_match_pins_to_max_depth`
  (27 relations) and `src/tests.rs::leaf_heights` no longer exist.

Tools: `cargo run --release -p kd-epoch --bin epoch-tool -- keygen|bench` (key generation,
profiles, benchmarks; `docs/benchmarks/epoch-aggregation.md` §10). Upstream Plonky3-recursion
test shards on the patched tree: `vendor/README.md`.


## Fuzzing (`fuzz/`, `scripts/fuzz.sh`)

Coverage-guided fuzzing (libFuzzer through cargo-fuzz, `docs/dependencies.md`) of every decoder
and validator that consumes untrusted bytes. `fuzz/` is a separate workspace that needs a
nightly toolchain; it is **not** part of `scripts/check.sh` (far too slow). Every crash found is
fixed and becomes an ordinary unit test of the crate (the minimised input, or an equivalent
input built in the test when the crash file is large; listed below), so `check.sh` keeps the
regressions.

On the build server (own `CARGO_TARGET_DIR`; it is shared: at most 16 fuzzing processes, nice 10,
with `FUZZ_RSS_MB=2048` when 16 run at once):

```sh
scripts/fuzz.sh build                 # every target: release, debug assertions + overflow checks
scripts/fuzz.sh seed --epoch          # corpus from the vector files + gen_seeds (real proofs;
                                      # --epoch: optimised native gen_seeds, real epoch proof)
scripts/fuzz.sh run 1200 4            # 20 min per target, 4 at a time (nice 10); logs in fuzz/logs
scripts/fuzz.sh tmin T fuzz/artifacts/T/crash-…   # minimise; repro: scripts/fuzz.sh repro T FILE
```

Builds use `--sanitizer none` (the code under test is safe Rust; what is looked for is panics,
overflow, aborts, timeouts of 60 s and allocations above 4 GiB). Every target checks "no panic";
the decoders also check that a successful decode re-encodes to the input byte for byte (the
canonical-encoding rule of 01 §1.1, 05 §5.2).

| Target | Code under test | Extra property |
|---|---|---|
| `core_tx`, `core_header`, `core_block_body`, `core_witness`, `core_coinbase`, `core_epoch_proof` | `kd-core` wire decoders (`decode_witnesses` with a count prefix) | round trip; ids and roots computable; epoch proof passes `check_form` |
| `core_misc` | `Frontier`, `NotePath`, `TxStatement::decode_list`, `StateVector`, `NfLeaf` | round trip |
| `p2p_message` | `Message::decode`, every type (snapshot sync `0x50`–`0x57` included) | round trip, type byte, per-type size limit |
| `agg_overlay` | `kd_agg_net::OverlayMessage::decode` (aggregator overlay, 06 §6.10), every type | round trip, type byte, size limit |
| `p2pool_message` | `kd_p2pool::codec::PoolMessage::decode` (P2Pool overlay, 06 §6.12.7), every type; `SideData` and `Share` decoders (06 §6.12.2) | round trip, type byte, size limit; `-max_len` 4 MiB (a `ShareTxs` decodes up to the 32 MiB frame and is served in 4 MiB pages; every other type is under 300 KiB) |
| `p2p_snapshot` | `kd_p2p::snapshot` checks on decoded `SnapshotManifest` / `SnapshotChunk` (state part vs. its `state_root`, chunk roots, chunk length and root, sorted leaves) | a chunk verifies against its own root iff its length is right |
| `p2p_framing` | `FrameReader` + `MessageSizePolicy` over an arbitrary stream, four configured maxima | no frame above a limit; framed messages round-trip |
| `p2p_hello` | `Hello::decode`; the whole `handshake` against a peer sending the input | a completed handshake is on our network and re-encodes |
| `p2p_onion` | `kd_p2p::onion::parse_circuit_id` (Tor's PROXY v1 header of an onion-service stream, D137) on the input; `read_circuit_id` on the input as the stream | an accepted line is `PROXY TCP6` with six fields, ≤ 107 bytes, its source in the circuit-id prefix spelling the id, canonical ports; the reader consumes exactly the bytes up to the first LF (≤ 107) and agrees with the parser |
| `crypto_address` | `kd_crypto::address::decode`/`decode_as`, `FullAddress`, `kd-core` `Ivk`/`Fvk`/`DepositAddress`/`MiningKey`, `F4Jumble⁻¹` | re-encoding reproduces the string; typed parsers agree |
| `wallet_node_url` | `kd_wallet::http::Endpoint::parse` (node URLs with `#kdn1…`), `Fingerprint::from_str`, `discovery::endpoint_url`, `NodeKeys::from_json` (06 §6.11, 07 §7.11) | a fingerprint re-encodes to the lowercase input; an accepted public-node entry is an `https://` URL with a fingerprint; stored keys round-trip |
| `crypto_seed` | `Seed::from_phrase`, `master` | phrase round trip |
| `crypto_authsig` | `kd_crypto::authsig::Signature::from_bytes` (a signer's type-1 authorization signature, D152), `verify` under fixed keys of heights 0 and 2 (`kd_fuzz::AuthSigFixture`) | round trip, length of the height, leaf below `2^h`; a signature that verifies is the key's honest one for its leaf (seeds: the honest signatures, from `gen_seeds`) |
| `circuit_proof` | `StarkVerifier::verify_bytes` for fixed 2→2 and 8→2 statements | nothing verifies (seeds: real proofs of other statements) |
| `codec_proof_diff` | `kd_circuit::codec::decode` against bincode 1.3.3 (the oracle: the codec's options until D199, decode then re-encode and compare) | same accept/reject, same value, same error class (seeds: the proof vectors and real proofs) |
| `codec_wire_diff` | the wire format `kd_circuit::codec::wire` against bincode 1.3.3 for a structure using every supported part of the serde data model and smaller types | same accept/reject, value and error class (seeds: `kd_fuzz::codec_diff::samples`) |
| `epoch_proof` | `EpochVerifier::v1().verify` (pinned `B` and `C`) for fixed chain statements of epochs 0 and 1 | nothing verifies (seed: a real chain proof `B_0` of another statement) |
| `consensus_block` | `check_header`, `apply_block`, `apply_block_without_witnesses` on a fixed 12-block devnet chain (Poseidon, mock proofs) | a connected block undoes to the exact previous state |
| `stratum_json` | `Template::from_rpc`, `parse_nonce`/`parse_hash`/`parse_target`, share targets | job blob is a header |
| `wallet_header` | `crypt::decode_header`, `unlock` (wrong password) | bounded KDF parameters; never unlocks |
| `wallet_records` | `kd_wallet::records` decoders, `PaymentProof`, `Cipher::open_record` | round trip; foreign ciphertexts never open |
| `wallet_file` | `Wallet::open` of a fuzzed file (redb, header, Argon2id, records) | — (slow: one Argon2id per intact header) |
| `wallet_rpc` | `kd_wallet_rpc::module` via `raw_json_request` (in-memory wallet, offline node) | — |
| `rpc_guard` | `kd_node::rpc::guard::{sniff, count_values}` (the node's RPC admission scanners, D176) | `sniff` on a prefix is "need more" or its answer on the whole body; on a body jsonrpsee accepts as a call or notification it names jsonrpsee's method (and finds it if the body has no escapes); `count_values` never refuses malformed JSON and, on a body serde_json parses, accepts exactly the bounds at or above the body's own value count and batch length |

The STARK targets and `wallet_file` replace libFuzzer's abort-on-panic hook
(`kd_fuzz::allow_caught_panics`): the verifiers wrap Plonky3, and `kd_wallet::db` wraps opening
the redb file, in `catch_unwind` by design, so a caught panic is a rejection (logged as
`FUZZ-CAUGHT-PANIC`), while a panic that escapes still aborts. The Stratum session loop
(`server::Conn`) is private and needs a daemon and RandomX; it is covered by
`tests/fake_daemon.rs`, the fuzzer covers the parsers it calls.

**Campaign of 2026-10-21** (build server, nightly-2026-10-01, cargo-fuzz 0.13.2, one core per
target): 20 min per target (round 1; `epoch_proof` again with a real epoch proof as seed,
`agg_overlay` after merging `kd-agg-net`, `p2p_snapshot` / `p2p_message` / `p2p_framing`
again after the snapshot messages `0x50`–`0x57` were merged: 9.1 M / 96 M / 22 M), then
5 min per target on the final merge with `main` (positional payees).
Executions (20-min run): `core_header` 361 M, `core_witness` 350 M, `wallet_records` 280 M,
`agg_overlay` 235 M, `core_tx` 127 M, `p2p_message` 114 M, `p2p_hello` 106 M, `core_misc` 85 M,
`core_epoch_proof` 81 M, `core_block_body` 64 M, `stratum_json` 50 M, `crypto_seed` 46 M,
`p2p_framing` 35 M, `core_coinbase` 28 M, `crypto_address` 11 M, `consensus_block` 5.7 M,
`circuit_proof` 446 k, `epoch_proof` 467 k (real seed; 13.7 M without), `wallet_rpc` 142 k,
`wallet_header` 10.5 k, `wallet_file` 8.2 k (Argon2id per intact file). No decoder, verifier
or consensus check panicked, broke the round trip or accepted a forged proof.

**Campaign of 2026-11-14** (recorded on 2026-11-20 from the coordinator's notes and the run
logs kept on the build server; the commit was not recorded: the code of 2026-11-14, after D175
and before the node audit of 2026-11-15, D176 and D184): all 24 targets of the time, 8 at a time
(nice 10, one core each), 29 min per target (`core_misc`, `crypto_seed`, `circuit_proof`,
`consensus_block`, `stratum_json`, `wallet_records`, `p2p_snapshot`: 10 min). Executions:
`core_witness` 515 M, `core_header` 486 M, `agg_overlay` 420 M, `core_tx` 260 M, `p2p_hello`
225 M, `p2p_message` 203 M, `p2pool_message` 196 M (its first run, without the 4 MiB
`-max_len`), `wallet_records` 172 M, `core_epoch_proof` 155 M, `wallet_node_url` 131 M,
`core_misc` 117 M, `epoch_proof` 114 M, `core_coinbase` 83 M, `core_block_body` 63 M,
`crypto_address` 50 M, `p2p_framing` 50 M, `stratum_json` 40 M, `crypto_seed` 26 M,
`p2p_snapshot` 6.5 M, `consensus_block` 3.7 M, `wallet_rpc` 480 k, `circuit_proof` 157 k,
`wallet_header` 117 k, `wallet_file` 6.3 k. No crash, timeout or out-of-memory artifact in any
target. `epoch_proof` ran without a real chain proof: `seed --epoch` was aborted (the key
generation in the instrumented fuzz build did not finish one leaf relation in 29 min), which
led to the optimised native `gen_seeds` build (historical-commit-058); with it, `epoch_proof` ran again on
2026-11-15 from a real chain proof `B_0` of the keys of that day (four 29-min chunks, coverage
2 825 against 74 without the real seed, no artifacts). The keys changed afterwards (D191 step 2,
D192, D193).

**Campaign of 2026-11-20** (branch `fuzz5`, code of `main` historical-commit-019 plus the three new targets,
commit historical-commit-016; build server, nightly-2026-10-01, cargo-fuzz 0.13.2, `--sanitizer none` with
debug assertions, 16 targets at a time, one core each, nice 10, `FUZZ_RSS_MB=2048`, chunks of
30 min under the build lock). Seeds: `scripts/fuzz.sh seed --epoch` at historical-commit-016 with
`FUZZ_SEED_THREADS=6` (20 min including the 6.5-min native build of `gen_seeds`; peak 5.1 GB):
the vector seeds of `seed_corpus.py`, the fixture blocks, real 2→2 and 8→2 transaction proofs,
the honest authorization signatures of `crypto_authsig`, the wallet file and header, and a real
v1 chain proof `B_0` of the current keys (1 569 712 bytes; `epoch_proof/real_e0`, also as
`core_epoch_proof` and `p2p_message` seeds; sha256 `706d0548…1344cfd6`). The corpora are not
committed (`fuzz/.gitignore`); they are regenerated with the same command. Time per target:
90 min for the network- and parser-facing targets (`p2p_message`, `p2p_framing`, `p2p_hello`,
`p2pool_message`, `agg_overlay`, `p2p_onion`, `rpc_guard`, `wallet_rpc`, `crypto_authsig`),
60 min for `p2p_snapshot`, `stratum_json`, `epoch_proof`, 30 min for the others. Coverage is
libFuzzer's `cov` (edges) / `ft` (features) / corpus at the end of the last chunk.

| Target | Time | Executions | cov / ft | Corpus | Peak RSS | Crashes / timeouts / OOMs |
|---|---|---|---|---|---|---|
| `p2p_onion` | 90 min | 285.5 M | 237 / 425 | 133 | 33 MB | 0 / 0 / 0 |
| `agg_overlay` | 90 min | 148.2 M | 632 / 1 474 | 370 | 41 MB | 0 / 0 / 0 |
| `p2p_hello` | 90 min | 142.6 M | 342 / 471 | 58 | 39 MB | 0 / 0 / 0 |
| `p2p_message` | 90 min | 134.4 M | 1 301 / 3 052 | 714 | 57 MB | 0 / 0 / 0 |
| `p2pool_message` | 90 min | 99.3 M | 973 / 2 288 | 458 | 46 MB | 0 / 0 / 0 |
| `p2p_framing` | 90 min | 77.8 M | 1 494 / 6 803 | 1 510 | 49 MB | 0 / 0 / 0 |
| `rpc_guard` | 60 min (after the oracle fix below) | 17.3 M (+ 7.7 M before) | 1 877 / 9 136 | 2 910 | 82 MB | 0 / 0 / 0 (3 before the fix, all the oracle's) |
| `crypto_authsig` | 90 min | 3.28 M | 122 / 238 | 50 | 37 MB | 0 / 0 / 0 |
| `wallet_rpc` | 90 min | 581 k | 5 315 / 12 858 | 1 516 | 81 MB | 0 / 0 / 0 |
| `stratum_json` | 60 min | 131.7 M | 1 069 / 4 991 | 1 640 | 40 MB | 0 / 0 / 0 |
| `p2p_snapshot` | 60 min | 16.4 M | 1 252 / 2 509 | 644 | 34 MB | 0 / 0 / 0 |
| `epoch_proof` | 60 min | 486 k | 631 / 1 068 | 122 | 279 MB | 0 / 0 / 0 |
| `crypto_seed` | 30 min | 76.2 M | 297 / 1 093 | 306 | 30 MB | 0 / 0 / 0 |
| `wallet_records` | 30 min | 65.4 M | 901 / 1 851 | 541 | 40 MB | 0 / 0 / 0 |
| `core_witness` | 30 min | 64.8 M | 152 / 608 | 143 | 38 MB | 0 / 0 / 0 |
| `core_header` | 30 min | 63.5 M | 188 / 322 | 93 | 37 MB | 0 / 0 / 0 |
| `core_tx` | 30 min | 56.4 M | 158 / 296 | 35 | 37 MB | 0 / 0 / 0 |
| `core_misc` | 30 min | 55.3 M | 354 / 861 | 234 | 37 MB | 0 / 0 / 0 |
| `wallet_node_url` | 30 min | 46.1 M | 913 / 4 078 | 1 708 | 40 MB | 0 / 0 / 0 |
| `core_block_body` | 30 min | 40.1 M | 500 / 1 367 | 184 | 37 MB | 0 / 0 / 0 |
| `core_epoch_proof` | 30 min | 37.8 M | 197 / 470 | 82 | 51 MB | 0 / 0 / 0 |
| `core_coinbase` | 30 min | 34.6 M | 192 / 576 | 126 | 37 MB | 0 / 0 / 0 |
| `crypto_address` | 30 min | 18.0 M | 776 / 1 159 | 121 | 30 MB | 0 / 0 / 0 |
| `consensus_block` | 30 min | 5.23 M | 1 583 / 3 377 | 283 | 38 MB | 0 / 0 / 0 |
| `circuit_proof` | 30 min | 1.07 M | 1 870 / 2 778 | 250 | 63 MB | 0 / 0 / 0 |
| `wallet_header` | 30 min | 48 k | 216 / 288 | 24 | 201 MB | 0 / 0 / 0 |
| `wallet_file` | 30 min | 4.1 k | 6 000 / 8 558 | 231 | 352 MB | 0 / 0 / 0 |

27 targets, 1.63 G executions in total; no crash, timeout or out-of-memory input in the code
under test. `wallet_file` logged 20 caught redb panics (`btree.rs:1112`, the rejection path of
`kd_wallet::db` described below), as designed. `p2p_onion` and `crypto_authsig` saturate early
(small code; `crypto_authsig` runs two verifications per accepted encoding, ~600 executions per
second). With the real `B_0` seed `epoch_proof` reaches 631 edges, against 74 without it on
2026-11-14 (same instrumentation).

`rpc_guard` stopped three times (after 14, 10 and 3 min of its chunks) on its own oracle, not on
the guard: serde's derived `Deserialize` of jsonrpsee's `Request` and `Notification` also
accepts a positional array, so `["2.0", "x~", 6]` parsed as a notification of method `x~`
(params `6`) while `sniff` (correctly) answered `Other`. jsonrpsee never treats such a body as a single call: `read_body` takes a body for a
single request only if its first non-whitespace byte is `{`, and a body starting with `[` is a
batch, which the guard always gives the small limits. The target now asks jsonrpsee's question
first (fix in this branch; the three inputs pass and are seeds), and the fixed target ran
60 min without a stop.

Findings, all in `wallet_file` (the redb store, 4.3.0), fixed in `kd_wallet::db::open_file`:
redb loads its persisted allocator state without validating it and panics on an inconsistent
one — an out-of-range slice in `bitmap.rs` when the state is written back on close (crash
`a29e21a8`), when it is hashed by `check_integrity` (`7c186383`), and in `btree.rs` /
`table_tree.rs` during the integrity walk; with debug assertions (as in the fuzz build) also
the assertion in `page_manager.rs:1286` (`mark_debug_allocated_page`: a page allocated twice;
caught in the `wallet_file` run of 2026-11-14). `Db::open` / `Db::create` now run
`Database::check_integrity` (which rebuilds the allocator state from the trees) right after
opening and treat a redb panic there as `WalletError::Corrupt`, dropping a rejected database
under the same guard. Regression: `kd-wallet` `db::tests::corrupt_allocator_state_is_an_error_not_a_panic`
(it also asserts that plain redb still panics on that file, so a redb upgrade that fixes it is
noticed). The FFI of the time (removed by D175) already contained panics with `catch_unwind`;
the CLI and `kd-wallet-rpc` crashed on such a file.

## Wallet header checks and the D65 review (07 §7.1, 05 §5.4–5.6, 05 §5.11)

- `kd-wallet/tests/header_checks.rs` (a dishonest node, `common::Forger`, serves the real chain
  with one header changed and every later header re-linked and re-mined, so only the change is
  wrong):
  - `timestamps_must_follow_the_median_time_past_and_the_2_40_bound`,
    `blocks_beyond_the_ftl_are_refused` (the "one block ~52 days ahead" attack; the bound is
    exactly `local_time + FTL`);
  - `header_rules_2_to_5_are_checked` (weight, claims too early / too many, `fees > G`,
    `cb_total` above the cap or below the payouts, `W' < 0`);
  - `genesis_is_pinned` (another network's valid chain is refused at height 0),
    `presets_pin_the_daemons_genesis` (each preset's genesis id equals the genesis the daemon
    builds for that network);
  - `reorgs_need_a_valid_branch_with_more_work` (a weaker or equal-work branch, or a heavier one
    with an invalid header, leaves the wallet's state unchanged; a valid heavier branch is
    followed);
  - `a_node_tip_of_u64_max_does_not_overflow`.
- `kd-wallet` unit tests `headers::tests::header_rules_match_consensus_econ` (differential: the
  wallet's header rules 2–5 accept and reject exactly what `Econ::derive` does, with the same
  reason, on a random 4 000-header chain with claims and boundary values; the state rebuilt from
  the stored records equals the incremental one) and `headers::tests::timestamp_rules`.
- `kd-consensus` unit test `econ::tests::rule_3_is_reported_before_rule_4` (05 §5.4: rules 2–5
  in the order listed), `window::tests::from_values_equals_pushes`.
- `kd-consensus/tests/review_d65.rs` (reviewer's adversarial tests, ~14 s on the build server,
  not ignored): nullifier IMT stress with reorgs (naive root, `from_leaves`, exact undo), a
  maximum-economics chain claiming every epoch as early as possible (D82 bounds, exact undo),
  `Econ::derive` on arbitrary header fields without panics (4 000 proptest cases).

## Fast gate for feature branches

`scripts/check-fast.sh` runs formatting, clippy (whole workspace), the refimpl checkers and the
tests of the workspace crates changed since the merge base with `main` plus every crate that
depends on them (root `Cargo.toml`, `Cargo.lock` or `vendor/` changes test everything; docs-only
changes run no Rust tests). It is the gate for intermediate commits on feature branches; the full
`scripts/check.sh` is required before reporting and before merging into `main`.

## Dependency audit (`scripts/deny.sh`)

`scripts/deny.sh` runs cargo-deny with `deny.toml` over the core and fuzz lock files.
Run the separate krado-lite repository's audit for its own lockfile as well. Checks include
RustSec advisories (vulnerable, unmaintained, unsound; yanked versions
warn), licences against the allow-list of `docs/dependencies.md` "Licences (D187)", crates.io as
the only source, and duplicate versions as warnings. It needs `cargo-deny`
(`cargo install --locked cargo-deny`; `CARGO_DENY` names another binary). Without arguments it
updates the RustSec database from GitHub first; `--offline` checks against the database fetched
before and touches no network (`cargo deny --frozen`); arguments after `--` go to
`cargo deny check` (e.g. `scripts/deny.sh -- advisories`). It is not part of `scripts/check.sh`,
because its result depends on the day's advisory database. Run it before a release and after a
lock-file change. The accepted findings and the duplicate cryptographic crates are listed in
`docs/dependencies.md` "Dependency audit"; a new advisory fails the script until it is fixed or
accepted there and in `deny.toml` with a reason.

## Release builds (`scripts/release.sh`)

`scripts/release.sh --flavour all` builds and packs the testnet tarballs (docs/testnet.md
§1.1) and smoke-tests the packed result: `sha256sum -c` of each tarball's `SHA256SUMS`, every
binary's `--help` and the RandomX JIT self-test
`kradod --rx-selftest` / `kd-stratum --rx-selftest` (`kradod.exe --rx-selftest` under wine for
the Windows zip). Until 2026-10-25 the tarballs shipped a separate `rx-selftest` helper, which
the smoke test ran instead (the run below). Until 2026-11-14 the script also built the Qt GUI
(`--gui`, a separate `krado-gui-…` tarball); the GUI was removed then (spec D175), and the
measurements below, taken with `--gui`, include it.

Reproducibility check (build server, Debian 13, rustc 1.96.1, gcc 14.2.0, cmake 3.31.6, Qt 6;
commit `historical-commit-011`, 2026-10-22): two fresh clones at different paths
(`private benchmark working directory (path omitted)` and `…/release/other/path/r2`), each with an empty target
directory, built in parallel with `scripts/release.sh --flavour all --gui` (17 min each with
54 build jobs). Result: **all four tarballs bit-identical** (x86-64-v3 and native, CLI and
GUI), hence every binary inside them too; the smoke tests passed (`rx-selftest: RandomX JIT
ok`). `strings` finds no `/root` path in the binaries (workspace paths are relative,
`$CARGO_HOME` appears as `/cargo/…`).

| tarball (`0.1.0-historical-commit-011`, 2026-10-22; historical: the `krado-gui` tarballs no longer exist, D175) | sha256 |
|---|---|
| `krado-…-linux-x86_64-x86-64-v3.tar.gz` | `b6efe9263318ac362ab90022952f08de9c6e9cc53f189fe99efb26ec6ce36cb2` |
| `krado-…-linux-x86_64-native.tar.gz` | `2b33e87515ecb91b359bb1493ea3e6972a56ed189891cd233ce68b5d1adf7c59` |
| `krado-gui-…-linux-x86_64-x86-64-v3.tar.gz` | `bdacb037ee31771452d52672b7f600c26927922cdbfff02deca037a83b9adb3a` |
| `krado-gui-…-linux-x86_64-native.tar.gz` | `ffd23dbafdac0828bbca3386c4942345ac207ef14ad26ee5acb98d979e77687e` |

What the result does and does not cover:

- Same machine, same toolchain: a rebuild elsewhere needs the same rustc, C/C++ compiler and
  cmake; `BUILDINFO` records them. A different gcc version will change the bytes of the C++
  parts (RandomX). Building in a pinned container image would close that gap; not done yet.
- `native` is identical only on the same CPU model (`-C target-cpu=native` follows the build
  machine).
- The sccache wrapper of the server's `shared-env.sh` is disabled by the script, so the two
  builds really compiled everything.
- The two builds above used `codegen-units = 1` except for `p3-recursion` and `kd-epoch` (with one
  unit each of these two crates took more than 75 minutes on a single core). The (since
  removed) GUI binary of a different commit differed in ≈ 420 bytes: the build id and the
  timestamps of the Qt resource tree, which `rcc` takes from `SOURCE_DATE_EPOCH` (commit time),
  as intended.

### Static musl builds (2026-11-16, D188 amended)

Trial release `scripts/release.sh --flavour generic --arm64` of commit `historical-commit-068` on the build
server (musl toolchains and Debian 11 sysroots as in docs/dependencies.md), 19.5 min with 6
build jobs:

- `release.sh`'s own checks passed: no program has a `PT_INTERP` or `DT_NEEDED` entry;
  krado-lite needs only `libc.so.6`, `libm.so.6`, `libpthread.so.0`, `libdl.so.2`,
  `libgcc_s.so.1` and the dynamic loader, at most `GLIBC_2.30`. `file` reports the x86-64
  programs as "static-pie linked", the aarch64 ones as "statically linked" (Rust's default for
  `aarch64-unknown-linux-musl` is a non-PIE static executable), krado-lite as "dynamically
  linked"; `ldd kradod` says "statically linked".
- Smoke test (`--help`, `--version` with the commit, `--rx-selftest` of kradod, kd-stratum and
  krado-p2pool): passed natively for x86-64 and under qemu-user for aarch64 (ARM64 JIT ok).
- Other userlands (`unshare --mount --pid` + `chroot`, nothing installed): the x86-64 generic
  tarball's six programs ran `--version` and the three `--rx-selftest`s ("RandomX JIT ok") in
  Ubuntu 18.04 (glibc 2.27, older than any build machine), Ubuntu 20.04 (glibc 2.31) and
  Alpine 3.24 (musl); the rootfs tarballs were checked against Ubuntu's `SHA256SUMS` and
  Alpine's `.sha256`. krado-lite ran in Ubuntu 20.04 and, as expected, not in Ubuntu 18.04
  (`GLIBC_2.28` … `GLIBC_2.30` not found) nor in Alpine (no glibc loader).
- krado-lite under Xvfb (extracted from Debian's `xvfb` package, not installed) with Mesa's
  software OpenGL showed its first screen. The same program built static for musl failed at
  start with `winit EventLoopError: … Failed to load one of xlib's shared libraries`: a static
  program cannot `dlopen` the system's X11/Wayland/OpenGL libraries, hence the glibc build.
- Reproducibility: the same commit built again from another checkout path and target
  directory (`--no-smoke`, 25.8 min) gave bit-identical `kradod`, `kd-wallet-cli`,
  `kd-wallet-rpc`, `kd-stratum`, `krado-aggregator` and `krado-p2pool` for x86-64 and aarch64
  (the first build's target directory had been used for earlier commits). The tarballs
  differed in `BUILDINFO`, which listed the build paths of the remappings (now only their
  targets), and in `krado-lite` (path dependencies outside its workspace, docs/testnet.md
  §1.2).
- Allocator: `docs/benchmarks/musl.md` (musl's own malloc makes multithreaded proving about 3×
  slower; with mimalloc within 5 % of glibc).

### Static PIE on aarch64, mimalloc `secure` (2026-11-17, D188 amended)

Full release `scripts/release.sh --all-platforms` of commit `historical-commit-032` (branch `rel-pie`) from a
fresh clone on the build server, same toolchains as above, 61 min with 6 build jobs:
`RELEASE_EXIT=0`, eight archives (Linux x86-64 `generic` and `v3`, Linux aarch64, each with its
krado-lite tarball; Windows `generic` and `v3`).

- `release.sh`'s checks passed for every Linux program: ELF type `DYN` with `DF_1_PIE`, no
  `PT_INTERP`, no `DT_NEEDED`, no `TEXTREL` (krado-lite: a PIE needing only glibc ≤ 2.30,
  `libgcc_s` and the loader). Tried first on the old binaries: the earlier aarch64 `kradod`
  (`EXEC`) is rejected, the x86-64 one accepted. The new aarch64 `kradod`: `readelf -h` "DYN
  (Position-Independent Executable file)", `FLAGS_1` "NOW PIE", `BIND_NOW`, `GNU_RELRO`;
  `file` "ELF 64-bit LSB pie executable, ARM aarch64, … static-pie linked". Three runs under
  `qemu-aarch64 -d page` mapped it at three different addresses (ASLR).
- Smoke test passed for all archives: natively for x86-64, under qemu-user for aarch64
  (`--rx-selftest` of kradod, kd-stratum and krado-p2pool: "RandomX JIT ok", the ARM64 JIT),
  under wine for Windows.
- Reproducibility: the aarch64 programs built again from another checkout path and target
  directory (`--arm64 --no-linux --no-lite --no-smoke`, 9 min) gave a bit-identical
  `krado-…-linux-aarch64.tar.gz`.
- Other userlands (`unshare --mount --pid` + `chroot`, nothing installed; the arm64 trees run
  every program through a static `qemu-aarch64` copied into the tree, so krado-lite uses the
  tree's own loader and glibc). Ubuntu base 18.04.5 and 20.04.5 (amd64, arm64) and Alpine
  minirootfs 3.24.4 (x86_64, aarch64), checked against Ubuntu's `SHA256SUMS` and Alpine's
  `.sha256`. All 120 runs that should pass did (`--version` naming the commit; `--rx-selftest`
  "RandomX JIT ok"):

  | tarball | Ubuntu 18.04 (glibc 2.27) | Ubuntu 20.04 (glibc 2.31) | Alpine 3.24 (musl) |
  |---|---|---|---|
  | `krado-…-linux-x86_64-generic`, `-v3` (six programs) | ok | ok | ok |
  | `krado-…-linux-aarch64` (six programs, qemu) | ok | ok | ok |
  | `krado-lite-…` `kradod`, `krado-p2pool` (x86-64 both flavours, aarch64) | ok | ok | ok |
  | `krado-lite` itself (x86-64 both flavours, aarch64) | no: `GLIBC_2.30` not found (expected) | ok | no: no glibc loader (expected) |

- mimalloc `secure`: measured and not enabled, `docs/benchmarks/musl.md`.
- Gates of `historical-commit-032` (fresh clone): `check-gui.sh --release` passed; `cargo metadata --locked`
  passed for `.`, `wallet-lite` and `fuzz`; clippy of kd-alloc for musl passed. `check.sh
  --release` failed in one test, `kd-node` `net_hardening::a_tor_only_node_is_not_eclipsed_by_the_audit_chain`
  ("timed out waiting for the Tor-only node syncs the honest chain"), a timing-dependent
  multi-node test. The branch changes no Rust code at all (only `scripts/`, `docs/`, `spec/`), and
  the test was not rerun here; the gate after the merge with main covers it.

### `codegen-units` 1 vs 16 (dist profile)

Build server, commit `historical-commit-063`, nothing else running, 54 build jobs, `--flavour all --gui`, clean
target directories. "cgu 1" = `codegen-units = 1` with 16 for `p3-recursion` and `kd-epoch`;
"cgu 16" = 16 everywhere (`CARGO_PROFILE_DIST_CODEGEN_UNITS=16`). Bench programs built with the
same profile and the release script's `x86-64-v3` flags in the same target directories.

| | cgu 1 | cgu 16 |
|---|---|---|
| full release build (wall clock) | 972 s | 679 s, 670 s (two clean builds) |
| reproducible (two clean builds, different paths) | yes (above) | yes: all four tarballs identical |
| 2→2 tx proof, 1 thread (`circuit bench --prove-iters 10`, median of 10; 3 rounds) | 722 / 498 / 853 ms | 412 / 583 / 425 ms |
| epoch stand-in leaf `L2` prove, 8 threads (`epoch-tool bench --set v1 --levels 2 --reps 3`, mean of 6) | 2 155 ms | 2 220 ms (+3.0 %) |
| `I02` inner node prove, 8 threads (mean of 9) | 5 193 ms | 5 258 ms (+1.3 %) |
| `B` / `C` chain node prove, 8 threads (mean of 9) | 5 177 ms | 5 191 ms (+0.3 %) |

The transaction proof's time is dominated by the 20-bit proof-of-work grinding, whose duration is
random (single proofs range 0.2–2.5 s), so its medians only show that cgu 16 is not slower.
Epoch-node runs repeat within about ±3 %. The dist profile therefore uses `codegen-units = 16`
(an implementation detail without consensus effect). Artifacts from the earlier mixed profile and
from cgu 16 differ in their bytes, not in behaviour.
