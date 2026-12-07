# pq128 widths: what must be redone in kd-epoch

Status: record of the kd-epoch breakages left by the formats step (D337–D344). Three
changes make `crates/kd-epoch` **compile** against the pq128 widths (D337, D338,
D340, D344) so that the workspace builds and the crates that depend on kd-epoch (kd-node,
kd-wallet, kd-aggregator, kd-p2pool) can run their tests. They change type aliases, array
lengths and constants only. No relation, gadget or key was changed, and nothing was verified:
the epoch relations still assume the old transaction-statement and proof layouts wherever they
read them, so tests that build or verify epoch proofs are expected to fail at run time. No test
was marked `#[ignore]`.

## 1. Widths the epoch code now sees

| item | before | now | decision |
|---|---|---|---|
| digest (`nf`, `rho`, keys) | 8 elements, 32 B | 9 elements, 36 B | D337 |
| wide digest (`cm`, tree nodes) | 10 elements, 40 B | 11 elements, 44 B | D337 |
| `pd`, `ok` | 8 elements | 11 elements (wide; alias `statement::Pd = Wide`) | D338 |
| block / tx ids, roots | 32 B, 11 elements | 48 B (SHA3-384), 16 elements | D340 |
| header record | 72 elements | 77 elements (16-element block id; later offsets + 5) | D340, D344 |
| state vector σ | 40 elements | 42 elements | D344 |
| tx statement | 62 / 110 elements | 72 / 126 elements | D337, D340 |
| tx length (plain) | 3 + 32·n_in + 112 | 3 + 36·n_in + 120 (195 B for 2→2) | D337 |
| tx AIR | 81 columns, heights 2 048 / 4 096 | 88 columns, heights 4 096 / 8 192, two FRI folds | D339 |

## 2. Files touched by the stopgap (lines changed, added / removed)

`src/`: `statement.rs` 15 / 11, `chain.rs` 10 / 15, `gadgets/items.rs` 12 / 12, `native/synth.rs`
12 / 12, `tree.rs` 11 / 11, `prover.rs` 9 / 9, `inner.rs` 6 / 7, `leaf.rs` 6 / 6,
`native/model.rs` 6 / 5, `native/data.rs` 5 / 5, `gadgets/payee.rs` 4 / 4, `native/rho.rs` 3 / 3,
`keygen.rs` 2 / 2, `native/records.rs` 2 / 2, `native/witness.rs` 2 / 2, `gadgets/trees.rs` 1 / 1,
`bin/epoch-tool.rs` 1 / 1.

`tests/`: fixtures only (36 / 44 / 48-byte values): `bench_nodes`, `chain`, `common/mod`,
`cycle`, `differential`, `inner`, `leaf_bounds`, `leaf_gadgets`, `leaf_items`, `leaf_kit/mod`,
`leaf_replay`, `leaf_templates`, `leaf_tx`, `native_chain`, `native_synth`, `negative_rules`,
`patches`, `prover_epoch`, `support/chain`.

The list above names every file they touch.

## 3. What is not done (epoch relations)

- **In-circuit transaction verification** (leaf): statement layout 72 / 126 elements, the
  88-column AIR, trace heights 4 096 / 8 192 (one more Merkle level, two folds), and the proof
  system itself once consensus switches to Q128.
- **Hash permutation counts** inside the relations: every `H` over 9- or 11-element inputs
  absorbs more elements (spec 01 §1.2 table on this branch); the gadgets were resized, their
  permutation counts and table heights were not re-derived.
- **Header-record and σ layouts** in the transition relations: offsets were shifted
  mechanically; each use needs a check against spec 04 §4.5 / 05 §5.3.
- **Payee digest `Y`** with 11-element `pd` (8 / 20 / 32-element inputs became 11 / 23 / 35).
- **Keys:** relation keys, `VK_C` pins (`keys.rs`, `keys_v1.rs`) and the consensus `VK_C` are
  those of the old relations. Every epoch proof check fails until they are regenerated.
- **Tests:** nothing in `crates/kd-epoch/tests` was run on this branch except the 7 library
  unit tests (pass). Treat every other epoch test as unverified.

The three stopgap commits can be reverted together once the real change lands.
