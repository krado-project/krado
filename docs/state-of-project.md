# State of the project

Experimental, under development and not externally audited. No mainnet or production-value
use is supported. A prepared source tree does not establish release or testnet readiness.

## Implemented and tested behaviour

The implementation includes a node, wallet library/CLI/RPC, light desktop wallet in its own
repository, transaction and recursive epoch proofs, snapshot/history synchronization,
aggregation/pruning, reorg handling, RandomX mining, Stratum and P2Pool. The independent Python
reference checkers test conformance; they are not an external security audit. Test names,
commands and historical measurement conditions are documented in testing.md and benchmarks.md.
The retained review records are internal technical reviews, not external audits.

The protocol in this tree targets 2^128 quantum work, collisions counted in the BHT model
(spec/README.md D368–D375). Covered by tests in this tree:

- widths and formats: 9-element digests, 13-element wide and proof digests, the rate-11 sponge
  `H` and the MD2 `node` (`kd-crypto` `poseidon.rs` tests, `refimpl/` vectors); SHA3-384 ids of
  48 bytes (D340); the 26-word, 256-bit seed (`seed.rs`, D341); header encodings of 259–331 bytes (`kd-core` `types.rs`);
- Q128 transaction proofs (D350, D384: rate 1/16, 133 queries; AIR without the signature slot,
  D390, D391): prove/verify and the calculator
  shape (`kd-circuit` `q128.rs` tests), the vendored Plonky3 patches (`tests/p3_fixes.rs`),
  proof vectors (`tests/proof_vectors.rs`);
- the epoch relations on the BHT hashes (D376; recursion patches 0013–0020): `kd-epoch` tests
  `q128_d16`, `q128_challenger`, `q128_mmcs`, `q128_fri`, `q128_artifact`, `hash_gadgets` and the
  leaf/inner/chain rule tests (`docs/testing.md`);
- node policy: compact-block budget (D364), parallel verification of block proofs (D365),
  pool capacities following the long-term median (D366), Tor zone for stem transactions only
  (D380), `--proxy` (D381) — unit tests in `kd-node`;
- aggregators' share 3 % of the post-penalty base reward + 50 % of fees (D367; `kd-consensus`
  `params.rs`, `reward.rs` tests).

## Explicit limitations and remaining checks

- Public testnet genesis time/Bitcoin anchor/difficulty, release version and canonical service
  endpoints/operators have not been selected by this draft; compiled launch lists are empty.
- The canonical forge/site, authenticated public rosters, expiring signing keys, hybrid security
  recipients, tested private reporting channels and reproducible signed release evidence are
  prerequisites. Their existence is not asserted by templates or this source export.
- No ARM/phone measurement of the wallet prover on the Q128 parameters, and no real
  Windows/macOS checks. The x86 one-thread phone proxy is not a phone result.
- The NEON kernels of the degree-16 field are compile-checked only (`cargo check --target
  aarch64-unknown-linux-gnu`), not run (docs/benchmarks/q128.md).
- No real-xmrig run with the 259–331-byte header; the commands are in docs/testing.md.
- Transaction proof sizes and `WITNESS_MAX` (D392) come from one D48 sample of 1 000 proofs
  per shape on a loaded shared box (docs/benchmarks/q128.md §9); timings there are loaded. On a
  quiet box (§10) the default build proves in 0.51 / 1.57 s at 12 threads and 5.7 / 16.1 s on one
  thread and verifies in 39 / 48 ms (2→2 / 8→2); a `-C target-cpu=native` build proves 3.8–6.2×
  faster. One machine, one run each.
- Epoch proofs (D393–D396, after D390): node proofs are about 3.6 MB; an inner or chain prover
  process peaks at 56–57 GB, a leaf prover at 29–30 GB (measured on a shared box,
  docs/benchmarks/epoch-q128.md §7.4); key generation takes 1 h 20 min and 47.9 GB (§7.3). The
  prover has not been run on a 64 GB machine, so that size is an inference, not a tested
  requirement. One full epoch costs 583.8 box-hours (25 boxes for 24 h) at 28 transactions per
  `Z` and 854.8 (36) at 41 per block on 32-vCPU boxes with the default build, quiet box (§7.8),
  computed from those measurements, not run. In the same quiet A-B-A run at the D396 parameters a
  `-C target-cpu=native` build, which an operator builds on their own machine, proves 5.5–6.2×
  faster: 98.0 box-hours (5 boxes) and 143.5 (6), computed (§7.8). No full eight-phase
  end-to-end run exists on the Q128 parameters (estimate 7–14 h). At the current parameters (D396),
  with a real aggregator, `v1_e2e.rs` phases 1–5 passed (payments, epochs 0–8 claimed with real proofs
  and exact payouts, pruning, fresh-node sync on a real chain proof, restore); phases 6–8 (stall,
  reorganisation below a snapshot base, final agreement and manifests) were not run
  (docs/benchmarks/v1-e2e.md).
- Fuzz targets (`fuzz/`) were not run against the current formats (after D390).
- Tor/overlay/P2Pool performance requires the documented real-network validation; historical
  V1 and Poseidon2 costs must not be presented as current measurements. Shared-host load and
  statistical limitations remain in the reports.
- Project-specific constructions on which soundness rests, with no external review:
  - the in-proof rate-squeeze sponge (`kd-circuit` `q128.rs`; docs/design/pq128-bht.md);
  - the MD2 tree node (D371; spec/01-primitives.md §1.2, docs/design/pq128-bht.md);
  - the vendored Plonky3 / Plonky3-recursion patches 0010–0020 (`vendor/patches/`;
    docs/design/pq128-epoch.md, docs/design/pq128-bht-epoch.md);
  - the list-decoding (Johnson-regime) soundness analysis (D384; docs/design/pq128-jbr.md);
  - the open questions of spec/08-security.md §8.5–8.6: A-Q3, Q17, Q19.
- Mainnet remains gated on the external cryptographic/security review, including A-Q3
  simulation-extractability, and the machine-checkable specification required by spec/04 and
  spec/08. Internal reviews/reference checks do not satisfy those gates (D194).
- No independent release builders currently exist. Testnet D195 requires matching builds on
  at least two founders' own machines and both signature types. Mainnet retains its stronger
  independent-builder quorum. No signatures or operator appointments are fabricated here.
- Periodic LDE, cache/header retention, real lagged-reorg recovery, P2Pool simulation and
  platform validation follow-ups must be assessed against the current tested source; this
  baseline statement does not claim that later work passed.

## Decision and measurement references

Specification decisions retain their IDs, dates, acceptance status and technical rationale.
The owner review of 2026-10-22 accepted the then-recorded implementation decisions through D124;
D126's derived values were accepted on 2026-11-19. D127-D173 were reviewed on 2026-11-15, with
amendments D176-D186. Further recorded implementation details, including D196's adaptation,
were accepted on 2026-11-19 as recorded in spec/README.md. This editorial export adds no
protocol decisions and changes no cryptographic constants, wire encodings or consensus tests.
The pq128 decisions D337–D396 (2026-12) are recorded in spec/README.md; their measurements are
in docs/benchmarks/q128.md and docs/benchmarks/epoch-q128.md.

Historical register references C3 (phone measurements) and A9 (current aggregation costs) refer
to the limitations and technical evidence above; Q18 (signature-slot constraint review) is
closed: owner type 1, its authorization signature and the signature slot were removed by D390.
The run-G findings N14 (reannouncing epoch proofs returned by a reorg) and N15 (reconstructing
expired claimed snapshots from HISTORY) were addressed in the baseline implementation (D200);
real later reorg/performance validation remains distinct from those source fixes.
Whether a future protocol version should replace Poseidon1 with a standard hash remains a
research/design question, not an implemented change (D191). Decided against: a second,
non-lattice KEM for first contact (D382) and lattice transaction proofs
(docs/benchmarks/lattice-tx.md).

Historical measurement and review labels in this export are not Git object IDs or
Git refs. They identify internal benchmark revisions without carrying the private
repository history. They do not designate independently rebuildable public releases.
