# pq128-kem2 — a second, non-lattice KEM for first contact (not adopted)

Status: **not adopted** (owner decision 2026-12-05; decision-log entry D382). Research stopped at the decision, no code or format change. Labels: *measured* (where, how) · *computed* (from what) · *source* (document, section).

## 1. Question
First contact uses X-Wing (ML-KEM-768 + X25519; `crates/kd-crypto/src/kem.rs:39-50`, spec 03 §3.3). The channel secret `K` — and with it the tags and value encryption of the channel — rests on ML-KEM-768 alone against a quantum adversary (spec 08 §8.2, rows 'Secrecy of K — contact channels' and 'Anonymity of first-contact outputs'); the first-contact ciphertext stays on chain forever. Question: add a second, non-lattice KEM (candidate HQC at NIST level 5) so that `K` survives a break of Module-LWE. Funds and supply rest on hashes only and are not affected.

## 2. Standard and parameter sets
- **Status.** NIST selected HQC on 2025-03-11 and announced a draft standard 'in about a year', final 'expected in 2027' (source: NIST news 2025-03-11 'NIST selects HQC as fifth algorithm'; NIST IR 8545, March 2025). On 2026-12-05 `csrc.nist.gov/pubs/fips/207/ipd` and `/final` return HTTP 404 (measured: fetch): **no FIPS 207 draft is published**; the name 'FIPS 207' used by crates (hqc-kem, backbone-hqc) is anticipatory.
- **Current specification:** HQC v5.1, 2026-11-09 (source: pqc-hqc.org/doc/hqc_specifications_v5.1.pdf; reference code gitlab.com/pqc-hqc/hqc tag v5.1.0, 2026-10-26, commit 06567ccb).
- **Sizes** (source: spec v5.1 §4.2 Table 9; `|ek| = 32 + ceil(n/8)`, `|c| = ceil(n/8) + ceil(n1·n2'/8) + 16`):

| Set | n | ω / ω_r = ω_e | ek B | dk B | ct B | K B | DFR (Table 16) |
|---|---|---|---|---|---|---|---|
| HQC-1 | 17 669 | 67 / 76 | 2 241 | 32 | 4 433 | 32 | 2^-127.9 |
| HQC-3 | 35 851 | 101 / 114 | 4 514 | 32 | 8 978 | 32 | 2^-196.4 |
| HQC-5 | 57 637 | 132 / 150 | 7 237 | 32 | 14 421 | 32 | 2^-257.0 |

  liboqs main `docs/algorithms/kem/hqc.yml` (spec-version v5.1.0) lists the same ek/ct sizes: confirmed.
- **Changes since round 4** (source: spec v5.1 changelog): v5.0 (2025-08-22) — salted SFO-not-⊥-m transform with (ek, salt) hashed into (K, θ), fixing the IND-CCA2 issue reported by Saarinen (pqc-forum 2025, spec ref [39]); dk = `seed_KEM`; uniform rejection fixed-weight sampler in keygen; G = SHA3-512. v5.1 — new DFR analysis, ω + 1 for all sets, ω_r + 1 for HQC-1 and HQC-5, compressed dk (32 B) by default, GF(2^8) polynomial changed to x^8+x^4+x^3+x+1. v5.0 and v5.1 are therefore **not interoperable** (different weights, field, KATs).

## 3. Security levels
- HQC security reduces to decoding quasi-cyclic codes (2-DQCSD-P, 3-DQCSD-PT); best attacks are ISD variants; 'the quantum-safe security is obtained by dividing the security bits by two' (quantum ISD, Bernstein — source: spec v5.1 §7 'Choice of parameters', ref [9]).
- In the project's rule (2^128 quantum work, Grover halving key bits): NIST category 3 = AES-192 → 2^96, category 5 = AES-256 → 2^128 (computed from the spec's halving rule). So **HQC-3 ≈ 2^96, HQC-5 ≈ 2^128 quantum: confirmed**; only HQC-5 meets the project target.
- DFR: 2^-127.9 / 2^-196.4 / 2^-257.0 (source: Table 16, Model 2).
- ML-KEM-768 for comparison: core-SVP ≈ 2^182 classical / 2^165 quantum (assumed: from memory of the Kyber round-3 specification, not re-checked here before the research was stopped).
- Side channels (source: spec v5.1 refs): Guo et al., 'Don't reject this: key-recovery timing attacks due to rejection-sampling in HQC and BIKE', TCHES 2022(3):223-263 — fixed in v4.0 by constant-weight sampling (Sendrier, ePrint 2021/1631). The spec claims the optimized code is constant time on its benchmark platform (§5). liboqs `hqc.yml`: no-secret-dependent-branching claimed **true**, checked-by-valgrind **false**. No independent constant-time audit found.

## 4. Ciphertext anonymity of HQC
Spec 08 §8.4.1 proves recipient anonymity of first-contact outputs from ANO-CCA of ML-KEM-768; an HQC ciphertext next to it would need the same property.
- **Literature.** Xagawa, 'Anonymity of NIST PQC Round 3 KEMs' (Eurocrypt 2022, ePrint 2021/1323, rev. 2022-09-22), App. P, Cor. P.1: round-3 HQC-128 and HQC-256 are **not** anonymous — the parity of `u` equals `(1 + h(1))·ω_r mod 2`, so with odd ω_r (75, 149) a ciphertext reveals the parity bit `h(1)` of the recipient's public key; HQC-192 (ω_r = 114, even) is proven anonymous in the QROM for the round-3 transform. Grubbs-Maram-Paterson (ePrint 2021/708) do not treat HQC. The v5.1 spec does not mention anonymity (grep). **No published anonymity proof exists for the v5 transform** (salted SFO-not-⊥-m, implicit rejection).
- **Measured** (build box, a 32-vCPU x86-64 box with AVX-512, 2026-12-05; C reference code, gcc -O2, `/dev/urandom` RNG; 16 fresh HQC-5 key pairs × 32 encapsulations each, parity of the `u` part of the ciphertext):
  - v5.0.0 (ω_r = 149, `src/ref/hqc-5/parameters.h:20`): parity is constant per key — 7 keys always 1, 9 keys always 0. **One bit of the recipient key leaks from every ciphertext**: two ciphertexts to the same address always agree; anonymity is broken.
  - v5.1.0 (ω_r = 150): parity 0 for 16/16 keys × 32 ciphertexts — the leak is gone, as Xagawa's formula predicts for even ω_r (computed).
- Conclusion: only **v5.1** is a candidate; the absence of this one leak is not a proof of ANO-CCA. Without a proof for v5.1, putting its ciphertext on chain next to the recipient-hiding X-Wing ciphertext would make anonymity rest on an unproven property.

## 5. Combiner (if reopened)
Not designed (stopped). The published construction to use if reopened: the UniversalCombiner of draft-irtf-cfrg-hybrid-kems-12 §5.1.3, `K = KDF(ss_1 ‖ ss_2 ‖ ct_1 ‖ ct_2 ‖ ek_1 ‖ ek_2 ‖ label)`, IND-CCA if either component is (§6.4.1; Giacon-Heuer-Poettering, 'KEM Combiners', PKC 2018), built from SHA3 as already used; it would replace `ss` in `KDF("contact", ss, 32)` (spec 03 §3.3).

## 6. Implementations
Survey 2026-12-05 (source: crates.io API, repositories). **No Rust crate implements v5.1**:

| Implementation | Version | HQC version | Notes |
|---|---|---|---|
| hqc-kem (RustCrypto/KEMs) | 0.1.0-rc.0 | v5.0 (ref commit 161cd4f; GF poly 0x11D, ω_r 149) | MIT/Apache-2.0, no_std, zeroize/subtle; seed-keygen public, derand encaps crate-internal (`src/kem.rs:22,76`) |
| backbone-hqc | 0.2.0 | v5.0 (expanded dk 7 333 B) | Apache-2.0 |
| oqs-native-hqc | 0.16.0 | v5.0 (port of liboqs 0.16.0) | MIT, 27 downloads |
| pqcrypto-hqc | 0.2.2 | round 4 (PQClean) | obsolete |
| liboqs (C) | main | v5.1.0 | CT claimed, not valgrind-checked |
| pqc-hqc reference (C) | v5.1.0 | v5.1 | official |

Measured on the build box (a 32-vCPU x86-64 box with AVX-512, load 17-23, pqc-hqc v5.1.0, cmake Release, gcc): ref and avx256 builds pass all 15 ctests each (KATs, intermediate values, RS vectors, API). `benchmark_kem` avx256: HQC-5 keygen 0.08 ms, encaps 0.14 ms, **decaps 0.30 ms** (994 k cycles); HQC-3 0.03 / 0.06 / 0.15 ms. X-Wing was not measured the same way and no cross-implementation check was run (stopped by the decision; v5.0 crates cannot be cross-checked against v5.1 anyway).

## 7. Cost in this protocol
Computed from spec 02 §2.4 (full address 1 260 B = 2 039 chars, ≈ 8/5 chars per byte + 23), spec 03 §3.3 (first-contact output 1 180 B; 2→2 with one first contact 1 315 B, nominal weight 315 031) and spec 05 §5.8 (`PERM_MULT` 16 per byte, block weight 4 000 000); assumed: WITNESS_MAX of the shape unchanged (decapsulation is not proven in-circuit). Fee factor = weight ratio.

| Second KEM | Address B | ≈ chars | FC output B | 2→2+FC tx B | nominal weight | tx/block | fee × |
|---|---|---|---|---|---|---|---|
| none (today) | 1 260 | 2 039 | 1 180 | 1 315 | 315 031 | 12.7 | 1.00 |
| HQC-1 | 3 501 | 5 625 | 5 613 | 5 748 | 385 959 | 10.4 | 1.23 |
| HQC-3 | 5 774 | 9 262 | 10 158 | 10 293 | 458 679 | 8.7 | 1.46 |
| HQC-5 | 8 497 | 13 619 | 15 601 | 15 736 | 545 767 | 7.3 | 1.73 |
| McEliece-348864 (L1) | 262 380 | ≈ 420 k | 1 276 | 1 411 | 316 567 | 12.6 | 1.00 |
| McEliece-6688128 (L5) | 1 046 252 | ≈ 1.67 M | 1 388 | 1 523 | 318 359 | 12.6 | 1.01 |

McEliece sizes: liboqs `classic_mceliece.yml` (pk 261 120 / 1 044 992 B, ct 96 / 208 B). A QR code holds at most 4 296 alphanumeric characters (assumed: ISO/IEC 18004 version 40-L): today's address fits one code, none of the second-KEM addresses does. Scan cost: + one HQC-5 decapsulation (0.30 ms measured) per first-contact output per watched subaddress. Sizes baked in today: `kd-core/src/types.rs:18` KEM_CT_BYTES, `kd-crypto/src/kem.rs:39-50`, `kd-p2p/src/message.rs:103` MAX_TX_LEN, `kd-epoch/src/gadgets/items.rs:905` kem_weight, spec 02 §2.4, 03 §3.3, 05 §5.8 rule 4, plus refimpl, vectors and fuzz targets.

## 8. Decision and conditions to reopen
**Not adopted** (owner, 2026-12-05). First contact stays X-Wing only. Reason: a non-lattice KEM makes the address 5.6 k-13.6 k characters (no QR) and a first-contact transaction 5.8-15.8 KB of permanent bytes, while the exposure is limited — the attacker needs the recipient's full address and learns incoming payments to that published address and their values; not spends, not senders, not funds; deposit addresses carry no KEM. No network-wide deanonymisation. Independently, HQC anonymity is unproven for v5.1 and broken for the v5.0 that all Rust crates ship (§4).

Reopen when: (1) ML-KEM shows a concrete weakness beyond today's impractical quantum algorithms; (2) FIPS 207 is final and an ANO-CCA (or pseudorandom-ciphertext) proof covers the standardised variant; (3) a maintained Rust implementation of that version exists with KATs, a deterministic keygen/encaps API and a constant-time review. Preferred shape then: a **separate, opt-in address type** (own HRP) whose first-contact output carries both ciphertexts under the §5 combiner, so ordinary addresses and transactions keep today's sizes.
