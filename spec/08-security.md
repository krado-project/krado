# 08 — Security considerations

## 8.1 Threat model

| Adversary | Capabilities |
|---|---|
| Chain observer | all permanent data forever, unbounded storage; may obtain a large quantum computer in the future |
| Malicious payer | knows the channel secret and values of its own payments; may post malformed outputs |
| IVK holder (e.g. accountant, light-wallet server) | sees incoming payments only |
| Network observer | sees IP traffic, may record it for later decryption |
| Malicious peers / nodes | arbitrary messages, eclipse attempts (bounded by bucketed per-zone address books kept across restarts, randomised outbound selection with anchors, eviction rules; 06 §6.8, D181), timestamp manipulation, copying data from other transactions, sending invalid witnesses |
| Miners | choose transactions and timestamps, may rent hashrate |
| Circuit-bug exploiter | knows an undisclosed soundness bug |
| Malicious prover of an authorized account (owner type 1, D151) | holds `nsk` and the FVK, sees every signature the signer returns, chooses what to ask it to sign; wants to spend without the signer's consent |

## 8.2 Security assumptions and levels

| Property | Rests on | Classical | Quantum |
|---|---|---|---|
| No theft (spending needs `sk`) | Poseidon preimage (Poseidon1, D191), STARK knowledge soundness | 2^247 / ≥ 2^128 | 2^123 (Grover) / QROM bound documented per 04 §4.1 |
| No theft from an authorized account (type 1) without the signer, even by the prover holding `nsk` | unforgeability of the authorization signature (01 §1.2, D152; one signature per leaf, 07 §7.13): second preimage of the 144-bit randomized digest; STARK knowledge soundness | ~2^144 | ~2^72 (Grover) |
| No inflation, no forged proofs | wide-digest collision resistance (`cm`, note tree, nullifier tree, STARK Merkle trees), proof-digest collision resistance (`state_root`, header records, `A_E`), STARK soundness (proven bounds), correct AIR | ≥ 2^128 | ~2^124 (CNS) |
| No double spend | nullifier uniqueness (consensus) + soundness | ≥ 2^128 | — |
| Proof cannot be moved to a modified transaction / redirected epoch reward | `txid` (all transaction bytes) and the claim data (`E`, `n`, `Y`) are in the statement, absorbed before the first challenge; weak simulation-extractability for new statements, reduced (8.5, D141) to the explicit assumption **A-Q3**: adaptive QROM knowledge soundness and QROM zero knowledge of the hiding uni-STARK, the Poseidon duplex modelled as a programmable prefix random oracle; for epoch rewards (non-hiding chain proofs, D145) the binding of every payee position's `pd` by the positional digest `Y` (04 §4.5.7: a position's `pd` changes only by re-proving that node, which needs its children, and all its ancestors; the chain step has no `pd` of its own) and the recursion heuristic (Q17) | A-Q3 (ROM analogue proven, Chiesa–Fenzi 2024) | A-Q3, unproven; external check before mainnet |
| Hiding of `cm` and `enc_v` | secrecy of channel secret `K` | | |
| Unlinkability of spends | PRF security of Poseidon keyed by `nk` | 2^247 | 2^123 |
| Secrecy of `K` — contact channels | X-Wing | ML-KEM-768 or X25519 | ML-KEM-768 (NIST cat. 3) |
| Anonymity of first-contact outputs (recipient not identifiable from `ct`, tag, `enc_v`, `cm`) | ANO-CCA + IND-CCA of ML-KEM-768 only (8.4.1); X25519 adds nothing to it | ML-KEM-768 | ML-KEM-768 |
| Secrecy of `K` — deposit, self | SHAKE256, 256-bit keys | 2^256 | 2^128 |
| Transport confidentiality | TLS 1.3, `X25519MLKEM768` | | ML-KEM-768 |
| Chain linkage (txid, block id, roots) | SHA3-256 collision resistance | 2^128 | ≥ 2^85 (BHT, impractical memory), ~2^102 (CNS) |
| Chain security | RandomX PoW, honest hashrate majority | | |
| Validity of the state for nodes synced from a chain proof | PoW + knowledge soundness of the chain proof and of its unbounded recursion (heuristic, Q17) + correct epoch circuits; byte-level rules of historical bodies: `HISTORY` replay and the wallets' SHA3 root check (8.5 item 5) | ≥ 2^128 per proof step | QROM bound documented per 04 §4.1 (not for the recursive statement, Q17) |

## 8.3 Post-quantum inventory

| Component | Primitive | Post-quantum? |
|---|---|---|
| Spending authority | Poseidon preimage (`sk` → `ak`, `nk`) | yes |
| Authorization of type-1 spends | XMSS / Winternitz `w = 2` on Poseidon, verified inside the STARK (D152) | yes (hash-based) |
| Validity proofs | hash-based STARK, proven soundness | yes (QROM) |
| Note commitments, note tree | Poseidon, wide digests | yes |
| Nullifier tree, `state_root`, epoch and chain proofs | Poseidon (`H2`, protocol sponge), hash-based STARK recursion | yes (recursion: heuristic, Q17) |
| Nullifiers | Poseidon | yes |
| First contact | X-Wing (ML-KEM-768 + X25519) | yes, via ML-KEM-768 |
| Channels, tags, value encryption, KDF | SHAKE256, 256-bit keys | yes |
| Seed | 240-bit entropy | yes (Grover ~2^120) |
| Chain hashes | SHA3-256 | yes |
| P2P transport | TLS 1.3, `X25519MLKEM768`, 256-bit cipher suites (D163) | confidentiality yes; peers unauthenticated by design |
| Wallet ↔ node RPC (beyond loopback) | TLS 1.3, `X25519MLKEM768`, 256-bit cipher suites, ML-DSA-65 server key pinned by fingerprint or on first use (06 §6.11, 07 §7.11; D158–D163) | yes: confidentiality and node authentication (P2P stays unauthenticated by design: authenticate where the user chooses a server, stay anonymous among peers) |
| Proof of work | RandomX | not a secrecy property; Grover would give a future quantum miner a *quadratic speed-up* (fairness issue, not a risk to funds or privacy) |
| **Tor** | X25519, Ed25519, AES (classical) | **no** — see below |
| Software release signatures (not protocol) | Ed25519 and SLH-DSA-SHAKE-256s, both required (`docs/governance.md` §8.3); signers per D195 (testnet: the founders on ≥ 2 machines; mainnet: ≥ 3 builders, ≥ 2 independent) | MUST be post-quantum or hybrid |

Release verification resolves the requested Git tag to one annotated tag object before inspecting or verifying it; the verified object, not a second resolution of its mutable ref, supplies the source commit. Optional strict history verification requires a complete, non-shallow local history (D227; `docs/release-verification.md`).

The standalone Lite producer authenticates its pinned Core release with the trusted Core verifier. Preserve the Core requirement for distinct original build directories before copying records into newly named local directories (D241); copies must not establish independence. Operator verification of the real builders and machines still applies.

No elliptic-curve or factoring assumption protects funds, amounts or recipients.

**Tor is not post-quantum.** Tor's handshakes are still classical (its post-quantum circuit handshake is at proposal stage). Our TLS layer keeps message *contents* confidential against a future quantum computer, but an adversary that records traffic today at several relays could later break Tor's layer encryption and trace which IP originated a transaction. Dandelion++ still applies. (I2P, the other anonymity network supported before D139, was removed.)

## 8.4 Privacy leakage

| Leak | Comment / mitigation |
|---|---|
| Shape (2→2 vs 8→2) | only two shapes; dummies hide 1-input spends |
| Owner type of a spent note (type 0 or 1) | none: every transaction of both shapes carries one signature slot; without a type-1 input the prover fills it with a dummy one-time signature from its own randomness (04 §4.3); the slot, the type flags and the auth root are private witness |
| Authorized account, prover side | the prover (PC) sees everything an FVK sees; the signer sees the transactions it signs (07 §7.14) |
| Output kind (first contact vs plain) | reveals that a new contact was made; inherent to the weight trade-off |
| Fee tier | 4 tiers; the fee itself is implied |
| Coinbase recipients | `pd` and value public (needed for P2Pool); spends are private; use a dedicated mining subaddress |
| P2Pool shares (06 §6.12, D167) | every share's `pd`, difficulty, timestamp and template are public; with a fresh mining destination per PPLNS window (02 §2.7, 07 §7.12) a miner's shares and payouts are linkable only within about one or two windows and not to its other addresses (per share: not at all on chain). Residual: an observer connected to many pool nodes can link shares by the connection they are first heard on (mitigated by Tor-only outbound connections over separate circuits, rotated, own shares relayed like others', no address in shares, D170); a large miner's hash-rate continuity |
| Epoch payees (D76, D83) | each payee position's `pd` and work units (its share of an epoch's proving) are public, and positions with the same `pd` are visibly one prover; aggregator software SHOULD use a fresh subaddress per epoch and job (07 §7.8), so contributions are not linkable across epochs |
| Duplicate tags | link two outputs; prevented by counter reservation (07 §7.3); copied tags are ignored (07 §7.1) |
| Anchor height | normative rule (07 §7.2) |
| Deposit address disclosure | whoever knows it sees incoming payments to it (02 §2.5) |
| IVK disclosure | incoming payments only; change, outgoing payments and spends need the FVK (02 §2.3) |
| FVK disclosure | complete history except recipients/values of outgoing first contacts (fresh randomness); wallet backups SHOULD include the contact list |
| Channel knowledge | a payer recognises its own later payments; cannot see other payers' payments or any spend |
| Rebuilt transactions | fresh counters and fresh KEM randomness (03 §3.2–3.3), so two broadcast versions leak nothing about each other |
| Timing / origin | Dandelion++, Tor (classical, 8.3), PQ-encrypted transport; a node that sends its own transactions only over Tor routes relayed stem transactions through the same relays (D181), uses a separate Tor circuit per connection, serves a transaction only to peers it announced it to and announces fluffed transactions after a random per-peer delay (06 §6.3). Residual: a node without inbound peers relays no stem transactions of others, so its relay sees only its own (as in any Dandelion++ network) |
| A node's clearnet and onion identities | network zones (06 §6.8, D177): a separate TLS key per listener, separate address books, endpoint tables, bans and `Hello` per zone; nothing learned in one zone is served in the other. Residual: both zones relay the same blocks and transactions with correlated timing, and announce the same `ARCHIVE`/`HISTORY`/`SNAPSHOT` bits; a peer connected to both zones of one node can compare timing |
| Light wallet ↔ node | PQ TLS hides the content from the path (also inside Tor, 06 §6.11), not from the node: the node sees every request (sync ranges, broadcast transactions) and, without Tor, the wallet's address; volume and timing stay visible on the path (no padding); a pinned or remembered key (07 §7.11) stops impersonation, not a malicious node |
| Sync and light-wallet queries | snapshots contain only public data (nullifiers, commitments, their order); `StateFields` and body requests reveal a block range, like header requests; nullifier non-membership queries are not offered (they would reveal own notes, 06 §6.6) |

### 8.4.1 Anonymity of first-contact ciphertexts

A first-contact output is `cm ‖ tag_0 ‖ enc_v ‖ ct` (03 §3.3–3.4). Its **anonymity** — an observer holding candidate full addresses cannot tell to which of them it was sent — reduces to the ciphertext anonymity of ML-KEM-768:

1. **X-Wing structure.** `ct = ct_M ‖ ct_X` with `ct_M = ML-KEM-768.Encaps(pk_M; m)` and `ct_X = X25519(esk, G)`, and `ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)` with `ss_X = X25519(esk, pk_X)` (draft-connolly-cfrg-xwing-kem). The recipient's X25519 key `pk_X` enters **only** the combiner hash: `ct_X` is a fresh ephemeral share whose distribution does not depend on the recipient at all.
2. **Reduction (sketch, ROM for the combiner).** Let `A` win the ANO-CCA game of X-Wing (two public keys `pk^0, pk^1`, challenge `ct* ← Encaps(pk^β)` together with the challenge key, decapsulation oracles for both keys except on `ct*`). An adversary `B` against the joint ANO-CCA + IND-CCA game of ML-KEM-768 (challenge `ct_M*` under `pk_M^β` with a key that is real or random) generates both X25519 key pairs itself and builds `ct* = ct_M* ‖ X25519(esk, G)`. Decapsulation queries with `ct_M ≠ ct_M*` are answered with `B`'s ML-KEM oracles and its own X25519 keys. Queries with `ct_M = ct_M*` and `ct_X ≠ ct_X*` are answered by lazily sampling the combiner random oracle on the unknown `ss_M*` per key, which stays consistent unless `A` queries the oracle on `Decaps(sk_M^j, ct_M*)` for some `j` — that value is the real key (for `j = β`) or the implicit-rejection value `J(z_j ‖ ct_M*)` (for `j ≠ β`), both pseudorandom to `A` in the joint game. This is the structure of the X-Wing IND-CCA proof (Barbosa et al. 2024), which also uses that ML-KEM is ciphertext-second-preimage resistant, the reason `ct_M` need not be hashed. With `ss_M*` pseudorandom, `ss*` is a random oracle output independent of `β`, and `ct_X*` is independent of `β` by construction; `A`'s advantage is at most `B`'s plus the probability of the bad events above.
3. **ML-KEM-768 anonymity.** Grubbs, Maram and Paterson ("Anonymous, Robust Post-Quantum Public Key Encryption", Eurocrypt 2022) give ANO-CCA (and IND-CCA) for KEMs built with the Fujisaki–Okamoto transform with implicit rejection from an anonymous, pseudorandom-ciphertext PKE, and treat Kyber specifically; Maram and Xagawa ("Post-Quantum Anonymity of Kyber", PKC 2023) prove Kyber's anonymity in the QROM. FIPS 203 changed the transform (`K` derived from `m ‖ H(ek)` without hashing the ciphertext); its anonymity follows the same FO argument with Module-LWE pseudorandom ciphertexts, but we know of **no published proof specifically for ML-KEM as standardised, nor any anonymity proof for X-Wing**. This is an assumption to re-check before mainnet.
4. **The on-chain fields.** `K = KDF("contact", ss, 32)`, and `tag_0`, `enc_v` (mask) and `rcm` are KDF outputs keyed by `K` (03 §3.2); `cm = H(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm)` is hiding under the pseudorandom `rcm`. Without `ss` they are pseudorandom (SHAKE256 as a PRF/random oracle), so the output reveals nothing beyond `ct` and the recipient-independent public `rho`. An observer cannot test a candidate address: computing `tag_0` needs `ss`, which needs a decapsulation key.
5. **The recipient's check does not open an oracle.** A wallet trial-decapsulates every first-contact ciphertext with every subaddress key (07 §7.1). ML-KEM's implicit rejection returns a pseudorandom key for a ciphertext that is not for this key, never an error, so a non-recipient wallet computes an unrelated `tag_0`, which matches with probability `2^-64` and then fails the `cm` check, which binds the recipient's `pd`. The only observable behaviour of a wallet is whether it later treats the output as received; that is at most a decapsulation-oracle bit, which the CCA game already grants. Wallets MUST NOT behave differently (timing, logging, network) on a tag match that fails the `cm` check. The `cm` check also gives robustness beyond the KEM's: no second wallet can accept the same output unless `cm` verifies with its own `pd`.
6. **Not hybrid for anonymity.** Confidentiality of `K` holds if either ML-KEM-768 or X25519 holds (X-Wing's hybrid IND-CCA); anonymity rests on ML-KEM-768 alone, since `ct_M` reveals the recipient if ML-KEM's anonymity fails and `ct_X` neither helps nor hurts. Consistent with the harvest-now-decrypt-later note below.

### Long-term (harvest-now-decrypt-later)

- Nullifiers need `nk`; a quantum computer gives only Grover-type speed-up against it.
- **The only weak point** is first-contact ciphertexts: if ML-KEM-768 is ever broken, values and recipients of first-contact outputs and of all later payments **on those contact channels** become readable and linkable. Deposit and self channels are unaffected. Funds are never at risk.
- Transaction proofs are zero-knowledge and are deleted after aggregation; archived copies reveal nothing if the ZK property holds.

## 8.5 Inflation, theft and split defences

1. Small dedicated AIR, no zkVM; constraints specified in machine-checkable form; under-constraint analysis; differential testing; audits (04 §4.4).
2. Integer balance with signed, range-checked carries (04 §4.2 item 11).
3. Wide (10-element) digests wherever a collision would mean inflation or forged proofs (01 §1.1).
4. STARK parameters on proven bounds only (04 §4.1).
5. Live validation is non-recursive: every node verifies every transaction proof directly and computes the state natively, rejecting a block whose `state_root` is wrong (05 §5.4). The epoch proofs (D65) prove the state transition and recursively the previous proof; only nodes that sync from a chain proof rely on them. On an honest-majority chain a forged epoch proof is useless: the headers' `state_root` fields are those of the honest native computation, and a proof must reproduce them (a different transition to the same roots would need a collision). Exploiting a soundness bug of the epoch circuits therefore still requires out-mining the honest chain for more than an epoch with an invalid transition, and fools only nodes that sync from a proof. What the proof does not cover — the byte encodings of historical bodies (`tx_root` against the bodies, `txid` against the bytes, canonical encodings, ciphertext lengths, `WITNESS_MAX`, coinbase recipients; 05 §5.10) — cannot affect funds or supply; a chain that violates them with a valid state transition needs a dishonest majority for more than an epoch. This gap is closed by `HISTORY` nodes, which replay every body natively against the proven roots and reject such a block (D73), and by wallets, which MUST check the SHA3 body roots of every body they download against PoW-checked headers (07 §7.1). Differential tests between the native rules and the epoch circuits (every native rejection must be an in-circuit rejection) are required alongside the circuit tests (04 §4.4).
6. Witnesses are committed by `witness_root`, so a bad witness from a peer is distinguishable from an invalid block (05 §5.4).
7. The witness format keeps room for a second proof (D10); a second independent circuit is not planned (D194).
8. Turnstile on pool migration (05 §5.12).
9. All consensus arithmetic is integer-only with defined medians, windows and ASERT clamping (05 §5.6, §5.8); the genesis is deterministic (05 §5.11).
10. Lessons from Neptune Cash (2025–2026: a missing type-script check allowed undetected minting and forced a chain relaunch; a later Triton VM soundness issue forced a rollback): keep the validity logic minimal and fixed, test generator–verifier consistency, and have an incident procedure ready (8.7).

### Why simulation-extractability matters (Q3)

If a valid proof could be transplanted to a statement with a different `txid`, a relaying node could replace the tags, `enc_v` or first-contact ciphertext of someone else's transaction; the outputs would still commit to the right `pd`, but the recipient could not derive `rcm` and could never spend them — **funds would be burned**. Likewise, a malleable epoch proof would let a miner alter its positional payee list (D76).

**Status (D141): reduced to an explicit assumption.** Every transaction byte is in `txid` and every claim field in the chain statement, and the transcript absorbs the statement before the first challenge, so a modified transaction or claim is a *new statement*. The needed property is weak (true-)simulation-extractability: no accepting proof for a new statement without a witness, even given honest proofs of other statements; strong simulation-extractability is not needed (another proof of the same transaction changes only `wtxid`). For a Fiat–Shamir-compiled argument whose challenges and grinding checks all hash the statement and whose zero-knowledge simulator programs only challenge points carrying a salted commitment root (04 §4.1), weak simulation-extractability reduces, without rewinding, to the explicit assumption **A-Q3**: *adaptive* QROM knowledge soundness plus QROM zero knowledge of the Plonky3 hiding uni-STARK as configured, with the Poseidon duplex modelled as a programmable prefix random oracle (`docs/design/q3-simulation-extractability.md` §5.2–5.3). A-Q3 is not proven in full: adaptive QROM knowledge soundness of BCS is known from post-quantum state-restoration security (Chiesa–Di–Hu–Zheng 2026), but round-by-round knowledge soundness of the exact AIR + DEEP-ALI + FRI protocol (powers-of-α batching, grinding), the HVZK lemma for Plonky3's hiding uni-STARK, and the step from a random function to a duplex over a public permutation are open. **Mainnet is gated on an external check of A-Q3 and of the reduction.** Epoch proofs are not zero-knowledge, so the reduction does not apply to them. Making the chain proofs hiding (planned by D141) was measured far over budget (≈ 5× the proving time of each hiding node, ≈ 2× the memory, below 128 proven bits without extra grinding; `docs/design/q3-simulation-extractability.md` §10) and replaced by D145: the chain step has no payee position of its own, its units go to the root position and the chain statement's `Y` uses the root's `pd`, so the one case the reduction left open — a relayer, without `t`, re-pointing the chain position's `pd` in a published `C_E` — no longer exists: every `Y` that a positional list matches, other than the original, is the digest of another transition root. Redirecting any payout therefore needs a new root `t'`, which is Q17. Funds, supply and state are not affected by epoch-proof malleability.

## 8.6 Open questions

| # | Question | Plan |
|---|---|---|
| Q1 | ~~Seed length~~ | closed: 24 words, 240-bit entropy (D20) |
| Q2 | ~~Plonky3 vs Stwo; field KoalaBear vs M31~~ | closed by D19: Plonky3 over KoalaBear (`docs/benchmarks/plonky3.md`, `stwo.md`) |
| Q3 | Simulation-extractability of transaction and epoch proofs | **reduced to an explicit assumption** (D141, 8.5): A-Q3 = adaptive QROM knowledge soundness + QROM zero knowledge of the hiding uni-STARK, duplex as programmable prefix random oracle (`docs/design/q3-simulation-extractability.md`); **mainnet gated on its external check**; epoch: chain proofs stay non-hiding, the chain step's payoff removed (D145, replaces D141's hiding plan), payout redirection needs a new transition root (Q17) |
| Q4 | ~~Permutation round margins and linear layer~~ | closed by D191 (Q4 reopened by ePrint 2026/306, which erodes the algebraic margin of Poseidon2 through its non-MDS linear layers): the Poseidon authors' reference instance for KoalaBear, `t = 24`, `x^3`, round numbers with the authors' margins and their Grain-generated Cauchy MDS matrix (owner decisions 2026-11-16/17); Plonky3's KoalaBear Poseidon1 matrix was rejected because it is not MDS over KoalaBear (`docs/reviews/poseidon1-mds-provenance.md`). A standard-hash alternative (Ethereum L1's direction since Aug 2026) may still be evaluated by the owner before the testnet |
| Q5 | ~~ASERT half-life, FTL, initial target `T_A`~~ | closed by simulation (`docs/design/parameters-q5-q9.md` §2): half-life 17 280 s and FTL 900 s fixed (D150); testnet `T_A` from the measured launch hash rate, default difficulty 2^22 (D146), testnet minimum difficulty `N/16` (D147); the mainnet `T_A` is set at launch from the testnet's hash rate |
| Q6 | `Z`, `PERM_MULT`, `FEE_NUM/FEE_DEN`, witness discount, `WITNESS_MAX(shape)`, `MIN_COINBASE_OUTPUT`, short-term cap | **closed for the testnet** (`docs/design/parameters-q5-q9.md` §3): `FEE_NUM/FEE_DEN = 10/1000` (D148), `SHORT_TERM_CAP = 10` (D149), the rest kept (D150); mainnet values tuned on the testnet (wallets' fee tiers, shape mix, proof sizes, bandwidth); open for the mainnet: `M_L` growth under sustained paid spam (×1.4 per ≈ 69 days whatever the cap, §3.9) |
| Q7 | Epoch proving cost under D65 (estimated with Poseidon2 node proofs ≈ 3.0 s per transaction on a 36-thread server, ≈ 31 core-seconds; empty epoch ≈ 19 core-minutes; since the second step of D191 node proving is ×1.50–1.61 slower, `docs/benchmarks/epoch-params.md` "Poseidon1 node proofs", and these estimates have not been redone) and whether 1% + 25% of fees covers it; 8→2 cost (own leaf) to be revisited with testnet shape statistics | measure on testnet and on desktop hardware; 1 % + 25 % kept for the testnet (D150); simulation (`docs/design/parameters-q5-q9.md` §4): profitable at any plausible price until the tail, but at scale the fee share falls as `1/M_L` while the proving work grows — **open for the mainnet** (options in §7 of that document) |
| Q8 | ~~Registry spam~~ | closed: the registry was removed (D132) |
| Q9 | ~~RandomX configuration details~~ | closed: the D39/D133 configuration is kept (D150); before the testnet release an ARM64 self-test, a phone light-mode measurement (Q10) and the launch miners' `rx/xkd` hash rates (D146) |
| Q10 | Header-chain verification cost for light wallets (RandomX light mode) | measure; consider wallet-chosen checkpoints |
| Q11 | Dandelion++ and mempool replacement parameters | Dandelion++ details decided by D43 (accepted in the user review of 2026-10-22); the values stay provisional and are calibrated on the testnet (06 §6.8) |
| Q12 | ~~Permutation width~~ | closed: single width-24 permutation (D36; Poseidon1 since D191) |
| Q13 | ~~Recursive history proof to prune epoch proofs too~~ | closed: chain proofs (D65); only the latest epoch proof is needed |
| Q14 | ~~Digest size~~ | closed: wide 10-element digests for binding-critical hashes (D35) |
| Q15 | ~~STARK soundness regime~~ | closed: proven bounds only (D6, revised) |
| Q16 | Note-tree capacity 2^32 notes (~68 years at 1 tx/s; coinbase outputs are bounded by `MIN_COINBASE_OUTPUT` and weight); nullifier tree 2^40 leaves | a new pool before exhaustion |
| Q17 | Security of **unbounded-depth recursion** (D65): recursive composition needs knowledge soundness, and for unbounded depth no security proof is known for hash-based recursion — the extractor argument degrades with depth (Valiant 2008; Bitansky–Canetti–Chiesa–Tromer 2013 restrict to constant depth), and the in-circuit verifier replaces the random oracle by the concrete permutation (Poseidon1 since D191), so the ROM/QROM analyses of BCS/Micali (Chiesa–Manohar–Spooner 2019) do not cover the recursive statement; Fractal (Chiesa–Ojha–Spooner 2020) and PCD from accumulation (Bünz–Chiesa–Mishra–Spooner 2020) give security only under this heuristic instantiation and for bounded depth. Every deployed recursive chain (Mina, Plonky2/3 cyclic recursion, rollups) relies on the same heuristic. The per-step soundness (≥ 128 proven bits) does not decay with depth under it. Live validation does not depend on it (8.5 item 5). | track the literature; differential and adversarial testing of the chain relations; revisit before mainnet; includes non-malleability of epoch proofs (D141, D145) |
| Q18 | Independent review of the authorization-signature instantiation (D152: Winternitz `w = 2` with checksum, XMSS, compression-mode Poseidon — Poseidon1 since D191, which the review must cover; the construction treats `π` as an ideal permutation and is unchanged — the digest encoding) and of the signature slot's constraints (D153: coverage, mutation and free-cell analysis) | internal review done (`docs/reviews/hw-slot-q18.md`; findings 2 and 3 decided by D173, finding 1 fixed in historical-commit-053); the external review before mainnet, with the circuit audit |

## 8.7 Incident procedure (to be completed before mainnet)

- Private disclosure channel and a small group able to coordinate a fix.
- Pre-built node option to stop accepting new transactions while keeping the chain alive (miners produce coinbase-only blocks), to be released together with a fix.
- Turnstile accounting makes the scope of any counterfeit measurable when the affected pool is migrated.
