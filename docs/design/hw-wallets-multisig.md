# Hardware / cold-storage wallets and m-of-n multisig: design study

*Record.* D390 removed authorized accounts (owner type 1), the authorization signature and the transaction circuit's signature slot before publication: hardware wallets are not planned, and the slot cost every transaction 3 056 of the 4 080 rows of the 2→2 trace. Consensus accepts only owner type 0; types 1 and 2 are reserved (spec 02 §2.2). The study and its implementation notes below describe the removed variant; only the block layout and factored selectors of §12 remain in the circuit.

Status: **design study for an owner decision**, 2026-11-12. Nothing here is specified or
implemented yet. The owner asked for two things: all viable hardware and cold-storage variants
weighed against each other, and multisig **before the testnet**. Everything below is based on
the spec at `build/main` (`spec/02`–`08`), the circuit code (`crates/kd-circuit/src/layout.rs`),
the wallet code (`crates/kd-wallet/src/build.rs`, `keystore.rs`, `ffi.rs`), the benchmarks
(`docs/benchmarks.md`, `docs/benchmarks/circuit.md`) and the external sources in §9.

Numbers marked **(est.)** are estimates derived in the text. Each says how to measure it
(§8.3). No build was run for this study.

**Note (2026-11-14, D175):** the Qt GUI (the Feather fork in `gui/`) and the wallet library's C
ABI (`kd_wallet.h`, `ffi.rs`) were removed after this document was written; krado-lite is the only
GUI. Its Qt GUI and C ABI parts are obsolete.

**Update 2026-11-13 (implementation).** The owner decided all recommendations of §11.9:
configuration A, 144-bit digest, `H_MAX = 20`, scheme S, the selector rework first, owner type 1
= hardware owner, dummy signatures from the prover's RNG. §12 records the selector rework (M1)
and the implementation (decisions D151–D157 in `spec/README.md`).

**Update 2026-11-13.** The owner chose one signature slot, no multisig yet. A prototype of that
slot was built and measured: §11 replaces the one-slot estimates of §3.5 with measured
numbers. In brief, the slot costs 2→2 +23 % in proof size (275 KB) and 1.2 s of single-thread
proving; it costs 8→2 +12 % (304 KB) and 2.1 s. The recommendation is the slot in both shapes
(§11.7).

---

## 0. Summary and recommendation

**Cold storage now, with no protocol change: offline proving (variant (a)).**
- An online FVK (view-only, `kdx…`) wallet builds the whole transaction except the secret part
  of the witness. It exports a signing package of about 7 KB (2→2) or 15 KB (8→2).
- An offline device holding the seed checks the package, shows the payment, proves, and returns
  the proof (225–310 KB).
- This is Monero's cold-signing flow, but simpler: krado needs no key-image import, because an
  FVK already sees its own spends (02 §2.3).
- It runs on anything Linux- or Android-class: an old phone, a Raspberry Pi, an air-gapped
  laptop.
- Proving takes about 1–6 s (2→2) or 2–12 s (8→2) on Pi-class hardware (est.).
- Effort is about 5–7 person-weeks. It is wallet-only, so it can ship before or after the
  testnet.

**Real hardware devices and multisig: one mechanism, shipped together, before the testnet.**
- A microcontroller wallet (Ledger, Trezor or Keystone class) cannot build a STARK proof: it
  has 64 KB to about 1 MB of RAM, and proving needs 16–130 MB. It can only sign.
- In krado a signature must be verified **inside** the STARK. Otherwise the signer's public key
  would appear on chain and link spends.
- The hash-based schemes that are cheap inside a STARK are stateful XMSS-type signatures. The
  same gadget gives m-of-n: verify m signatures against a hidden committed key set.
- So the recommendation is a single new **authorized owner type**:
  - type 1 is an m-of-n policy, and a hardware wallet is 1-of-1;
  - the separate type 2 is dropped;
  - `ok = H(DS_OK, [1] ‖ auth_root ‖ nk)`;
  - `auth_root` commits to `(m, n, keyset_root)`.
- Every transaction circuit, in both shapes, gets fixed **signature slots**:
  - **3 in 2→2, 2 in 8→2**;
  - each slot verifies an XMSS signature over `txid`: a target-sum Winternitz one-time
    signature with leanSig's parameters on our Poseidon2 W24, plus an XMSS path of up to 20
    levels, plus a 3-level key-set path;
  - a slot costs about **170 permutations, about 860 trace rows** (est.);
  - type-0 transactions run the same slots on dummy data, so an authorized spend, a hardware
    spend and a multisig spend all look exactly like any other spend on chain.

What this costs every user (est.):

| | 2→2 today | 2→2 with auth slots | 8→2 today | 8→2 with auth slots |
|---|---|---|---|---|
| trace height | 512 | 4 096 | 2 048 | 4 096 |
| proof, mean | 224 KB | ~300 KB | 271 KB | ~300 KB |
| proving, 1 thread (phone proxy) | 0.54 s | ~1.9 s | 1.24 s | ~1.9 s |
| peak RAM | 16 MB | ~130 MB | 44 MB | ~90 MB |
| transactions per block at `Z` | 60 | ~45 | 48 | ~44 |

Supported policies: 1-of-1 (hardware) and every m-of-n with m ≤ 3 and n ≤ 8. m = 3 needs the
2→2 shape.

Setup is one round. Signing is one round: the proposer sends the package, and each co-signer
returns about 2.4 KB. There are no nonces, so the class of bugs behind Monero's 2021–2022
multisig failures cannot occur here. Effort is about **20–30 person-weeks** (est.), including
the multisig wallet, the GUI and the epoch-circuit regeneration.

**Sequencing.** Ship type 0 and type 1 (m-of-n) in **one circuit version before the testnet**.
- After launch the same change needs a new circuit, all 29 epoch relations re-pinned, and,
  under the current 05 §5.12 rule, a new pool with public migration.
- Before launch it is only a regeneration.
- The risks (§7) are schedule, a larger and more complex AIR, the stateful-key UX, and the
  per-transaction cost every user pays.

The owner decisions are listed in §10.

---

## 1. Background: why krado cannot copy Zcash or Monero

### 1.1 Spending today

- Spend authority today is knowledge of `sk` **inside the proof** (D2).
- For every input the circuit computes `ak = H(DS_AK, sk)`, `nk = H(DS_NK, sk)` and
  `ok = H(DS_OK, [0] ‖ ak ‖ nk)`. It then derives `pd`, `cm` and `nf` and checks the Merkle
  path (04 §4.2).
- The FVK holds `ak`, `nk`, `out_a` and `view_a` (02 §2.3), which is everything except `sk`.
- The statement is `(pool_id, root, nf[], cm_out[], fee, txid)` with `txid` bound through
  Fiat–Shamir. The proof is therefore a signature of knowledge over the whole transaction.

### 1.2 How others separate signing from proving

- **Zcash (Sapling/Orchard):**
  - The *proof generation key* `(ak, nsk)` goes to the host, which builds the proof against a
    re-randomized key `rk = ak + α·G`.
  - The device signs with RedJubjub/RedPallas under `rk`.
  - `rk` is fresh for every spend and unlinkable, because elliptic-curve keys can be
    re-randomized.
  - FROST (RFC 9591, ZIP 312) and Keystone/Ledger shielded support all rest on this.
- **Monero:**
  - Signing is a ring signature (CLSAG) over public keys.
  - The device holds the spend key and computes key images and the signature responses.
  - The host builds Bulletproofs+.
- **krado has no equivalent of `rk`.**
  - Hash-based public keys cannot be re-randomized.
  - A signature verified **outside** the proof would expose a fixed public key, which links
    every spend of that owner.
  - A post-quantum signature that hides its key must therefore be verified **inside** the
    STARK, so its cost lands in every proof.
  - Alternatively the device can build the whole proof.
  - §2.3 shows there is no third option that avoids a signature.

### 1.3 What the circuit looks like today

From `crates/kd-circuit/src/layout.rs`:
- Each Poseidon2 permutation takes 5 rows of a 73-column trace.
- An input segment is 43 permutations plus one range row, 216 rows in total.
- 2→2 uses 476 of 512 rows; 8→2 uses 1 772 of 2 048.
- The schedule is fixed (periodic selectors). Any data-dependent work has to be laid out for
  every transaction, which is what makes owner types invisible.

---

## 2. Cold storage and hardware keys: every viable variant

### 2.1 Variant (a): offline proving signer, Monero-style cold signing, no protocol change

**Flow.**
1. The online wallet holds only the FVK. It syncs and performs every step of 07 §7.2 except
   proving:
   - coin selection, anchor (`tip − 9`), fee tier and `F_min`, channel counters, outputs,
     first-contact encapsulation;
   - the FVK holds `out_a`, so it can derive `eseed` and the self-channel keys;
   - it computes `nf` and `rho_out` (it holds `nk`) and the dummies;
   - so it can serialise the full `Tx` and compute `txid` and the statement.
2. It writes an **unsigned transaction package** (UTP) and transfers it by file, USB or SD
   card, or by animated QR.
3. The offline device holds the seed (`sk`). It recomputes and checks everything it can (below),
   shows recipient, amount, fee and change, proves on confirmation, verifies the proof locally,
   and returns the proof.
4. The online wallet attaches the witness and broadcasts it (07 §7.2 step 6). The reservation
   rules of 07 §7.3 apply unchanged.

**Package contents and size.**

| Item | Bytes |
|---|---|
| header: version, network, account, shape, tier, anchor height, `F_min(anchor)`, `fee`, `root` (40) | ~70 |
| `Tx` bytes (03 §3.5) | 179 – 2 611 |
| per real input: `d` (4), `v` (8), `rho` (32), `rcm` (32), position (4), Merkle path 32 × 40 = 1 280, destination kind/index | ~1 365 |
| per dummy input: `sk_dummy`, `rho`, `rcm`, `d` (host-generated; worthless) | ~100 |
| per output: `pd` (32), `v` (8), `rcm` (32); channel id, `K`, `n` or (for first contact) recipient full address (1 248) and `r` (32) | 72 – 1 400 |
| **total** | **2→2 ≈ 4–7 KB; 8→2 (8 real inputs) ≈ 12–15 KB** |

**What the signer checks.** All of the following come from the seed, so the host cannot fake
them:
- `txid = SHA3(serialize(Tx))`.
- Each input's `cm` from `(pd(ok, d), v, rho, rcm)` and its Merkle path to `root`. A wrong
  `root` only makes the transaction invalid; it steals nothing.
- Each output's `cm`:
  - the change output is `pd_int` on the self channel at counter `n` (it recomputes `tag_n`,
    `enc_v` and `rcm` from `self_a`);
  - a payment to a contact or deposit channel is recomputed from `K` and `n`;
  - a first contact is recomputed from `XWing.EncapsDerand(xwing_pk, eseed)`, with `eseed`
    rederived from `out_a`, `nf_0`, `j`, the address and `r`;
  - it compares `ct` and `tag_0`.
- `fee = FEE_TIERS[tier] · F_min · nominal_weight`, under a user cap (`max_fee`). `F_min` comes
  from the host. A lying host can only push the fee up to the cap, as with Monero.
- `Σ v_in = Σ v_out + fee`.

**What must never leak.** The seed, `master` and `sk` stay on the device. The returned proof is
zero-knowledge, but **only if the device's RNG is good**: the hiding randomness of the trace and
the salts of the Merkle leaves come from the prover. A weak RNG on the signer could leak
information about `sk` to the host, so the signer MUST use a vetted OS CSPRNG. Nothing else
needs protecting: the package holds FVK-level data, which the online wallet already has.

**Proving cost** (from `docs/benchmarks.md` §1 and the Geekbench 6 single-core ratios in §9;
est.):

| Device | Relative single-core speed | 2→2 | 8→2 | RAM |
|---|---|---|---|---|
| Xeon E5-2695 v4 core (measured, AVX2) | 1 | 0.54 s | 1.24 s | 16 / 44 MB |
| current mid-range phone (NEON) | ~0.8–1.2 | ~0.5–1 s | ~1–2 s | same |
| Raspberry Pi 5 (A76 2.4 GHz) | 0.67–0.86 | ~0.7–1.5 s | ~1.5–3 s | same |
| Raspberry Pi 4 (A72 1.8 GHz) | 0.30–0.38 | ~1.5–3 s | ~3.5–6 s | same |
| Raspberry Pi Zero 2 W (A53 1 GHz, 512 MB) | 0.15–0.19 | ~3–6 s | ~7–12 s | same |
| any of these without SIMD (generic build) | — | Xeon 3.3 s → Pi 4 ~10 s | Xeon 5.3 s → Pi 4 ~15 s | same |

Single-threaded time is dominated by the 2^20 query grinding, so a NEON build matters (circuit
benchmark notes).

**Transport.** The package (≤ 15 KB) fits a few UR frames: Keystone's SDK default is 400-byte
fragments at 10 fps, so this takes seconds. The proof is a different matter:
- 225–310 KB at the 1–4 KB/s typical of animated QR (UR at 250–400 B per frame, Coldcard
  BBQr about 1 KB per frame at 4 fps) takes **1–5 minutes**.
- Files (SD card or USB) are the practical path for the reply. QR stays an option for small
  proofs.
- Feather's upstream offline-signing wizard (UR via `bcur`) exists and was removed in our fork
  (`docs/design/feather.md` §3.6). It can be restored on top of the new ABI.

**Assessment.**
- Security: the full seed is on an air-gapped general-purpose computer. It is as good as the
  machine's isolation, with no secure element.
- Privacy: identical to a normal spend.
- UX: like Monero/Feather offline signing, minus the key-image step.
- Protocol and circuit changes: none.
- Effort, about 5–7 person-weeks:
  - wallet library: split `build()` into `build_unsigned` (FVK) / `prove_package` (seed) /
    `finalize` (2–3);
  - C ABI, CLI and RPC (`describe_transfer`, `sign_transfer`, `submit_transfer`) (1–2);
  - GUI wizard and UR (2).
- Hardware supported: phones, Raspberry Pi and other single-board computers, laptops, and
  Linux-class air-gapped signers. Not microcontroller wallets.

### 2.2 Variant (b): authorized owner type with an in-circuit hash-based signature

A microcontroller device holds a hash-based signing key and signs `txid`. The host proves the
transaction with the signature as a private witness, and the circuit verifies it against the
`auth_root` committed in `ok`.

#### 2.2.1 Which hash-based signature

| Scheme | In-circuit verification (permutations) | State | Comment |
|---|---|---|---|
| WOTS+ w=16, 256-bit message (RFC 8391 style), fixed schedule | 67 chains × 15 = 1 005 + pk ≈ 1 050 | stateful (XMSS) | far too expensive in a fixed AIR |
| **S: Winternitz w=2, 128-bit message + 8-bit checksum, fixed schedule** | 136 chain steps + 68 pk compressions + 3 message + ≤ 20 path + 3 key set ≈ **230** | stateful | simplest AIR (one permutation per chain, select by bit) |
| **T: target-sum Winternitz (leanSig "aborting target sum": v = 46 chains, w = 8, T = 200, 8-element digests), dynamic chain walk** | v·(w−1) − T = 122 steps + 23 compressions + 3 + ≤ 20 + 3 ≈ **171** | stateful | verifier work is constant because Σx = T is fixed; needs a small state machine in the AIR (below) |
| SPHINCS+/SLH-DSA-128s | 2 214 hash calls (published) | stateless | ~13× T; height 8 192–16 384 for one slot |
| reduced-count SPHINCS-like (2 XMSS layers + FORS, ~2^20 signatures) | ~500–700 (est.) | stateless | ~3–4× T |
| lattice (ML-DSA, Falcon) | non-native arithmetic mod q, NTTs: thousands of rows per multiplication batch | stateless | not hash-only; costly and complex in a KoalaBear AIR |

**Variant T** follows the published leanSig design: ePrint 2025/055, the hypercube encodings of
ePrint 2025/889, and the leanSig note 2025/1332.
- Its production instance is defined over KoalaBear with `p = 127·8^8 + 1`. That is exactly our
  field (`2^31 − 2^24 + 1`), so its rejection-sampling message encoding works unchanged.
- We would replace leanSig's hash (Poseidon1, widths 16/24 in the current repository) with our
  single Poseidon2 W24 permutation (D36) in compression mode with feed-forward, as in `H2`.
- This is an *instantiation* of a published scheme, not a new primitive. It still needs the
  independent internal technical review required for cryptographic code; this is not an external audit.
- leanVM's own XMSS (June 2026, KoalaBear Poseidon, 4-element digests) costs about 165
  permutations per signature, which confirms the order of magnitude.

**Why target sum matters inside a fixed AIR.**
- With a standard checksum, the verifier's work per chain varies with the message, so a fixed
  schedule must pay the worst case v·(w−1). With leanSig's parameters that is 322 steps.
- With a target sum, the *total* is a constant 122. The AIR gives it 122 + 23 permutation slots.
- Each slot is a private choice: either "advance the current chain" or "close the chain and
  absorb two chain ends into the leaf hash".
- Registers carry the chain index, the position, a pending chain end and an accumulator that
  rebuilds the base-8 digits, which are compared with the message-hash elements at the end.
- This costs roughly +12–20 trace columns (est.) and a careful under-constraint review.
- Variant S needs none of this. It is the fallback (§3.6).

**Security level.**
- leanSig's parameters target about 128-bit classical security, about 64 bits against Grover.
  leanVM documents "≈124 bits ROM / ≈62 bits QROM".
- That is NIST category 1, like SLH-DSA-128.
- krado's spending key reaches about 2^123 against Grover. Signatures at category 1 would be the
  weakest *authority* assumption for type-1 notes. The STARK's own Fiat–Shamir soundness in the
  QROM is also well below 128 bits (04 §4.1 documents it).
- A forgery needs a prover that has seen signatures (the host or a co-signer) and about 2^64
  sequential quantum hash evaluations.
- A ~192-bit variant costs about +50 % per slot (§3.5). This is owner decision OD4.

#### 2.2.2 The stateful-key problem

- A one-time key that signs two different `txid`s lets whoever saw both signatures forge others.
  For w=2, the union of revealed chains lets an attacker find a forgery after about 2^26 hashes.
- In krado signatures are private witness, so only the prover sees them. For a hardware wallet
  that is the host; in multisig it is the proposing co-signer.
- This is exactly the attacker the device exists to stop, so key state must be kept with care:
  - **High-water mark on the signer.** The device keeps the next leaf index in non-volatile
    memory and never signs at or below it. The QRL Ledger app keeps a `uint16` per tree in NVM.
  - **Restore floor bound to chain data.** Every wallet-built transaction has a self-channel
    output at a counter `n`, and counters are never reused (07 §7.3). Rules:
    - a counter whose transaction was signed is never released, so the "provably never
      broadcast" exception does not apply;
    - every signature of a key corresponds to a distinct self counter of that key's account;
    - the gap limit forbids `n ≥ highest confirmed + W_self/2`;
    - so the number of leaves ever used is at most `highest confirmed self counter + 500`;
    - after a restore from seed, the signer sets its high-water mark to that value plus a
      margin.
    - A software wallet scans the chain itself, so it computes this floor independently.
    - A hardware device must take the floor from its host. The residual risk is a host that is
      malicious at restore time *and* holds old signatures. It is documented, and the user can
      cross-check on a second wallet.
  - **One key per authorization policy and account.** A signing tree is derived from
    `(seed, account, policy id)` and never shared between two multisig wallets, because the
    counter bound is per account.
  - **Variable tree height.** The circuit walks up to `H_MAX = 20` levels and passes through
    the unused ones.
    - Software keys use h = 16–20.
    - Microcontrollers use h = 8–12. Key generation is 2^h · ~345 permutations: about 3.5·10^5
      for h = 10. On a 63 MHz secure element at an estimated ~160 µs per permutation, that is
      about 1 minute.
    - For comparison, the QRL Ledger app needs up to 45 minutes for 256 SHA-256 XMSS leaves,
      and Blockstream measured 118 s to generate XMSS 2^10 on a Ledger (SHA-256, 2026).
    - When a small tree runs out, the device signs a sweep to a new key.
- The stateless alternative (SPHINCS-like) removes all of this but costs about 3–4× the rows.
  This is owner decision OD5.

#### 2.2.3 Circuit, statement and system changes

- **Statement:** unchanged (`pool_id, root, nf[], cm_out[], fee, txid`). `txid` is already the
  message.
- **Input segment:** same rows.
  - The witness `s_i` is `sk` (type 0) or `nsk` (type 1).
  - `nk = H(DS_NK, s_i)` is computed for both.
  - `ak = H(DS_AK, s_i)` is computed for both, but only type 0 uses it.
  - `X_i = (t_i = 0 ? ak : auth_root)` and `ok = H(DS_OK, [t_i] ‖ X_i ‖ nk)`.
  - The FVK of an authorized account carries `nsk` (equivalently `nk`), as it carries `nk`
    today.
- **Authorization section:** new. It holds `M` signature slots plus one root hash (§3.2).
- **Proof:** a larger trace (§3.5). The FRI parameters (folding rounds, final polynomial) are
  re-tuned for the new height so as to keep ≥ 128 proven bits (D44/D49 procedure).
- **Verifier keys and epoch circuits:**
  - the leaf relations `L2`/`L8` verify the new transaction AIR in-circuit, so all 29 relation
    keys, `VK_C` and the root-key list (D89) change;
  - the leaf Poseidon2 table profile (`2^17`) may overflow with the deeper Merkle openings and
    may need `2^18`, roughly doubling leaf proving (est.).
- **Consensus constants:** `WITNESS_MAX` (D48 procedure), `nominal_weight`, capacity, and the
  benchmark tables.
- **Wallet:** the signing library (key generation, signing, state), authorized accounts, the
  UTP from §2.1, the device protocol, multisig (§3).
- **After the testnet or mainnet:**
  - under 05 §5.12 a new circuit creates pool k+1 with public migration;
  - a same-pool hard fork is conceivable, because the statement, `cm`, `nf` and the trees are
    unchanged and the new circuit spends type-0 notes the same way, but it needs a spec change,
    dual leaf relations around the activation epoch and a coordinated switch of every wallet;
  - **before the testnet none of this is needed.**

**Assessment.**
- Security: device-grade key isolation. Signature unforgeability at the chosen level; state
  handling is critical.
- Privacy: identical on chain. The host sees everything it sees today (the FVK).
- UX: like Ledger/Trezor. The device shows the payment and signs in milliseconds to seconds;
  the host proves.
- Changes: circuit, epoch keys, constants, wallet.
- Effort: about 8–12 person-weeks for type 1 alone (est.), mostly shared with multisig.
- Cost: paid by every transaction (§3.5).
- Hardware supported: anything that can run Poseidon2 W24 and keep a counter (Ledger SE,
  Trezor, Keystone, BitBox02, Passport, phones), provided someone writes the firmware app.

### 2.3 Variant (c): split the secret so a weak device contributes without a signature

The question is whether a device can hold part of the spend authority and contribute something
cheap (a preimage, a MAC, a share), so that the host proves, with no in-circuit signature and
no linkable data.

**Claim: not without a signature-equivalent.**
- The proof is a proof of knowledge: from any prover that convinces the verifier, an extractor
  obtains a witness (the knowledge soundness assumed by 08 §8.2).
- Suppose the host produces the proof from data the device gave it. Then the host *knows* a
  witness for that transaction.
- For the host to be unable to spend without the device next time, the witness must contain a
  per-transaction value that:
  - only the device can produce;
  - is bound to `txid`, since otherwise the host reuses it with other outputs;
  - is checkable inside the circuit against something committed in the note, without the
    device's secret.
- A value that only the secret holder can produce for a given message, and anyone can check
  against a public commitment, is by definition a signature.
- So the weakest a device can contribute is a hash-based signature, which is variant (b).

Concrete constructions that fail:
- `ok` from `H(sk_dev)` with a preimage given to the host: the host learns `sk_dev` and can
  spend forever.
- A hash chain of one-time authorization tokens: tokens are not bound to `txid`, so the host
  redirects the outputs.
- A MAC `PRF(k_dev, txid)`: verifying it needs `k_dev` in the witness.
- Additive or XOR shares of `sk`: the prover needs the whole `sk`.
- Shamir-shared seed reassembled on the proving host: the host keeps `sk`. This is "poor man's
  multisig": it protects storage, not spending.

**(c2) Re-randomized commitment plus an external proof of knowledge.** This is the hash-based
analogue of Zcash's `rk`, and it does work cryptographically:
- the main proof publishes a fresh hiding commitment `c = H(ak ‖ r)` and proves it consistent
  with `ok`;
- the device separately proves knowledge of `sk` with `H(H(sk) ‖ r) = c`, with `txid` in its
  Fiat–Shamir transcript;
- `c` is fresh per spend, so nothing links.

Its cost rules it out:
- the device's proof is a second proof system in consensus: either an MPC-in-the-head or
  VOLE-in-the-head proof over Poseidon2, or a small STARK;
- an MPCitH/VOLEitH proof over Poseidon2 is not standardised (FAEST covers AES), so it would be
  a home-made primitive;
- a small STARK costs about as much as a 2→2 proof (hiding FRI fixes N ≥ 2(q+10) = 284, so 512
  rows), so a weak device gains nothing;
- it needs the multi-proof witness format of D10, which the owner dropped;
- for indistinguishability every transaction would carry the commitments and M dummy device
  proofs: more chain weight than (b);
- **Rejected.** It is listed for completeness.

**Collaborative or MPC proving** (Ozdemir–Boneh collaborative zkSNARKs, MPC of Poseidon2
chains for threshold WOTS) is research-grade and not mature. Rejected for v1.

### 2.4 Variant (d): the device computes the whole STARK

Requirements today: 16 MB (2→2) or 44 MB (8→2) of RAM, about 0.2–0.8 s of compute plus 2^20
grinding permutations on an AVX2/NEON core. With the auth slots of §3: about 90–130 MB.

| Hardware class | Example (published specs) | Verdict |
|---|---|---|
| secure element | Ledger ST33K1M5: Cortex-M35P 63 MHz, 64 KB RAM | impossible |
| MCU wallet | Trezor Safe 3/5 STM32U5 (≤ 786 KB SRAM), Model T STM32F427 (256 KB), BitBox02 SAMD51 (120 MHz), Passport STM32H753 (480 MHz, 1 MB) | impossible without ≥ 32 MB external RAM; with it, minutes (grinding alone ~2^20 × ~10k cycles ≈ 20–60 s at 160–480 MHz; est.) |
| MCU + PSRAM | Coldcard Mk4 (PSRAM, size not published), Keystone 3 Pro (MH1903, RAM not published) | not feasible on current RAM sizes as far as published; a dedicated design with ≥ 64 MB PSRAM could prove in minutes |
| Linux-class MPU | Passport Prime (SAMA5D2 Cortex-A5, per its audit), Raspberry Pi, phones | feasible: seconds to tens of seconds; this is variant (a) on dedicated hardware |

So (d) is the same thing as (a) on a dedicated device. It supports exactly the Linux/Android
class and needs no protocol change. A "krado signer" image for a Raspberry Pi Zero 2 W or an
old phone (no network, camera for UR, SD card for the proof) is the cheapest real "hardware
wallet". It holds the seed in ordinary flash, without a secure element.

### 2.5 Variant (e): what others do, and other ideas

| Project | Cold/hardware | Multisig | Lesson for krado |
|---|---|---|---|
| Monero | view-only plus offline `sign_transfer` (export outputs, import key images); Feather does it with animated UR QR; Ledger/Trezor hold the spend key, the host proves Bulletproofs+ (Trezor proves them itself for 2 outputs) | M-of-N, N−M+1 key-exchange rounds plus 1 verification round; signing exchanges multisig info (nonces, partial key images); critical bugs announced 2021-12, fixed by PR #8149 (2022, Inference AG audit), still behind `--enable-multisig-experimental` in 0.18.x; Ledger nonce-reuse bug LSB-007 / CVE-2020-6861 | (a) is the proven path for cold storage; interactive Schnorr-type multisig is bug-prone (nonces) |
| Haveno (Monero DEX) | — | 2-of-3 buyer/seller/arbitrator escrow; the May 2026 RetoSwap loss (~7 000 XMR) came from an application-layer flaw (forged ack hijacking the arbitrator's address at multisig setup), not the cryptography | escrow is the main multisig use case; the setup protocol must authenticate participants and the key set |
| Zcash | PCZT (ZIP 374): roles Creator/Prover/Signer/…; Keystone (Dec 2024) signs Orchard, Zashi proves; Ledger Zondax app Sapling only | FROST (RFC 9591, ZF implementation audited by NCC 2023) with re-randomization (ZIP 312, draft) | rests on EC re-randomization (not post-quantum); PCZT's role split is a good model for the UTP; the 2026 Orchard counterfeiting bug and the Ironwood pool migration show the cost of a post-launch pool change |
| QRL | Ledger app: XMSS height 8 (256 signatures), index in NVM, 45-minute key generation, manual index after restore; QRL 2.0 moves to ML-DSA-87 | — | stateful hash signatures on hardware work, but key-generation time and restore are the UX pain points |
| Ethereum (leanSig/leanVM) | XMSS with target-sum Winternitz over KoalaBear, aggregated in a STARK VM (~1 400 signatures/s) | t-of-n operator signing sketched (leanXMSS §8) | the closest published design to variant T; confirms ~120–190 permutations per signature |
| Aleo | Ledger (2026); the signer authorizes a request, a delegated prover proves | — | EC-based authorization outside the proof |
| Penumbra | — | threshold custody with FROST (`decaf377-frost`), DKG or dealer | EC-based |
| Mina, Namada | Ledger signs; Namada's MASP proof is built on the host from the proof generation key | — | EC-based |
| Neptune Cash (hash-based, Triton VM) | none found | none found | no prior art for hash-only private multisig |

Other ideas considered:
- **TEE delegated proving** (Aleo's Provable): moves trust to Intel/AMD. Not post-quantum in
  attestation. Rejected.
- **A distinguishable "authorized" transaction shape:** cheap, but it splits the anonymity set.
  Rejected by the owner's requirement.
- **Authorization only in the 8→2 shape:** a real cost/privacy trade-off, configuration C3 in
  §3.5.

### 2.6 Comparison

| | (a) offline proving | (b) in-circuit signature (type 1) | (c) split secret | (d) device proves | (c2) re-randomized commitment + PoK |
|---|---|---|---|---|---|
| Key isolation | air-gapped general-purpose computer | secure element / MCU | — | dedicated MPU device | MCU (with a new proof system) |
| On-chain privacy | identical | identical | — | identical | identical if every transaction carries dummies |
| Protocol change | none | circuit, epoch keys, constants | impossible without a signature (§2.3) | none | a second consensus proof system plus D10 |
| Proof-size / time impact | none | all transactions: ~+30 % / ~3.5× (2→2), ~+10 % / ~1.5× (8→2) | — | none | M extra proofs per transaction |
| Effort | 5–7 person-weeks | 8–12 for type 1, ~20–30 with multisig | — | as (a) plus a device image (2–3) | > 20, research risk |
| Hardware | phones, Pi, laptops | any MCU wallet with firmware | — | Linux-class only | MCU |
| Statefulness | none | stateful keys (or stateless at ~4× cost) | — | none | none |

**Recommendation.**
- **Simplest path that changes nothing: (a), together with (d) as a reference signer image.**
  Wallet-only, low risk, ships independently of the circuit work.
- **Path for real hardware devices: (b)**, as the 1-of-1 case of the multisig mechanism of §3,
  shipped in the same pre-testnet circuit.
  - Firmware for a given device is a separate project of about 8–12 person-weeks per device
    family plus vendor review.
  - Keystone's open-source firmware is the most realistic first target, with UR QR and no
    vendor app store.
- The UTP format of (a) is also the multisig proposal and the device request. One artifact
  serves all three flows (PCZT-style roles: Creator → Prover/Signer → Finalizer).

---

## 3. Multisig m-of-n before the testnet

### 3.1 Options

| Option | PQ? | On-chain privacy | Maturity | Verdict |
|---|---|---|---|---|
| **m in-circuit hash-based signatures against a committed key set** | yes (hash only) | key set, m, n and signers all hidden in the ZK witness | building blocks published (XMSS, leanSig); instantiation ours | **recommended** |
| lattice threshold signatures (Threshold Raccoon: 3 rounds, ~13 KiB signatures; Ringtail: 2 rounds; TalonG; threshold ML-DSA by Celi et al.: ≤ 6 parties, "2+4" rounds, 21–1 050 KB per party; Mithril and ATMACA in NIST MPTC previews) | yes (lattice) | needs in-circuit lattice verification, otherwise the key is public | NIST IR 8214C call published 2026-01; still previews; nothing standardized, audited or deployed | not mature; in-circuit cost prohibitive |
| threshold hash-based (MPC of SPHINCS+/XMSS, FHE-based) | yes | — | ~85 minutes per SPHINCS+ signature by generic MPC; FHE schemes research-grade | no |
| shared seed plus a trusted assembler | yes | yes | trivial | not multisig (the assembler keeps `sk`) |

A threshold scheme would only save circuit rows by having one signature instead of m. The
key-set privacy that FROST gives Zcash comes for free in krado: the verification is inside a
zero-knowledge proof.

### 3.2 Recommended design (type 1, policy m-of-n)

**Keys.** Participant `j` derives a signing key from its seed:

```
ss_j = KDF("auth-sign", master, account, policy_id, 32)
pk_j = (root_j, P_j, h_j)         XMSS root (8), public parameter (8), tree height h_j ≤ H_MAX = 20
```

**Policy and owner key.**

```
leaf_j      = H(DS_AUTHKEY, root_j ‖ P_j ‖ [h_j])                  j < n; zero digest for j ≥ n
keyset_root = 3-level Merkle tree over leaf_0 … leaf_7             (N_MAX = 8)
auth_root   = H(DS_AUTH, [m, n] ‖ keyset_root)                     1 ≤ m ≤ n ≤ 8
nk          = H(DS_NK, nsk)            nsk: the shared nullifier secret of the policy
ok          = H(DS_OK, [1] ‖ auth_root ‖ nk)
```

A hardware wallet is m = n = 1. The view root, `out` and `nsk` of a policy are shared viewing
material, so every participant sees the whole wallet, as a Monero multisig wallet does.

**Circuit, per transaction.**
- Inputs:
  - `t_i ∈ {0, 1}`;
  - `X_i = ak_i` or `auth_root`;
  - a type-1 input requires `X_i = A`, the authorization section's root, and `m ≥ 1`.
- At most one policy per transaction. Type-0 inputs can still be mixed in.
- The authorization section has `M_shape` signature slots: 3 in 2→2 and 2 in 8→2 (§3.5). Slot
  `k` is active iff `k < m`. An active slot:
  1. computes `μ = H(DS_SIGMSG, P ‖ ρ_sig ‖ [leaf index] ‖ pack_fixed(txid))` and its encoding
     into 46 base-8 digits with Σ = 200 (leanSig's aborting target-sum encoding);
  2. walks the chains from the signature's 46 values (122 steps) and compresses the 46 ends to
     the one-time public key;
  3. hashes up the XMSS path to `root_j` (`h_j` levels, `H_MAX − h_j` pass-through);
  4. computes `leaf_j` and its 3-level path to `keyset_root` at index `j_k`.
- The indices must be strictly increasing (`j_0 < j_1 < …`, so signers are distinct), with
  `j_k < n`.
- After the slots: `A = H(DS_AUTH, [m, n] ‖ keyset_root)`, with `m ≤ M_shape` and `m ≤ n ≤ 8`.
- A transaction with no type-1 input runs every slot on random dummy data with `m = 0`. No input
  may then be of type 1, because of the `m ≥ 1` rule. The trace looks the same.

**Message.**
- Each signer signs `txid` (SHA3-256 over the whole `Tx`), which it recomputes from the UTP.
- The binding is exact: tags, ciphertexts, fee tier, anchor and nullifiers are all covered.
- No signature can be reused for another transaction.
- Signers check what they sign, as the signer in §2.1 does. They show the recipient address and
  verify that the change goes to the policy's `pd_int`.

### 3.3 Coordination protocol

**Setup.** One round plus a confirmation:
1. Each participant sends `(pk_j, r_j)` to the others over an authenticated channel. `r_j` is
   32 random bytes. Authentication can be out-of-band fingerprint comparison or a signed
   message under the participant's identity.
2. Everyone sorts the `pk_j` canonically and computes `keyset_root`, `auth_root`, and the shared
   secrets `nsk, view, out = KDF("msig-…", r_1 ‖ … ‖ r_n sorted)`.
3. Confirmation round: everyone compares a short checksum of `(m, n, keyset_root, ok)`. They
   must match before the first address is used.
   - This is the step whose absence or mis-authentication hurt Haveno/RetoSwap: the key set must
     never be accepted from a single party unchecked.

Compare Monero: N − M + 1 key-exchange rounds plus 1 verification round.

**Signing.** One round:

| Step | Who | Message | Size |
|---|---|---|---|
| 1 | proposer (any participant; holds FVK-level data) | UTP (§2.1) plus the policy id | 4–15 KB |
| 2 | each of m − 1 co-signers (the proposer is usually a signer) | checks, shows, signs: `(j, leaf index, ρ_sig, 46 chain values, auth path ≤ 20)` | 8 · 4 · (46 + 20) + ~40 ≈ **2.2–2.4 KB** |
| 3 | proposer | proves (§3.5 time), verifies, broadcasts | — |

- There are no nonces, no commitment round and no partial key images. All of Monero's
  2021–2022 multisig vulnerabilities (nonce reuse, Drijvers-style forgery, signing unvalidated
  messages) were properties of interactive Schnorr-type signing and do not exist here.
- Signatures are deterministic per (leaf, message). Each signer enforces its high-water mark
  and the counter rule of §2.2.2.
- Concurrent proposals: the 07 §7.3 counter reservation applies, so a multisig wallet is a
  multi-device wallet. Two proposals that clash on a self counter: the second is refused by the
  signers' counter rule and rebuilt.
- Trust: the proposer sees the co-signers' signatures. A co-signer whose key state is broken can
  therefore be forged by the proposer, but the proposer still needs m − 1 such forgeries.
- Transport: any channel (files, a relay, Tor). Messages are small except the final proof,
  which only the proposer handles.

### 3.4 Comparison with Monero multisig

| | Monero (0.18, after PR #8149) | krado (proposal) |
|---|---|---|
| key exchange | N − M + 1 rounds + 1 verification | 1 round + 1 confirmation |
| signing | export/import multisig info (nonces, partial key images) then sequential `sign_multisig`; "stale data" errors | 1 round, independent signatures in any order |
| bug class | nonce handling, key aggregation (several critical bugs 2021–22; still "experimental") | key-state reuse (mitigated by high-water mark plus counter bound); no nonces |
| on-chain | looks like a normal transaction (ring signature over the aggregated key) | identical to any transaction |
| post-quantum | no (EC) | yes (hash-based) |
| cost | none on chain | every transaction carries the slots (§3.5) |

### 3.5 Bounds and cost

**Per signature slot (est.):**

| | Variant T (target sum, dynamic walk) | Variant S (w=2, fixed) |
|---|---|---|
| message hash | 3 | 3 |
| chain steps | 122 | 136 |
| leaf compression (2 ends per permutation) | 23 | 68 |
| XMSS path (`H_MAX` = 20) | 20 | 20 |
| key-set leaf plus 3-level path | 4 | 4 |
| **permutations** | **≈ 172** | **≈ 231** |
| rows (5 per permutation + digit range rows) | **≈ 865** | **≈ 1 160** |
| extra columns | +12–20 | +2–4 |

The global part, `A = H(DS_AUTH, …)` and the flags, is about 5–10 rows. The cost of n is
logarithmic: N_MAX = 8 costs 3 levels and N_MAX = 16 costs 4 levels (+5 rows per slot). The
real cost driver is **m**, the number of signature slots.

**Shape configurations (Variant T rows; 2→2 base 476, 8→2 base 1 772):**

| Config | 2→2 slots / rows / height | 8→2 slots / rows / height | policies | 2→2 proof | 8→2 proof |
|---|---|---|---|---|---|
| today | 0 / 476 / 512 | 0 / 1 772 / 2 048 | 0 only | 224 KB | 271 KB |
| C2 | 1 / ~1 350 / 2 048 | 2 / ~3 510 / 4 096 | 1-of-1 in both; m = 2 via 8→2 only | ~270 KB | ~300 KB |
| **C1 (recommended)** | **3 / ~3 080 / 4 096** | **2 / ~3 510 / 4 096** | m ≤ 2 in both, m = 3 via 2→2 | **~300 KB** | **~300 KB** |
| C3 | 0 / 476 / 512 | 2 / ~3 510 / 4 096 | all authorized spends via 8→2 only | 224 KB | ~300 KB |
| C4 | 3 / ~3 080 / 4 096 | 3 / ~4 370 / 8 192 | m ≤ 3 in both | ~300 KB | ~320 KB |

With Variant S, C1 still fits:
- 2→2: 476 + 3 × 1 160 ≈ 3 960 rows of 4 096;
- 8→2: 1 772 + 2 × 1 160 ≈ 4 100 rows, which is **over** 4 096 by a few rows. It fits only with
  `H_MAX = 16` (≈ 4 060).

So Variant T is needed for headroom in C1. Variant S is the simpler fallback, with `H_MAX = 16`
or C2.

**Derived costs (est., C1):**
- **Proof size.** From the measured 512 → 2 048 step (+47 KB, including +5 KB of final
  polynomial), about +21–25 KB per doubling of the trace height with FRI folding re-tuned, plus
  about 0.5 KB per added trace column (132 queries × 4 B). That gives about 300 KB for both
  shapes.
  - `WITNESS_MAX` by the D48 rule ≈ 340 KB.
  - `nominal_weight` 2→2 ≈ 2 864 + 85 000 ≈ 88 000 (today 65 943); 8→2 ≈ 91 000 (82 532).
  - Capacity at `Z`: about 45 (2→2, today 60), about 37 (2→2 with a first contact, today 47),
    about 44 (8→2, today 48) transactions per block.
  - Relay bandwidth: about +30 % for 2→2.
- **Proving.** Compute scales with the trace area: 2→2 205 ms × 8 ≈ 1.6 s, 8→2 815 ms × 2 ≈
  1.6 s, plus grinding (0.25–0.7 s). About **1.9 s single-threaded** for both shapes on the
  phone proxy, which is at the 04 §4.1 goal of < 2 s. RAM about 130 / 90 MB (goal < 1 GB).
- **Verification.** About 18–22 ms per proof on the server core (today 15 / 19 ms): a few more
  Merkle levels plus a larger constraint evaluation.
- **Epoch aggregation.** Each transaction proof verified in a leaf has about 3 more Merkle levels
  per opening over 132 queries in 2–3 trees, about +20–25 % of in-circuit hashing per
  transaction proof (est.). If the leaf profile moves from `2^17` to `2^18`, leaf proving
  roughly doubles: about +40 % aggregation cost per transaction, and 08 Q7 must be revisited.
- **Signer side** (Variant T): signing takes 200 chain steps plus about 10–20 encoding retries
  (milliseconds on a phone, an estimated 0.1–1 s on a microcontroller). Key generation is
  2^h · 345 permutations: about 3.6·10^8 for h = 20 (about 1–3 minutes multi-threaded on a PC
  or phone) and about 3.5·10^5 for h = 10 on a device.

**Bound on n.** The owner suggested "up to 3 or 5". The circuit's n costs only logarithmic
Merkle depth, so **N_MAX = 8** (3 levels) costs the same as 5. **m ≤ 3** is the real bound:
- it covers 2-of-2, 2-of-3 (escrow, Haveno-style, personal backup) and 3-of-5 (organisations);
- m = 4 would fit the 2→2 height of 4 096 (476 + 4 × 865 ≈ 3 940) but leaves no headroom;
- the reference wallet can expose n ≤ 5 at first.

### 3.6 Variant choice within (b)

- **Variant T** is the preferred one: fewer rows, headroom, and leanSig's parameters with a
  published analysis (and Lean proofs for leanXMSS's encoding).
- **Variant S** is the fallback if the dynamic chain walk proves too costly to get right. A
  prototype AIR should decide within 1–2 weeks. Measure the rows and run the existing mutation
  and under-constraint tooling (`crates/kd-circuit/scripts/mutate.py`, `layout_mutate.py`).

---

## 4. Shared upgrade: type 1 and m-of-n in one circuit

- They are the same gadget, because type 1 is policy 1-of-1. Separate types 1 and 2 would only
  add code. The type value is never public: outputs commit to `pd` only, and `ok` hides it.
- Recommended: **type 1 = authorized (m-of-n)**, with type 2 retired as reserved.
- Merging them changes the D11 wording ("type 2: m-of-n") but no security property.

---

## 5. Specification changes needed (if approved)

**Decision-log entries** (numbers from D142; D136–D141 are taken, D141 = Q3 closure):

| # | Content |
|---|---|
| **D142** | Authorized owner type: type 1 = m-of-n policy (1 ≤ m ≤ n ≤ 8), `ok = H(DS_OK, [1] ‖ auth_root ‖ nk)`, `nk = H(DS_NK, nsk)`, `auth_root = H(DS_AUTH, [m, n] ‖ keyset_root)`; type 2 retired; amends D11 (types active in v1) |
| **D143** | In-circuit signature scheme: XMSS with target-sum Winternitz (leanSig aborting target sum, v = 46, w = 8, T = 200, 8-element digests, public parameter, tweaks) over the Poseidon2 W24 compression; `H_MAX = 20`, variable `h`; security level per OD4; Variant S as the documented fallback |
| **D144** | Authorization section of the transaction circuit: signature slots per shape (C1: 3 / 2), statement unchanged, trace heights 4 096 / 4 096, re-tuned FRI parameters at ≥ 128 proven bits, `WITNESS_MAX` and `nominal_weight` re-measured (D48 procedure), epoch relations regenerated (amends D48, D49, D58 key hashes) |
| **D145** | Signer state: high-water mark, one signature per never-released self counter, restore floor = highest confirmed self counter + `W_self/2` + margin, one tree per (account, policy) |
| **D146** | Unsigned transaction package (UTP): format, roles, checks the signer MUST make; used by cold signing, hardware devices and multisig proposals (wallet, not consensus) |
| **D147** | Multisig setup (authenticated key exchange, shared viewing secrets, confirmation checksum) and signing protocol (wallet) |
| **D148** | 05 §5.12 clarification: a circuit upgrade that keeps statement, note, nullifier and tree formats may be activated in the same pool (no migration); applies to future upgrades, not needed if D142–D144 ship before the testnet *(optional; owner decision OD9)* |

**Spec sections:**
- 01 §1.2: new domain constants `DS_AUTH`, `DS_AUTHKEY`, `DS_KEYSET`, `DS_SIGMSG`,
  `DS_WCHAIN`, `DS_WLEAF`, `DS_XNODE` and the compression-mode tweakable hash; usage table rows.
- 02 §2.2: the `ok` formula with the type; `nsk`. §2.3: viewing keys of authorized accounts
  (the FVK carries `nsk`). New §2.7: authorization keys and policies, multisig addresses.
- 03 §3.5: no format change. Note that `txid` is the signed message.
- 04 §4.1: proof sizes, parameters, prove/verify goals. §4.2: witness and constraints of the
  authorization section, input-type mux. §4.4: assurance for the new section. §4.5.2–4.5.5:
  leaf relations and pinned keys.
- 05 §5.1: `WITNESS_MAX`. §5.8: `nominal_weight` table. §5.12: as D148.
- 07: new §7.10 cold signing (UTP), §7.11 hardware devices, §7.12 multisig, §7.13 signer state.
  §7.3: signed counters are never released.
- 08 §8.1: adversaries "malicious host" and "malicious co-signer". §8.2: a signature
  unforgeability row with its security level. §8.4: multisig leakage (none on chain; co-signers
  see everything). §8.6: new Q for the signature instantiation review.

---

## 6. Effort (est., person-weeks)

| Work item | (a) cold signing | (b) + multisig |
|---|---|---|
| spec and decision log | 0.5 | 1.5–2 |
| Python reference checkers for the new hashes, signature and vectors | — | 1.5–2 |
| signature library (key generation, signing, verification, state, vectors) | — | 3–4 |
| AIR authorization section (Variant T), witness, tests, mutation/under-constraint | — | 5–7 |
| FRI re-tuning, `WITNESS_MAX` and weight re-measurement | — | 1 |
| epoch relations regeneration, profile check, aggregation re-benchmark | — | 1–2 |
| wallet library: UTP, sign/finalize, authorized accounts, multisig setup/signing | 2–3 | 4–6 |
| C ABI, CLI, RPC | 1–2 | 1–2 |
| GUI (offline wizard, UR; multisig wizard and proposals) | 2 | 2–3 |
| **total** | **5–7** | **~20–30** (shares the UTP work with (a)) |
| device firmware (per family, outside this repository) | — | 8–12 + vendor review |

---

## 7. Sequencing: everything in one circuit before the testnet?

**Yes, recommended.** One transaction circuit version (`system_id = 1`) with type 0 and type 1
(m-of-n) is regenerated before the testnet. This means:
- no pool migration later;
- no dual epoch relations;
- no anonymity split between old and new circuits;
- testnet users exercise multisig from day one.

**Risks:**
1. **Schedule.** About 20–30 person-weeks on the critical path before the testnet, unless the
   testnet starts with (a) and the new circuit arrives in a planned testnet reset, which is
   cheap on a testnet.
2. **Cost for everyone.** About +30 % 2→2 witness, about −25 % 2→2 capacity, proving at the
   2-second phone goal (§3.5). These are estimates; measure before committing (§8.3).
3. **AIR complexity.** The section adds about 3 000 rows of new logic to a consensus-critical
   circuit (under-constraint risk; 08 §8.5 items 1 and 10). The 04 §4.4 assurance requirements
   apply in full.
4. **New cryptographic instantiation.** leanSig's encoding on our Poseidon2 W24 needs
   independent review, like the D44 review.
5. **Stateful keys.** UX and restore risk; the rules of D145 must be right in every wallet and
   device.
6. **Epoch circuits.** If the leaf profile grows, aggregation cost and the proving incentive
   (08 Q7) change.
7. **No device ecosystem yet.** The protocol readiness of (b) gives no hardware support until
   firmware exists. (a) and (d) cover cold storage in the meantime.
8. **Q3 (simulation-extractability)** also covers authorization: a proof transplanted to another
   `txid` would need a signature on it, so signatures are bound by the statement as well.

---

## 8. Open technical items

### 8.1 Exact constraint layout
The row counts in §3.5 assume a dedicated authorization segment at 5 rows per permutation. The
dynamic walk needs a register design (chain index, position, digit accumulator, pending end,
slot flag, key-set path bits) that fits the 73 + extra columns. A prototype settles this.

### 8.2 Security-level variants
For about 192-bit classical / 96-bit quantum, use ~1.5× the chains (and target sum). That is
about 250 permutations per slot (≈ 1 260 rows). C1's 2→2 would then need 8 192 rows for 3 slots
(476 + 3 × 1 260 = 4 256), or m ≤ 2 at 4 096 rows.

### 8.3 How to measure the estimates
- **Proof size and proving time versus height.** Pad the existing AIR with no-op permutation
  rows to 2 048 / 4 096 / 8 192 rows. Proof size depends only on height, width and FRI
  parameters (`docs/benchmarks/circuit.md`). Add the extra columns as zero columns, then run:
  - `RAYON_NUM_THREADS=1 cargo run --release -p kd-circuit --example circuit -- bench --n-in 2`
    with `--final-poly` / `--arity` sweeps;
  - `scripts/size_sweep.py`.
- **Phone/Pi proving.** Cross-compile the same example for `aarch64-unknown-linux-gnu` with
  `-C target-cpu=cortex-a72` (Pi 4) or `cortex-a76` (Pi 5), and run `bench` single-threaded on
  the device.
- **Poseidon2 W24 on microcontrollers.** No published numbers exist. Build `kd-crypto`'s
  Poseidon2 for `thumbv8m.main-none-eabihf` (STM32U5) and `thumbv7em` and time 10 000
  permutations with the cycle counter.
- **Epoch leaf profile.** Generate the new transaction proofs, build `L2`/`L8` with the P0
  procedure (`docs/design/state-proofs.md` §13), and read the minimal table heights.

---

## 9. Sources

- leanSig / generalized XMSS: ePrint 2025/055 (https://eprint.iacr.org/2025/055); ePrint 2025/889, *At the Top of the Hypercube* (https://eprint.iacr.org/2025/889); ePrint 2025/1332 (https://eprint.iacr.org/2025/1332); aborting encoding ePrint 2026/016; https://github.com/leanEthereum/leanSig (`instantiations_aborting.rs`: dimension 46, base 8, target 200); https://github.com/b-wagn/hash-sig; leanVM XMSS notes (https://github.com/leanEthereum/leanVM, `crates/xmss/xmss.md`, leanXMSS.pdf: 186 Keccak-f per verification, ~1 400 aggregated signatures/s).
- SLH-DSA verification hash counts (2 214 for 128s): https://eprint.iacr.org/2024/018.pdf
- QRL Ledger XMSS: https://github.com/LedgerHQ/app-qrl ; https://docs.theqrl.org/use/wallet/ledger/new ; https://docs.theqrl.org/wallet/ledger-nano-s ; https://theqrl.org/roadmap
- Blockstream, hash-based signatures on hardware wallets (2026): https://blog.blockstream.com/hardware-wallets-post-quantum-signatures/
- Monero: https://getmonero.org/2021/12/06/vulnerability-multisig.html ; https://github.com/monero-project/monero/pull/8149 ; https://getmonero.org/2022/07/19/monero-0.18.0.0-released.html ; `multisig_account.cpp` (kex rounds) ; https://docs.getmonero.org/multisignature/ ; https://docs.getmonero.org/cold-storage/offline-transaction-signing/ ; Feather offline signing https://docs.featherwallet.org/guides/offline-tx-signing ; Ledger LSB-007 https://donjon.ledger.com/lsb/007/ ; Trezor https://trezor.io/learn/a/monero-xmr-on-trezor-model-t , ia.cr/2020/281
- Haveno: https://boldsuck.codeberg.page/haveno-docs/the-project/trade-protocol/ ; RetoSwap incident: https://halborn.com/blog/post/explained-the-retoswap-hack-may-2026
- Zcash: FROST RFC 9591 https://www.rfc-editor.org/rfc/rfc9591.html ; ZIP 312 https://zips.z.cash/zip-0312 ; NCC audit https://www.nccgroup.com/research/public-report-zcash-frost-security-assessment/ ; PCZT ZIP 374 https://zips.z.cash/zip-0374 ; Keystone + Zashi https://forum.zcashcommunity.com/t/its-here-zashi-keystone-hardware-wallet-integration-for-shielded-zec/49784 ; Zondax Ledger https://zondax.ch/blog/unlocking-privacy-the-new-zcash-shielded-app-for-ledger ; Ironwood pool https://www.theblock.co/news/ecosystems/2026-07-28-zcash-ironwood-upgrade-launching-new-shielded-pool-after-orchard-vulnerability-409934
- Aleo https://aleo.org/post/aleo-ledger-integration ; Mina https://docs.minaprotocol.com/using-mina/ledger-hardware-wallet ; Penumbra https://guide.penumbra.zone/pcli/wallet/threshold.html ; Namada https://docs.zondax.ch/ledger-apps/namada/APDUSPEC
- PQ threshold: NIST IR 8214C https://csrc.nist.gov/pubs/ir/8214/c/final ; MPTC console https://csrc.nist.gov/Projects/threshold-cryptography/console ; Threshold Raccoon https://eprint.iacr.org/2024/184 ; Ringtail https://eprint.iacr.org/2024/1113 ; TalonG https://eprint.iacr.org/2026/303 ; threshold ML-DSA https://eprint.iacr.org/2026/013 ; threshold Falcon https://eprint.iacr.org/2026/1300 ; MPC SPHINCS+ cost survey https://arxiv.org/pdf/2311.05514 ; FHE threshold XMSS/SPHINCS+ https://eprint.iacr.org/2026/2360
- Hardware: Ledger architecture https://developers.ledger.com/docs/device-app/explanation/ledger-os/hardware-architecture ; ST33K1M5 https://www.st.com/resource/en/data_brief/st33k1m5m.pdf ; Trezor https://docs.trezor.io/trezor-firmware/core/embed-arch/embed-arch.html ; STM32U585 https://www.st.com/en/microcontrollers-microprocessors/stm32u585ai.html ; Keystone 3 https://github.com/KeystoneHQ/keystone3-firmware ; Passport Prime audit https://foundation.xyz/wp-content/uploads/2025/10/Passport-Prime-Security-Audit-2025.pdf ; BitBox02 https://bitbox.swiss/bitbox02/features/ ; Coldcard Mk4 https://coldcard.com/docs/coldcard-mk4/
- Raspberry Pi: product guide https://pip-assets.raspberrypi.com/categories/1358-product-guides/documents/RP-009951-MM-1-Raspberry%20Pi%20SBC%20product%20guide.pdf ; Geekbench 6 https://www.raspberrypi.com/news/benchmarking-raspberry-pi-5/ , Xeon E5-2695 v4 https://browser.geekbench.com/v6/cpu/baseline/5101002
- Animated QR: Keystone SDK https://developers.keyst.one/docs/integration-tutorial-advanced/bitcoin ; BBQr https://github.com/coinkite/BBQr/blob/master/BBQr.md

---

## 10. Owner decisions

| # | Question | Options | Recommendation |
|---|---|---|---|
| **OD1** | Cold storage now | (a) offline proving with the UTP, wallet-only / none before the testnet | **(a) now**, plus a reference offline signer image (d) for Pi/phone |
| **OD2** | Real hardware path | (b) in-circuit hash-based signature / only (a)+(d), no MCU devices ever / (c2) external proof (rejected) | **(b)**, as the 1-of-1 case of multisig, in the same circuit |
| **OD3** | Where the signature slots go (§3.5) | **C1** 2→2: 3, 8→2: 2 (both 4 096 rows) / C2 2→2: 1, 8→2: 2 (lighter 2→2; m = 2 only via 8→2, no m = 3) / C3 only 8→2 (2→2 unchanged; authorized spends hide among 8→2 only) / C4 3 + 3 (8→2 at 8 192) | **C1**: full indistinguishability, both shapes at one height. C2 if 2→2 weight matters more than 3-of-n in one transaction |
| **OD4** | Signature security level | ~128-bit classical / ~64 quantum (leanSig, NIST cat. 1, ~172 permutations per slot) / ~192 / ~96 (~250 per slot; forces m ≤ 2 in 2→2 at 4 096 rows or 8 192 rows) | **128 / 64**: matches the STARK's own quantum soundness and every deployed hash-based scheme; forging needs a malicious prover who saw signatures |
| **OD5** | Stateful versus stateless keys | stateful XMSS with the safeguards of §2.2.2 / stateless SPHINCS-like (~3–4× rows: 8 192–16 384 heights) | **stateful** with high-water mark, never-released signed counters and the restore floor |
| **OD6** | Merge types 1 and 2 | one authorized type (m-of-n, 1-of-1 = hardware) / separate types 1 and 2 | **merge** (type 1; type 2 reserved) |
| **OD7** | Bounds | m ≤ 3, n ≤ 8 / m ≤ 2, n ≤ 3 / m ≤ 3, n ≤ 16 (+1 level) | **m ≤ 3, n ≤ 8** (the wallet may expose n ≤ 5 first) |
| **OD8** | Signature variant inside the AIR | T (target sum, dynamic walk) / S (w=2, fixed) | **T**, decided after a 1–2-week AIR prototype; S as fallback with `H_MAX = 16` |
| **OD9** | Timing | all in one circuit before the testnet / testnet with (a) only, auth circuit in a planned testnet reset / after mainnet (new pool or a D148 same-pool switch) | **before the testnet** (or at a planned early testnet reset); never after mainnet |
| **OD10** | Device firmware | our own Keystone-class firmware app / wait for vendors / reference Pi/phone signer only | reference Pi/phone signer first; Keystone-class open firmware as the first MCU target once D142–D147 are frozen |

---

## 11. Prototype measurements: one hardware-wallet signature slot

Status: **measured prototype**, 2026-11-13, branch `hw-slot-proto` (not merged; consensus on
`main` unchanged). The owner decided on 2026-11-12: owner type 1 with **one** in-circuit
hash-based signature slot in every transaction (dummy data for ordinary spends), no multisig
for now, the PC sees the transaction and proves, the device only signs. Prototype first,
measure, then decide. This section replaces the **(est.)** numbers of §3.5 for that one-slot
design. Raw logs: `docs/benchmarks/hw-slot-raw/` (`bench.log`, `sweep.log`); reproduce with
`crates/kd-circuit/scripts/hw_slot_bench.sh sweep|bench`.

### 11.1 What was built

Everything is behind the cargo feature `hw-slot` of `kd-circuit`. Without it the AIR, the trace
and the proofs are exactly those of v1 (the v1 tests, transcript pins and coverage census pass).

| Piece | Where | Content |
|---|---|---|
| scheme and native signer | `src/hwsig.rs` | key generation, signing with a high-water mark, verification, dummy signature |
| slot layout | `src/layout.rs` (`slot`) | 1 251 rows at the start of the trace, 38 new periodic selectors, 8 new columns |
| constraints | `src/air.rs` (`eval_slot`, group `Slot`) | +262 constraints, maximal degree still 4 |
| witness and trace | `src/trace.rs` (`SlotW`, `slot_trace`), `src/witness.rs` | ordinary spends get a dummy one-time signature on their own `txid` |
| tests | `src/tests/hwslot.rs` | a signer's signature verifies in the AIR and in a real STARK proof; forgeries fail |
| benchmark | `examples/circuit.rs` (`sigbench`), `scripts/hw_slot_bench.sh` | v1 and slot in the same run |

**Scheme: Variant S (§3.5), not T.** For one slot the two variants give the **same trace
heights** (below), and the proof cost depends on the height and the width, not on the row count
inside the height. T saves about 380 rows that no shape can use, and needs a dynamic chain walk
with more register columns. So T would cost *more* for one slot, and its under-constraint risk
is higher. T matters only for several slots (§3.5, C1).

All hashes are single permutations of `π` (Poseidon2 W24) in compression mode with 8-element
(248-bit) outputs. The domain values 40–45 are prototype values.

```text
chain step   F(k, x)       = π([DS_WCHAIN, k, x, 0^14])[0..8]                         k = chain index
leaf         acc_0 = [DS_WLEAF, 0^7];  acc_{t+1} = π(acc_t ‖ e_2t ‖ e_2t+1)[0..8] + acc_t;  leaf = acc_76
tree node    N(l, a, b)    = π([DS_XNODE, l, a, b, 0^6])[0..8]
auth root    A             = π([DS_AUTH, h, root, 0^14])[0..8]
digest       μ             = π([DS_SIGMSG, q, ρ (4), txid (11), 0^7])[0..6]
owner key    ok            = H(DS_OK, [1] ‖ A ‖ nk),  nk = H(DS_NK, nsk)
```

- **Encoding.** Each digest element is `μ_e = q_e·2^24 + r_e` with `q_e ≤ 126`; `q_e = 127` is
  rejected and the signer draws another `ρ` (probability `6·2^-31`). The 144 message bits are
  the bits of `r_0 … r_5`. Eight checksum bits encode the number of zero message bits. That is
  152 chains with `w = 2`: chain `k` is revealed at position `β_k`, and the verifier hashes once
  if `β_k = 0`.
- **Security.** It is Winternitz with a checksum: a forgery from one signature needs a digest
  that dominates the signed one bit by bit, i.e. a second preimage of the 144-bit randomized
  digest. That is about 2^144 classical and 2^72 with Grover, at least NIST category 1 like
  leanSig. The digest includes the leaf index `q`, so the 2^20 leaves of a key are separate
  targets. The chains need no public parameter: 248-bit outputs leave about 2^200 against
  multi-target attacks over all keys and leaves.
- **Tree.** XMSS of height `h ≤ H_MAX = 20`, one schedule for every height: levels `l ≥ h` pass
  the node through, with bit 0 and monotone pass flags. `h` is bound by `A`, and `q < 2^h` is
  enforced.
- **Message.** The signed message is the statement's `txid` (11 public elements), so the slot
  binds the signature to the whole transaction.
- **Owner key.** The type flag is the first absorbed element of `OK1`: boolean, with
  `X = ak + t·(A − ak)`. A type-1 input proves `nk` from `nsk` as today, and its `ok` absorbs
  the slot's `A`. Every input can be type 1 under the one key, and type-0 inputs can be mixed in.
- **Dummy signature.** A transaction without a type-1 input runs the slot on a one-time key
  (`h = 0`) derived from its `txid`. That costs about 380 permutations, 1.4 ms of witness
  conversion. The slot is private witness, so the dummy is hidden like the rest. No note uses
  its `A`.

**Layout** (rows of the slot, before the input segments):

| rows | content |
|---|---|
| 0–4 | message digest |
| 5 | bit row: 7 bits of each `q_e` and the inverse of `q_e − 127` |
| 6–1 145 | 76 × (chain step `2t`, chain step `2t+1`, compression `t`) |
| 1 146–1 245 | 20 XMSS levels |
| 1 246–1 250 | auth root `A`, written into the new `AR` register |

- **Registers.** The slot reuses `R`, `V` and `AR`. These are leaf accumulator, pending chain
  end, digest remainders, leaf index, bit remainder, checksum and β, and in the path the
  pass-through node and the flags.
- **`AR` (8 new columns).** It holds `A` as a constant from the end of the slot to the last row,
  so that every input segment can read it. The one link from the slot to the inputs costs 8
  columns. That is why the slot comes first: inside it, `AR` is free for slot registers.
- **Width and selectors.** The trace is 81 columns (73 today). There are 83 / 89 periodic
  selectors (45 / 51 today).
- **Constraint count.** The AIR has 961 / 1 009 constraints (699 / 747 today).

**Tests** (`cargo test -p kd-circuit --features hw-slot`: 20 pass; clippy `-D warnings` clean
with the feature):
- `signer_signature_verifies_in_the_air`: a height-4 key signs other transactions with leaves
  0–2, then this transaction's `txid` with leaf 3 (2→2) and leaf 4 (8→2).
  - The input's leaf equals the native note commitment under the type-1 `ok`.
  - The trace satisfies every constraint.
  - A real STARK proof (2→2) verifies.
- `dummy_slot_is_a_valid_one_time_signature`: the dummy verifies natively against the AIR's `A`.
- `forgeries_are_rejected`: each of the following violates a constraint:
  - another `txid`;
  - another key on the same `txid`;
  - a changed chain value, `ρ`, path node or leaf index;
  - a wrong `h`;
  - `q ≥ 2^h`;
  - the type flag cleared;
  - one flipped `β` (revealing a chain end without its step);
  - a jump of `AR`.
- `hwsig::tests`: key exhaustion and the high-water mark, the checksum and the rejected
  `q_e = 127`.
- **Not done:** the v1 coverage census, mutation runs and free-cell census (`tests::coverage`,
  `mutate.py`, `layout_mutate.py`) are written for the v1 layout and are disabled with the
  feature. The full implementation must extend them (§11.6).

### 11.2 Results

Build server Xeon E5-2695 v4 (36 vCPU, shared with the devnet, load 4–9), `-C target-cpu=native`,
v1 and slot binaries built and run back to back by `hw_slot_bench.sh` (`bench.log`). Medians
over 20 proofs; sizes over 200 proofs (seed 99); verify over 100. "1 thread" includes the 2^20
query grinding, a geometric random variable (0.3–0.7 s on average, independent of the
circuit), so the compute-only row is the stable comparison. Peak RSS is the process's VmHWM.

| | **2→2 v1** | **2→2 + slot** | **8→2 v1** | **8→2 + slot** |
|---|---|---|---|---|
| used rows / height `N` | 476 / 512 | 1 727 / **2 048** | 1 772 / 2 048 | 3 023 / **4 096** |
| columns / periodic / constraints | 73 / 45 / 699 | 81 / 83 / 961 | 73 / 51 / 747 | 81 / 89 / 1 009 |
| FRI final polynomial (best size, swept 2^7–2^11) | 2^8 | 2^9 | 2^9 | 2^10 |
| proven soundness (project calculator) | 128.53 | 128.56 | 128.56 | 128.56 |
| **proof size, mean / max of 200** | 224 215 / 229 207 | **275 481 / 280 391** (+23 %) | 271 017 / 275 559 | **304 456 / 308 679** (+12 %) |
| **prove, 1 thread** (phone proxy) | 0.80 s | **1.22 s** | 1.12 s | **2.13 s** |
| prove, 1 thread, compute only | 0.205 s | 0.915 s (×4.5) | 0.806 s | 1.760 s (×2.2) |
| prove, 16 threads | 85 ms | 247 ms | 267 ms | 426 ms |
| prove, 16 threads, compute only | 62 ms | 197 ms | 169 ms | 397 ms |
| **peak RAM**, 1 / 16 threads | 16.2 / 17.8 MB | **49.4 / 51.6 MB** | 46.2 / 46.9 MB | **89.0 / 90.1 MB** |
| **verify**, 1 core | 14.2 ms | **19.7 ms** | 18.9 ms | **24.9 ms** |
| trace generation + constraint pre-check | 0.6 + 4.6 ms | 2.6 + 24.9 ms | 2.8 + 22.5 ms | 4.7 + 51.4 ms |

The v1 numbers match `docs/benchmarks/circuit.md` (224 104 / 270 996 bytes over 1 000 proofs;
compute 205 / 815 ms).

**Where the cost comes from.**
- **Height.** It is the dominant term: the 2→2 trace grows ×4 (512 → 2 048) and the 8→2 trace
  ×2.
- **Width.** The 8 `AR` columns add about 11 % on top of that: the slot 2→2 is 13 % slower than
  today's 8→2 at the same height.
- **Proof size.** It follows the height (Merkle depth, FRI) and the width (+8 opened values per
  query, ≈ +4 KB). The constraint count only touches the out-of-domain values.
- **Soundness.** The bottleneck stays the query phase: 132 queries, 20-bit grinding, 128.56
  proven bits. No parameter other than the final polynomial changes.

### 11.3 Layout options and tricks

- **Padding rows.** The slot does not fit in rows that are wasted today. 2→2 has 36 padding
  rows and 8→2 has 276; the slot needs 1 251 (Variant T: about 870). No hash-based signature at
  ~128 bits fits in 276 rows (≥ ~100 permutations = 500 rows). So the slot always costs one
  doubling of 8→2, and two doublings of 2→2.
- **Variant T.** It changes nothing for one slot: 476 + 870 → 2 048 and 1 772 + 870 → 4 096,
  the same heights, with more columns. It only becomes interesting for 2–3 slots.
- **Wider rows** (two permutations per row group): same trace area and larger proofs, because
  the opened values per query grow with the width. Not useful.
- **Slot placement.** The slot comes first, so its `AR` columns double as slot registers. Placed
  after the outputs, `AR` would have to be constant through the slot, and the slot would need
  about 6 more columns.
- **Which shapes carry the slot** is the real lever:

| configuration | 2→2 | 8→2 | authorized (hardware) spends | anonymity set |
|---|---|---|---|---|
| **A: slot in both shapes** | 2 048 rows, 275 KB, 1.2 s | 4 096 rows, 304 KB, 2.1 s | any shape: up to 8 notes per spend, consolidation as today | every transaction |
| **B: slot in 2→2 only** | 2 048 rows, 275 KB, 1.2 s | unchanged: 2 048, 271 KB, 1.1 s | at most 2 notes per spend; consolidation 2 at a time (7× more transactions for 8 notes) | every 2→2 transaction (the common shape) |
| C: slot in 8→2 only | unchanged: 512, 224 KB, 0.8 s | 4 096 rows, 304 KB, 2.1 s | always 8→2 with dummies; every hardware spend pays 304 KB | only 8→2 transactions (the rare shape): weak |

In configuration B both shapes have the same height (2 048 rows), so the per-transaction cost
is uniform.

### 11.4 `WITNESS_MAX`, weight and capacity

D48 procedure applied to the 200-proof maxima. D48 itself uses 1 000 proofs, so the final
values may move up by a few hundred bytes. The procedure is: max + 5 bytes framing, rounded up
to 4 KiB, + 10 %.

| | 2→2 v1 | 2→2 + slot | 8→2 v1 | 8→2 + slot |
|---|---|---|---|---|
| `WITNESS_MAX` | 252 314 | **310 887** (+23 %) | 306 381 | **342 426** (+12 %) |
| `nominal_weight` (channels; 179 / 371 B) | 65 943 | 80 586 | 82 532 | 91 543 |
| transactions per block at `Z` | 60 | **49** | 48 | **43** |
| 2→2 with a first contact (1 299 B) | 47 | **40** | | |

- **Relay bandwidth** for the same transaction count: about +23 % (2→2) and +12 % (8→2).
- **Fees.** A transaction pays per nominal weight, so the fee per 2→2 transaction rises by
  about 22 % at the same `F_min`.

### 11.5 Epoch aggregation (estimate)

The leaf relations `L2` and `L8` verify transaction proofs in-circuit. Not measured: that needs
the 29 relations regenerated for the new AIR. Estimated from the vendored recursion:

- **Periodic selectors.** These are the main term.
  - The recursive verifier evaluates each periodic column by Horner over `N` constant
    coefficients (`recursion/src/verifier/periodic.rs`): about one extension `mul_add` per
    column and row.
  - Per transaction proof: 2→2 goes from 45 × 511 ≈ 23 k to 83 × 2 047 ≈ 170 k ALU operations;
    8→2 from 51 × 2 047 ≈ 104 k to 89 × 4 095 ≈ 364 k.
  - `L2` (two 2→2) grows from 388 k to about 680 k ALU rows and `L8` from 431 k to about
    690 k. **Both pass the leaf profile's 2^19 ALU capacity**, so the leaf profile becomes
    2^20.
- **Hashing.** Each query opens 2 (2→2) or 1 (8→2) more Merkle levels in both trees, plus one
  more leaf-hash permutation for the 8 extra columns: about +0.5–0.8 k Poseidon2 rows per proof.
  That fits the 2^15 Poseidon table (`L2` today at 56 %).
- **Consequences.**
  - The leaf proving time roughly doubles, which is about **+20–35 % aggregation work per
    transaction**: leaves are about a third of the node time.
  - `U_LEAF = 2` (04 §4.5) must be re-measured.
  - The epoch keys, `VK_C` and the D89 root list change, as for any circuit change.
- **Mitigation.** Restructure the slot selectors so that the epoch leaves can probably stay at
  2^19; this is still to be measured. The options are:
  - Period-16 pair patterns times one region column: the slot constraints have degree ≤ 3
    before gating, so one more factor keeps degree 4, except for the path placement.
  - A sparse periodic-column gadget in the recursion patch.

  The doubling of the existing selectors with `N` remains: about +73 k (2→2) and +113 k (8→2)
  per proof.

### 11.6 Native signer

`hwsig::SigningKey` keeps the whole tree in memory; a device would use a BDS-style traversal
instead. It advances the high-water mark before it releases a signature, and refuses once the
key is exhausted. Measured on one Xeon core (`sigbench`):

| tree height `h` | key generation | sign | verify | signature (device → host) |
|---|---|---|---|---|
| 4 | 25 ms | 0.9 ms | 0.6 ms | 5 016 B |
| 10 | 0.88 s | 0.46 ms | 0.35 ms | 5 208 B |
| 16 | 51 s | 0.47 ms | 0.36 ms | 5 400 B |
| 20 (extrapolated) | ≈ 14 min on 1 core, ≈ 1 min on 16 (leaves are independent) | ≈ 0.5 ms | ≈ 0.4 ms | 5 528 B |

- **Per-leaf work.** A leaf costs 380 permutations (152 secret starts, 152 chain steps, 76
  compressions). A signature costs about 230.
- **Microcontroller (est.).** At the study's estimated ~160 µs per permutation:
  - an `h = 10` key takes about 1 minute to generate;
  - a signature takes about 40 ms plus the path update.
- **Signature size.** The signature (~5.2 KB) is larger than Variant T's (~2.3 KB). It travels
  only from the device to the host and never reaches the chain.

### 11.7 Recommendation

**One slot is affordable. Ship configuration A, the slot in both shapes, in the pre-testnet
circuit.** What every user pays:

- **2→2**, the common transaction:
  - proof 224 → 275 KB (+23 %), capacity 60 → 49 per block (−18 %);
  - single-thread proving 0.8 → 1.2 s, inside the 04 §4.1 goal of < 2 s;
  - RAM 16 → 50 MB;
  - verification 14 → 20 ms (the original 04 §4.1 goal of < 15 ms is met today by 2→2, missed with the slot; D198 later set the goal to < 60 ms).
- **8→2:**
  - proof 271 → 304 KB (+12 %), capacity 48 → 43;
  - proving 1.1 → 2.1 s, RAM 46 → 89 MB;
  - verification 19 → 25 ms.
- **Epoch aggregation:** about +20–35 % per transaction (est.) unless the selectors are
  restructured.

A is preferred over B because hardware-wallet users keep full wallet functionality:
- 8-input spends;
- consolidation of many small notes, which matters for mining payouts to a hardware address;
- the whole chain as their anonymity set.

The extra cost of A over B falls only on the less frequent 8→2 transactions. **B is the
fallback** if 8→2 proving above 2 s on phones, or the 8→2 weight, matters more than hardware
consolidation. B keeps 8→2 exactly as today. C is not recommended.

### 11.8 What the full implementation takes

Proposed decision-log entries (recorded as **D151–D157** in `spec/README.md`; D143–D150 were taken
meanwhile). They replace D142–D148 of §5 for the one-slot design:

| # | Content |
|---|---|
| **D151** | Owner type 1 (authorized, 1-of-1): `ok = H(DS_OK, [1] ‖ A ‖ nk)`, `nk = H(DS_NK, nsk)`; the FVK of a type-1 account carries `nk`; type 2 stays reserved (multisig later); amends D11 and 02 §2.2 |
| **D152** | The signature: XMSS over Winternitz `w = 2`, 144-bit randomized digest with leaf index, 8-bit checksum, 152 chains, `H_MAX = 20` with pass-through, compression-mode `π` with 248-bit outputs, the domain constants, `q_e ≤ 126` encoding with resampling; security level about 2^144 / 2^72 (OD4) |
| **D153** | The signature slot of the transaction AIR: one slot in both shapes (configuration A, OD3′), slot first, the `AR` register, the type-flag mux in `OK1`, dummy one-time signatures for transactions without type-1 inputs; heights 2 048 / 4 096, FRI final polynomial 2^9 / 2^10, 132 queries, 20-bit grinding (128.56 proven bits); amends D44/D49 (parameters) |
| **D154** | `WITNESS_MAX` re-measured on 1 000 proofs (prototype: 310 887 / 342 426 bytes) and the resulting `nominal_weight`; amends D48 |
| **D155** | Epoch relations regenerated for the new transaction AIR; leaf profile (2^19 or 2^20 ALU, after the selector restructuring) and `U_LEAF` re-measured; amends D58/D89 key hashes and 04 §4.5 |
| **D156** | Signer state: high-water mark, one signature per never-released self counter, restore floor (§2.2.2), one tree per account (wallet, not consensus) |
| **D157** | Device protocol: the unsigned transaction package of §2.1 as the device request, what the device must check and display, and the signature response (wallet) |

Work items:
- **Consensus.**
  - Spec text in 01, 02, 04, 05, 07 and 08, plus the reference checkers and vectors for the
    new hashes.
  - Production AIR: the selector restructuring of §11.5, then the full coverage census,
    mutation and free-cell analysis for the new section, and an independent review of the
    instantiation.
  - FRI parameters and `WITNESS_MAX` on 1 000 proofs, epoch relation regeneration and
    re-benchmark.
- **Wallet.**
  - Type-1 accounts (`nsk`, FVK with `A`) and the UTP from §2.1.
  - The signer library with state, the device protocol, the CLI/RPC/GUI flow.
- **Device.**
  - A reference firmware app, separate from the protocol.
- **Effort.** About 8–12 person-weeks for consensus and wallet (§6, without multisig), plus
  device firmware. The prototype covers the AIR design and the measurements: the AIR line of §6
  drops from 5–7 to about 3–4 weeks of hardening.

### 11.9 Open questions for the owner

| # | Question | Options | Recommendation |
|---|---|---|---|
| **OD3′** | Which shapes carry the one slot | A both / B 2→2 only / C 8→2 only | **A**; B if 8→2 cost matters more than hardware consolidation |
| **OD4′** | Security level of the signature | Variant S at 144-bit digest (≈ 2^72 quantum) / 128-bit digest (8 × 16 bits, 136 chains, ≈ 2^64, NIST cat. 1, about 10 % fewer slot rows, same heights) | **144-bit**: the heights do not change, so the margin is free |
| **OD5′** | Maximal tree height | `H_MAX = 20` (1 M signatures, 100 slot rows) / 16 (65 k, 80 rows) | **20**: the heights do not change |
| **OD8′** | Signature variant | S (w = 2, fixed schedule) / T (target sum) | **S** for one slot (same heights, fewer columns, simpler review); revisit T only with multisig |
| **OD11** | Epoch-leaf cost | accept a 2^20 leaf profile (+20–35 % aggregation, est.) / spend about 1 week restructuring the selectors first | **restructure first**, then measure the leaf profile |
| **OD12** | Dummy signatures | derived from `txid` (prototype; deterministic, hidden by zero knowledge) / from the prover's RNG | **RNG** in the production prover, so that no one can recompute a dummy `A` |

---

## 12. Implementation: selector rework and the production slot (D151–D157)

*Record: the slot described here was removed by D390; the block layout and the factored selectors stay in the transaction AIR (spec 04 §4.3).*

Branch `hw-slot`. The slot of §11 became the consensus circuit (no feature flag); this section
records what changed against the prototype and the measurements.

### 12.1 Why the selectors had to change

The epoch leaves verify transaction proofs in-circuit, and the recursive verifier evaluates every
periodic column by a Horner scheme over its period (`recursion/src/verifier/periodic.rs`), so a
period-`N` column costs about `N` ALU operations per verified proof. Measured with
`kd-epoch/tests/leaf_counts.rs` (`cargo test --release -p kd-epoch --test leaf_counts --
--ignored --nocapture`; capacity of the leaf profile: 524 288 ALU operations):

| | periodic columns | Σ periods per proof | `L2` ALU | `L8` ALU | `L2` / `L8` constants |
|---|---|---|---|---|---|
| v1 (main) | 45 / 51 | 23 k / 104 k | 363 285 (69 %) | 418 287 (80 %) | 16 296 / 63 954 |
| prototype slot (§11) | 83 / 89 | 170 k / 364 k | 686 603 (**131 %**) | 682 280 (**130 %**) | 112 915 / 230 762 (over 2^17) |
| **reworked slot** | 115 / 121 | **32 096 / 77 152** | **475 899 (91 %)** | **463 438 (88 %)** | 25 258 / 65 195 |

The model `ALU ≈ Σ periods + rest` matches the measurements within 1 %: the prototype's 2→2 adds
2 × 147 k and its 8→2 260 k of Horner work. With the rework both leaves stay in the existing
profile `[17, 11, 17, 15, 11]` (no 2^18-row ALU table, no change of the inner relations); the
remaining growth of `L2` is mostly the FRI final polynomial 2^9 (each query evaluates it: about
+34 k operations per 2→2 proof against 2^8) and the deeper Merkle openings.

### 12.2 The block layout and factored selectors

`crates/kd-circuit/src/layout.rs`.

- **Blocks.** The trace is a sequence of 16-row blocks: three permutation slots (rows `5p..5p+4`)
  and a gap row. A permutation slot holds a protocol permutation or an *idle* permutation (free
  input, nothing reads it). The gap row is either a **copy** row (its `S` block becomes the next
  row's `S`, so a permutation output reaches a permutation of the next block through the gap) or
  a special row: the digest-quotient bits of the slot, a range check, the fee check, the balance.
  The five phase selectors are then period-16 columns over the whole trace.
- **Segments.** Slot 84 blocks (head `[MSG, idle, idle | QB]`, 76 chain blocks
  `[STEP 2t, STEP 2t+1, ABS t | gap]`, 7 path blocks with 20 levels and AUTH), input 16 blocks
  (43 permutations, the range check in the gap of block 14, one idle block, so that input patterns
  have period 256), output 2 blocks, tail 2 blocks (fee check, balance). Used rows 1 952 (2→2) and
  3 488 (8→2); heights unchanged (2 048 / 4 096).
- **Factorisation.** The constraints are written against *logical* selectors (one value per row,
  as in v1). `Factored::new` turns each into either a global period-16 column or
  `Σ_x R_x · P_x` over disjoint **regions** (sets of blocks with one period-`N` indicator `R_x`:
  head, element start/middle/end chain blocks, checksum blocks, path, every input, output 0,
  output 1 with the tail) and short **patterns** `P_x` (period 16, 64, 128 or 256, shared between
  selectors), and checks on every row that the factorisation reproduces the logical selector. A
  factored selector has periodic degree 2, so it may only gate bodies of degree ≤ 2: the
  permutation rounds use the global phase columns; the path's pass-through placement was
  rewritten with degree-2 bodies (`(1 − b' − pass)(n − out)`, `b'(n' − out)`, `pass(n − left)`);
  a value selector (`2^l`) multiplies the bit itself instead of being gated. Maximal degree stays
  4 (8 quotient chunks).
- **Slot registers changed for the layout:** the chain index is a counter register (`KC`), the
  six digest remainders are a shift register loaded at the element starts (one load selector
  instead of six), the leaf enters the path at the last chain gap, the auth root is carried
  through every input segment.

### 12.3 Owner type 1 and the dummy signature

- `kd_crypto::authsig` is the native scheme (key generation, stateful signing, verification,
  canonical encoding, dummy signature); `kd_core::keys::{authorized_secrets,
  authorized_owner_key}` derive `nsk`, the signer's seed and `ok` (02 §2.8).
- `kd_core::witness::SpendInput::authorized` marks a type-1 input; `TxWitnessData::auth` carries
  the signature. `StarkProver` draws the dummy one-time key from its own RNG (the seeded test
  prover deterministically); a witness with an authorized input and no signature is refused
  (`CircuitError::MissingSignature`).

### 12.4 Tests

- `tests::hwslot`: a signer's signature verifies in the AIR in both shapes; the dummy is a valid
  one-time signature; forgeries are rejected (another `txid`, another key, changed chain value,
  `ρ`, path, leaf index, height, index beyond `2^h`, type flag cleared, a flipped chain bit, a jump
  of `AR`); `authorized_spend_end_to_end` (prover API, proof verifies, missing / foreign /
  replayed signature and cleared flag refused, both shapes); `authorized_and_plain_spends_look_alike`.
- `tests::coverage` ported to the block layout: every constraint outside the slot (including the
  copy gaps and the carried Merkle bit) is the unique catcher of a tamper; the single-cell
  census, the lifetime-suffix census and the segment-uniformity check cover the new layout.
  Every slot constraint is the unique catcher of a precise tamper (`slot_cases`). After the Q18
  review (`docs/reviews/hw-slot-q18.md`, finding 1: a lost selector entry was invisible to these
  tests), `tests::selectors` adds a lifetime census of every slot register and of `AR`, row
  tampers for every slot permutation, chain, remainder, path level and copy gap, and a sweep that
  clears every selector pattern entry and requires a test to fail (`docs/testing.md`).
- Vectors: `crates/kd-core/tests/vectors/authsig.json`, checked by
  `refimpl/independent/check_authsig_vectors.py` (written from the spec only).

### 12.5 Proof size, proving and verification

Build server (Xeon E5-2695 v4, shared), `-C target-cpu=native`, the production circuit of this
branch (`kd-circuit` example `circuit`, raw log `private benchmark working directory (path omitted)` of
2026-11-13, copied to `docs/benchmarks/hw-slot-raw/m2-bench.log`). Sizes over 1 000 proofs per shape
(seed 99); "compute only" without the 2^20 query grinding.

| | 2→2 prototype (§11.2) | **2→2 production** | 8→2 prototype | **8→2 production** |
|---|---|---|---|---|
| used rows / height | 1 727 / 2 048 | 1 952 / 2 048 | 3 023 / 4 096 | 3 488 / 4 096 |
| columns / periodic / Σ periods / constraints | 81 / 83 / 170 k / 961 | 81 / 115 / **32 096** / 1 022 | 81 / 89 / 364 k / 1 009 | 81 / 121 / **77 152** / 1 070 |
| proven bits (p3-security UDR) | 128 | 128 | 128 | 128 |
| proof size mean / max | 275 481 / 280 391 (200 proofs) | **275 554 / 282 839** | 304 456 / 308 679 (200) | **304 594 / 309 927** |
| `WITNESS_MAX` (D48 procedure) | 310 887 | **315 392** | 342 426 | **342 426** |
| nominal weight (plain) / transactions per block at `Z` | 80 586 / 49 | **81 712 / 48** (first contact: 99 632 / 40) | 91 543 / 43 | **91 543 / 43** |
| prove, 1 thread (with grinding) | 1.22 s | 1.28 s | 2.13 s | 2.74 s |
| prove, 1 thread, compute only | 0.915 s | 0.985 s | 1.760 s | 2.040 s |
| prove, 16 threads | 247 ms | 290 ms | 426 ms | 562 ms |
| prove, 16 threads, compute only | 197 ms | 308 ms | 397 ms | 543 ms |
| peak RAM, 1 / 16 threads | 49 / 52 MB | 46 / 51 MB | 89 / 90 MB | 86 / 95 MB |
| verify, 1 core | 19.7 ms | 18.5 ms | 24.9 ms | 22.2 ms |
| trace generation + constraint pre-check | 2.6 + 24.9 ms | 2.7 + 29.8 ms | 4.7 + 51.4 ms | 5.0 + 65.9 ms |

Native signer (one core): key generation `h = 4` 27 ms, `h = 10` 0.83 s, `h = 16` 52 s; signing
0.46 ms, verification 0.36 ms; signature 5 013 / 5 205 / 5 397 bytes.

Proof sizes, `WITNESS_MAX`, the nominal weights and verification match the prototype (the 2→2
`WITNESS_MAX` is 1.4 % higher: one proof of the 1 000 was the largest). Prove times measured in a
different run from the prototype's (shared server, different load); a back-to-back comparison of
the two binaries is in §12.6.

### 12.6 Prototype against production, back to back

The prototype (`hw-slot-proto`, historical-commit-020, `--features hw-slot`) and the production binary of this
branch, run alternately in one lock-held session (2026-11-13, 3 rounds, compute only, i.e.
without the query grinding; `private benchmark working directory (path omitted)`):

| shape | threads | prototype | production | change |
|---|---|---|---|---|
| 2→2 | 1 | ≈ 886 ms | ≈ 1 005 ms | +13 % |
| 2→2 | 16 | ≈ 216 ms | ≈ 281 ms | +30 % |
| 8→2 | 1 | ≈ 1 755 ms | ≈ 2 020 ms (1 885–2 129) | +15 % |
| 8→2 | 16 | 363 / 397 / 410 ms | 559 / 548 / 422 ms | +3 … +54 % (noisy) |

- **Single-thread proving** (the phone proxy, the stable metric of §11.2) costs 13–15 % more than
  the prototype: within the 25 % tolerance of the owner's rule.
- **Multi-thread proving** scales worse: +65 to +150 ms absolute at 16 threads. Known regression;
  the likely causes are the factored selectors evaluated on every row of the quotient domain (115
  periodic columns instead of 83, and every selector a sum of products) and the 24 copy-gap
  constraints. Follow-up: profile the parallel quotient evaluation (`docs/state-of-project.md`).
  *Done (2026-11-14): the cause was the periodic LDE table; fixed by vendored patch
  `plonky3/0004` (historical-commit-043) and a parallel constraint pre-check (historical-commit-012), −29 % / −41 % at 16
  threads (`docs/benchmarks/prove-threads.md`).*
- The price buys the epoch side: the in-circuit verifier's periodic work fell from 170 k / 364 k
  to 32 k / 77 k operations per proof, so the leaf relations keep their profile (§12.1).

### 12.7 Encoding of an authorized account's viewing key (D172)

What changes and what does not (01 §1.6, 02 §2.3–2.5, 02 §2.8):

- **Addresses do not change.** A full address is `pd ‖ xwing_pk` and a deposit address
  `pd' ‖ dep`; `pd = H(DS_PD, ok ‖ d)` is computed from `ok` whatever the owner type. A type-1
  account's addresses have exactly the type-0 format (`kdf…`, `kdd…`), so a payer cannot tell
  them apart. This is intended: the owner type stays private (08 §8.4).
- **The incoming viewing key does not change.** `IVK = view ‖ ok` (64 bytes, `kdv…`) already
  carries `ok`.
- **Only the full viewing key changes.** Today `FVK = view ‖ out ‖ ak ‖ nk` (128 bytes, `kdx…`,
  228 characters), and the decoder computes `ok = H(DS_OK, [0] ‖ ak ‖ nk)`. For a type-1 account
  the FVK must carry `A` instead of `ak` and say so; otherwise the decoder computes the wrong
  `ok`. Nothing in 32 bytes of `A` or `ak` distinguishes them, so the type must be explicit.

| | Option 1: new HRP `kda` | **Option 2: owner-type byte in `kdx` (chosen)** | Option 3: `A` in the `ak` slot, no marker |
|---|---|---|---|
| payload | `view ‖ out ‖ A ‖ nk`, 128 B | `[t] ‖ view ‖ out ‖ X ‖ nk`, 129 B, `X = ak` (t = 0) or `A` (t = 1) | `view ‖ out ‖ A ‖ nk`, 128 B |
| characters (mainnet / testnet) | 228 / 229 | 230 / 231 | 228 / 229 |
| type-0 FVKs | unchanged | re-encoded (one byte longer) | unchanged |
| decoder | the HRP selects the formula for `ok` | the byte selects it; values other than 0, 1 rejected | cannot tell; must try both formulas and needs an address or a scanned note to pick one |
| future types (m-of-n, type 2) | another HRP (`kdm`) | `t = 2`, same HRP | no |
| compatibility | old decoders reject `kda` as an unknown HRP (safe) | old decoders reject the 129-byte length (safe); existing `kdx` strings must be re-exported, which costs nothing before the testnet | an old decoder silently derives the wrong `ok` and finds no notes (unsafe) |
| vectors / Python reference | new section | `kdx` vectors regenerated | none |

Option 3 is not recommended: a wrong `ok` fails silently.

**Decision (owner, 2026-11-13; D172): option 2.** `kdx` = `[t] ‖ view ‖ out ‖ X ‖ nk`, 129 bytes:
`t = 0` with `X = ak`, `t = 1` with `X = A`; `t = 2` is reserved for m-of-n and rejected until
specified, like every other value. Existing `kdx` strings are re-exported (no network has
launched). Addresses and `kdv` are unchanged.

The signer's own export (a device reports `A` and `h` to the prover's wallet,
07 §7.14) is a separate, non-address message and needs no HRP.
