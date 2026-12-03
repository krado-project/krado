# P2Pool for krado: decentralised pool mining on a share chain — design proposal

Status: **accepted** (owner decision 2026-11-13: "as designed", every recommendation of §13).
The decisions are D164–D171 of the decision log (`spec/README.md`); they were proposed here as
D145–D152 and renumbered because those numbers were taken. The normative text is in the spec:
06 §6.12 (share chain, split, overlay), 02 §2.7 (mining key), 07 §7.8 and §7.12 (wallet and
software), 01 §1.3 and §1.6 (labels, HRP), 08 §8.4 (privacy). Where the spec is more precise
than this document (e.g. the retarget window, the order of the window walk), the spec wins.

**Note (2026-11-14, D175):** the Qt GUI (the Feather fork in `gui/`) and the wallet library's C
ABI (`kd_wallet.h`, `ffi.rs`) were removed after this document was written; krado-lite is the only
GUI. Its Qt GUI and C ABI parts are obsolete.

**Note (2026-11-19, D191–D193):** the aggregation costs below (core-seconds per `C` unit, per
coinbase and per day) were estimated with Poseidon2 node proofs. Since D191 step 2 a leaf takes
×1.50 and an inner node ×1.54–1.61 as long to prove (`docs/benchmarks/epoch-params.md`
"Poseidon1 node proofs", 16 threads), so these costs are low by about that factor; the ratios
to a 2→2 transaction are unchanged (the same node proofs).
Nothing here is consensus: the main-chain rules of 03 and 05 already allow everything P2Pool
needs (D14: the coinbase supports many public outputs). The design adds a separate process
(`krado-p2pool`), a share chain with its own rules, an overlay network, two daemon RPC
extensions and a wallet-side key derivation.

Note on the fee figures of §5 and §10: they were computed with the minimum fee factor
`4/1000`; D148 later set it to `10/1000`, so every fee-equivalent there is 2.5 times larger
(e.g. 5.3·10⁻⁵ XKD per output at launch, 1.5·10⁻⁶ of the reward). The conclusions do not
change.

Sources:

- the spec (`spec/03`, `05`, `06`, `07`, `08`);
- `docs/design/state-proofs.md` (§3.3–3.4: item stream, `CL` leaves);
- `docs/benchmarks/epoch-aggregation.md` (§11–12: prove times);
- `crates/kd-stratum`, `crates/kd-node` (`block_template`, RPC), `contrib/xmrig`;
- the Tor work on the branches `public-nodes` (D136) and `tor-hardening` (D137–D139), plus D140
  (onion address gossip). None of these is on `main` yet; this design assumes them;
- Monero's P2Pool, upstream `SChernykh/p2pool` master, read 2026-11-13. Main files:
  `src/side_chain.cpp`, `src/pool_block.h`, `src/pool_block_parser.inl`,
  `src/block_template.cpp`, `src/p2p_server.cpp`, `src/stratum_server.cpp`, `docs/TOR.MD`,
  `docs/MERGE_MINING.MD`, and the release notes from v3.0 to v5.0-beta.

A note on the brief: it gives a coinbase maturity of 70 blocks. The spec value is
`COINBASE_MATURITY = 60` (05 §5.1). This document uses 60.

---

## 0. Summary

P2Pool replaces a pool operator with a **share chain** (sidechain).

- A miner mines **main-chain block templates** whose coinbase pays every recent share in
  proportion to its difficulty (PPLNS).
- A hash that meets the **share difficulty** is a share. It is broadcast to the other P2Pool
  nodes and extends the share chain.
- A hash that also meets the **main difficulty** is a normal krado block. It pays all recent
  shares at once.
- No one holds funds, and every payout is checkable by every participant.

krado's coinbase suits this better than Monero's. Coinbase outputs are public `(pd, v)` notes
(03 §3.6), so there are no one-time keys, no transaction-key derivation and no view tags. Every
P2Pool node recomputes the expected outputs byte for byte.

**Recommended parameters** (D165, D166; all *provisional*, to be calibrated on the testnet):

| Parameter | Value | Monero P2Pool (main / mini / nano) |
|---|---|---|
| Share interval `T_S` | **30 s** (4 per main block) | 10 / 10 / 30 s |
| PPLNS window | from the tip back until the summed weight reaches **`K = 2` main difficulties**, at most **`W_MAX = 2160` shares** (18 h) | same rule, 2160 (6 h at 10 s) |
| Uncles | depth ≤ **3**, ≤ **4** per share, penalty **10 %** to the including share | 3, ≤ 5, 20 / 20 / 10 % |
| Minimum share difficulty | **100 000** (devnet 16) | 100 000 |
| Payout split | exact if the window has ≤ `Q` payees, else **systematic sampling of `Q = 256` quanta** | exact, unbounded (v5-beta: random rounding to 0.0006 XMR) |
| Miner outputs per block | **≤ 257** (structural) | unbounded (128 KiB block limit) |
| Payout destination | a fresh `pd` **per miner per window** by default, from a new wallet "mining key" (D167) | the wallet address in clear |
| Transport | own overlay on the kd-p2p transport: TLS 1.3 with `X25519MLKEM768`, ALPN `krado-pool/1`, **Tor only**, onion peers | plain TCP, no encryption, Tor optional |

**Main numbers** (derived in §5 and §10):

- One payout output is about 38 permanent bytes, which is **608 weight units**.
  - At `F_min` its fee-equivalent is 2.1·10⁻⁵ XKD at launch and 3.7·10⁻⁷ XKD at the tail. Either
    way that is 6·10⁻⁷ of the block reward.
  - A full 257-output P2Pool coinbase is about 9.8 KB, which is **157 k WU, 3.9 % of `Z`**. Its
    fee-equivalent is 0.016 % of the reward.
- **Epoch-aggregation cost per output.** Every output beyond the 2 inline ones of a block costs 2
  `CL` slots: one when it is created and one when it matures.
  - That is 1/32 of a `CL` leaf plus its share of inner nodes, about **1.6 single-thread
    core-seconds**, or about **1/16 of a 2→2 transaction**.
  - A 257-output coinbase therefore costs about 8 `CL` leaves, which equals about 16
    transactions.
- **Payout outputs per day are bounded at about 5 760**, whatever the pool's hashrate share
  `f`. Each share is paid in `K = 2` pool blocks on average, and there are 2 880 shares a day.
  This bound gives:
  - about **180 `CL` leaves a day**, which is about **2.5 single-thread core-hours** (about
    18 min of one 32-thread job at the S5 rates);
  - about 1.2 % of the 25 000-transactions-a-day design load, or about 8 times the cost of an
    empty epoch;
  - **219 KB a day of permanent data** (80 MB a year).
  - So **P2Pool does not change the Q7 economics** (§10).
- **Consensus impact: none.**
  - Miner outputs: at most 257. Payee outputs: at most 512 (4 claims × 128). Together at most
    769, below `MAX_COINBASE_OUTPUTS = 1024`.
  - The share-chain commitment is 34 bytes of the 64-byte coinbase `extra_nonce`.
  - Every amount is a multiple of a quantum at least 2 000 times `MIN_COINBASE_OUTPUT` (about 10⁵ times at launch).
  - The template stays below the median, so no penalty applies (§9).

**Owner decisions needed** (§13):

- D164: architecture.
- D165: share-chain parameters.
- D166: payout split and the output bound.
- D167: payout destinations and privacy.
- D168: the scope of share validity.
- D169: the number of share chains at launch.
- D170: network policy.
- D171: consensus stays untouched.

---

## 1. Goals and non-goals

**Goals**

1. A miner gets pool-like payout variance **without trusting anyone with funds or templates**.
   Every node builds its own templates from its own `kradod`.
2. **No consensus change** (D14 already planned for this). The testnet and mainnet rules stay as
   they are.
3. **Privacy at least as good as solo mining with a dedicated subaddress** (08 §8.4). Payout
   destinations are public, as every coinbase recipient is, but they are unlinkable to the
   miner's other addresses, and by default to the miner's own payouts in other windows.
4. **Bounded cost for everyone else.** Bounded coinbase size and weight, a bounded number of
   note-tree leaves, and bounded epoch-aggregation work (Q7).
5. **Tor-only operation** like the public network (D136–D140). The transport is post-quantum
   like the main P2P (D33).
6. **Stock xmrig** with `rx/xkd` (D54, D133). No miner-side change.

**Non-goals (v1)**: merge mining (D12 forbids it); a pool fee or donation; deferred payouts or a
balance ledger kept on the share chain; payouts to someone else's stratum login (§8.3); a
built-in miner (xmrig, or later the daemon's own miner code).

---

## 2. Monero's P2Pool: what we copy and what we change

### 2.1 How it works

- **Share = full Monero block template plus sidechain data.** A pool block holds:
  - the main header and the coinbase (outputs, then tx_extra: tx pubkey, a 4-byte extra nonce,
    and a merge-mining tag with a 32-byte Merkle root);
  - the transaction hashes;
  - the sidechain data. This is:
    - the miner's spend and view public keys;
    - `txkeySecSeed`;
    - the parent sidechain id and at most 5 uncle ids;
    - the height;
    - the difficulty and the cumulative difficulty;
    - a Merkle proof;
    - the merge-mining extras;
    - 16 bytes of software id, version and randomness.

  The sidechain id is `keccak(block with nonce, extra nonce and MM root zeroed ‖ consensus_id)`.
  It is a leaf of the merge-mining Merkle tree in the coinbase, so the main-chain PoW commits to
  it. The size limit is 128 KiB.
- **Consensus id.** A parameter string (`network|name|password|block_time|min_diff|window|uncle_penalty`)
  is hashed through a RandomX cache. It is never sent; it is mixed into every share id and into
  the handshake.
- **Parameters.**
  - main: `10 s / 100 000 / 2160 / 20 %`;
  - mini: identical, under another name, so a separate network with lower share difficulty;
  - nano: `30 s / 100 000 / 2160 / 10 %`;
  - uncle depth 3; the window is limited to 30 h.
- **Dynamic window (v3.0 hardfork, March 2023).** Walking back from the tip, the window stops
  once the summed weight exceeds 2 × the Monero difficulty, or at 2160 shares. The effect: a
  share is paid in about two Monero blocks on average, and coinbases stay small when the pool
  is large.
- **Difficulty.** The window's (timestamp, cumulative difficulty) pairs are used, uncles
  included. The 10 % oldest and 10 % newest are trimmed, then
  `diff = Δcumdiff · T / Δt`, floored at the minimum.
- **Payout.** Weights are summed per wallet. The amounts use a cumulative integer split that
  adds up exactly to the reward, and the outputs are shuffled deterministically. The transaction
  key is derived deterministically from the chain and is public, so anyone can check the
  outputs.
  - Fees are included, and the block-weight penalty is reimplemented.
  - There is **no cap on outputs and no minimum payout**, about 39 B per output.
  - v5.0-beta (for FCMP++) **randomly rounds payouts to multiples of 0.0006 XMR**, with an
    unchanged expectation, because spending small outputs became too expensive.
- **Uncles.** Within 3 heights, at most 5 per share. An uncle is credited 80 % (nano: 90 %); the
  rest goes to the including share.
- **Stratum.** `login` / `submit` / `keepalived` / `job`. Payouts always go to the node's
  `--wallet`; the login is only a label. There is autodiff and fixed difficulty (`user+N`), and
  a per-connection extra nonce.
- **P2P.**
  - The handshake is a challenge answered with `keccak(challenge ‖ consensus_id ‖ salt)` at
    PoW difficulty 10 000.
  - Shares are broadcast in full, pruned or compact form.
  - Peer lists hold at most 16 entries. Ban scores apply, and broadcasts are throttled.
  - **No transport encryption.**
- **Privacy.** The wallet's public spend and view keys are in every share, so observer sites
  attribute every payout to a wallet. The documentation says outright that "wallet addresses
  are public on P2Pool".
  - A published onion address is put inside mined shares, which links it to the wallet.
  - Subaddress mining (v4.11) was removed again in v5.0-beta.
- **Tor.** `--socks5`, `--no-dns`, `--onion-address`, `--no-clearnet-p2p` (full support since
  v4.12, peer-id leak fixes in v4.17).

### 2.2 Adopted unchanged

- The share = template + sidechain data model.
- The dynamic window rule (`K = 2`, `W_MAX = 2160`) and the trimmed difficulty retarget.
- Uncles with depth 3.
- The "every node builds its own template" principle.
- The stratum dialect.

### 2.3 Changed for krado

| Monero P2Pool | krado | Why |
|---|---|---|
| 10 s shares | 30 s | Tor-only overlay latency (§4.7); half the outputs per day of a 15 s chain, a third of a 10 s one (§5) |
| Unbounded outputs | ≤ `Q + 1 = 257` miner outputs by systematic sampling | `MAX_COINBASE_OUTPUTS = 1024` is shared with the epoch payees (≤ 512); bounded weight and aggregation cost |
| Wallet keys in every share; one address forever | fresh unlinkable `pd` per window | 08 §8.4: coinbase recipients are public; diversified `pd`s are free in krado (02 §2.2) |
| No transport encryption | TLS 1.3 `X25519MLKEM768` (as 6.1, 6.10.1) | harvest-now-decrypt-later: share timing per connection would link shares |
| Onion address inside shares | no address of any kind in shares | Monero's linkage of onion and wallet |
| Software id and version in shares | none | fingerprinting |
| Sidechain id through a zeroed copy of the block | `side_commit = H(consensus_id ‖ SideData)` in `extra_nonce`; share id = main `block_id` | no circularity: header → `tx_root` → coinbase → `extra_nonce` → side data |
| Reward = base + fees, recomputed from tx data | miner total recomputed **from main headers** (05 §5.7, D67) | krado's economics are header-derivable |
| Consensus id through a RandomX cache | `KDF("p2pool-chain", …)` | no need for an expensive id; password chains are closed overlays |

---

## 3. Constraints from the krado protocol

| Item | Value (spec) | Consequence for P2Pool |
|---|---|---|
| Coinbase outputs | `(pd: 32 B, v: varint)`, public; `cm` computed by everyone (03 §3.6) | ≈ 38 B per payout; payouts are verifiable without keys |
| `MAX_COINBASE_OUTPUTS` | 1024, **including** the payee outputs of epoch claims (≤ 128 per claim, ≤ 4 claims) | miner outputs ≤ 1024 − 512 = 512 to stay valid in a 4-claim block; we bound them to 257 |
| `MIN_COINBASE_OUTPUT` | 10⁶ atomic, every miner output (05 §5.7) | quanta and exact amounts must be ≥ it (§4.5) |
| `extra_nonce` | ≤ 64 B, not part of `σ` (05 §5.2) | carries the 34-byte share commitment; stratum keeps the header-nonce split (D54) |
| Weight | `PERM_MULT = 16` per coinbase byte; penalty only above `M_S` (05 §5.8) | 608 WU per output; P2Pool templates stay ≤ `M_S` |
| Economics from headers | `cb_total(h)`, `payout_i` from header fields (D67) | the share chain checks the miner total from headers only (§4.2) |
| Coinbase maturity | 60 blocks; coinbase `cm`s enter the note tree at `h + 60` (05 §5.3) | payouts spendable after 2 h; each output is also a `Matured` item later |
| Epoch aggregation | ≤ 2 coinbase outputs and 2 matured commitments inline per boundary slot; the rest one `C` unit each, 64 per `CL` leaf (04 §4.5.3) | §5.3, §10 |
| PoW | RandomX v2 commitment over `serialize(Header)`, seed per `RX_EPOCH` (05 §5.5) | share PoW = main PoW against an easier target; verification in RandomX light mode |
| Network | Tor-only public network; onion services; D137 per-circuit limits; overlay onion peers (D138); onion gossip (D140) | the overlay copies the aggregator overlay's pattern (06 §6.10) |

---

## 4. The share chain

### 4.1 Share structure and commitment

A share is a complete main-chain block **candidate**, minus witnesses, epoch-proof bytes and
transaction bodies, plus the side data:

```
SideData {
  version        : u8 = 1
  parent         : 32 B     block_id of the parent share (0^32 for the first share of a chain)
  n_uncles       : u8       ≤ MAX_UNCLES = 4, strictly ascending ids
  uncles         : [32 B; n_uncles]
  side_height    : varint   parent's + 1 (0 for the first)
  difficulty     : varint   u128, the share difficulty (expected hashes), = retarget(parent) (4.3)
  cum_difficulty : varint   u128, parent's + difficulty + Σ uncle difficulties
  pd             : 32 B     payout destination of this share (canonical digest, 02 §2.2)
  salt           : 16 B     random; makes side data unique per template (no information)
}

side_commit = SHA3-256("krado/v1/p2pool-side" ‖ consensus_id ‖ serialize(SideData))
coinbase.extra_nonce = 0x50 ‖ 0x01 ‖ side_commit                  34 bytes (tag 'P', version 1)

Share {
  header    : Header                        (05 §5.2; its block_id is the share id)
  coinbase  : Coinbase                      full, or pruned: miner outputs omitted (recomputable)
  txids     : n ‖ [32 B; n]                 the block's transaction ids in order
  side      : SideData
}
```

- **Share id = `block_id(header)`.** The header commits to `tx_root`, `tx_root` to the coinbase,
  the coinbase to `side_commit`, and `side_commit` to the side data. So the PoW binds everything,
  and a share that meets the main target *is* that main block, under the same id. There is no
  circularity, so there is no need for Monero's "hash with fields zeroed".
- `tx_root` is recomputed from `SHA3("krado/v1/coinbase" ‖ coinbase)` and the `txids`. A share
  carries neither transaction bodies nor witnesses.
- `consensus_id = KDF("p2pool-chain", network_id, chain_params, 32)`. `network_id` is the main
  network's id (D134, so it covers the genesis). `chain_params` is the canonical encoding of the
  chain name and of every parameter of §4.6, including the split version. Two chains with
  different parameters can never accept each other's shares.
- Size: header ≤ 263 B; side data ≤ 1 + 32 + 1 + 128 + 10 + 19 + 19 + 32 + 16 = 258 B. The
  pruned coinbase is about 40 B plus the payee section (≤ 21.5 KB with 4 full claims, about
  5.4 KB with one). There are 32 B per txid. A typical share with 60 transactions and no claim
  is therefore about 2.5 KB, and the bound is 256 KiB (§7.4).

### 4.2 Share validity (share-chain consensus)

A share `S` with parent `P` is valid iff all of the following hold. They are checked in this
order, cheapest first (§7.5).

1. **Decoding.** Canonical encodings, exact lengths, every count within its bound. The
   coinbase `extra_nonce` is exactly `0x50 0x01 ‖ side_commit` over `S.side`.
2. **Linkage.**
   - `parent` is a known valid share (or `0^32` with `side_height = 0`, only for the chain's
     first share).
   - `side_height = P.side_height + 1`.
   - Each uncle is a known valid share that is neither an ancestor of `S` nor an uncle of an
     ancestor within the depth.
   - Each uncle has `uncle.side_height ∈ [S.side_height − 3, S.side_height − 1]`.
   - Each uncle's parent is an ancestor of `S` within the depth.
   - At most 4 uncles, sorted and distinct.
3. **Difficulty.** `difficulty = retarget(P)` (§4.3), and
   `cum_difficulty = P.cum_difficulty + difficulty + Σ uncle.difficulty`.
4. **Main-chain context.**
   - `header.prev_id` is a main-chain block known to the node's `kradod`.
   - Its height is at least the main parent height of `P`, so shares never step back on the
     main chain.
   - `header` passes **every main-chain header rule of 05 §5.4 except the PoW target**:
     version, height, MTP and FTL timestamp rules, the weight bound, the claim count, and the
     `generated` / `cb_total` consistency.

   This is exactly what `kradod` checks on headers before downloading bodies (06 §6.8). It
   returns the **miner total** `M = cb_total(h) − Σ_i payout_i`, which is header-derivable
   (05 §5.7). The RPC is in §8.1.
5. **Coinbase.**
   - `tx_root` matches the coinbase and the `txids`.
   - `coinbase.height = header.height`.
   - The payee section is well formed (its amounts are main-chain body rules, not checked
     here).
   - **The miner outputs are exactly `split(M, window(S), seed(S))` (§4.4, §4.5)**, in that
     order.
6. **Proof of work.** `pow(header) ≤ share_target(difficulty)`, where
   `share_target = ⌊(2^256 − 1) / difficulty⌋`. The commitment of 05 §5.5 is used, with the
   main chain's RandomX seed for `header.height`.

**Not share-chain rules (D168):** the validity of the transactions, witnesses, epoch proofs and
`state_root` of the main block. Reasons:

- They need the full state and the witnesses (about 224 KB per transaction), which a share
  does not carry. They would also make share validity depend on what each node's mempool holds,
  which can split the share chain between honest nodes.
- An invalid main body only hurts the pool if the share also meets the main target, and then it
  is exactly as harmful as **block withholding**, which no pool can detect (§11).
- Honest nodes check **live** shares (those at the tip) with `kradod`
  (`validate_block_template`, §8.1) and log or score the peer, but they still accept the share
  into the chain.

Validity is judged once, on arrival, against the main parent named in the header. A share is
not re-judged when the main chain reorganises.

### 4.3 Difficulty, fork choice, uncles

- **Retarget** (integer, as Monero):
  - Take the `(timestamp, cum_difficulty)` pairs of the shares in `window(P)`, uncles included.
  - Sort them by timestamp and drop the oldest and newest `⌈n/10⌉ − 1` (P2Pool's `cut_size =
    ⌈n/10⌉` with the timestamps at indices `cut_size − 1` and `n − cut_size`; D184, which
    replaced the earlier `⌊n/10⌋`).
  - Compute `Δt = max(t_last − t_first, index2 − index1, 1)` (P2Pool's floor, the distance of
    the two kept indices; owner decision 2026-11-16, D184) and
    `diff = ⌊(cd_last − cd_first) · T_S / Δt⌋` (u128, ≥ 192-bit intermediate).
  - `retarget(P) = max(MIN_SHARE_DIFFICULTY, diff)`.
  - Until the chain has 10 shares the difficulty is `MIN_SHARE_DIFFICULTY`.
  - Share timestamps are the main header timestamps (main rules: > MTP, ≤ local + 900 s). The
    trimming absorbs the 900 s FTL, as it absorbs Monero's.
- **Fork choice.** The valid tip with the greatest `cum_difficulty`; on ties the one received
  first.
- **Alternative-chain sanity** (Monero's rule). A competing branch is considered only if its
  trimmed timestamp span stays within 2/3 … 4/3 of the main chain's span over the same main
  heights. This stops a low-difficulty side branch built offline with fake timestamps.
- **Uncles.**
  - An uncle is credited `⌊difficulty · (100 − UNCLE_PENALTY) / 100⌋`.
  - The including share gets the rest of the uncle's difficulty, on top of its own.
  - Uncles count fully toward `cum_difficulty`, as in Monero.
  - A node includes every eligible uncle it knows, up to 4, smallest ids first. This is
    template policy; the rule is only the bound.

### 4.4 PPLNS window

`window(S)` walks from `S` back through the parents. At each share it adds the share's credited
weight and that of its uncles (uncles beyond the window are skipped). It stops at the first of
these:

- the summed weight reaches `K · D_main(h)`, where `D_main(h) = ⌊2^256 / (target(h) + 1)⌋` is the
  main difficulty of `header.height` (the share that crosses the limit is included; uncles that
  would cross it are skipped);
- `W_MAX` shares have been taken;
- the chain's first share is reached.

The window ends with a list of `(pd, weight)` contributions.

**Shares in the window.** Let `f` be the pool's fraction of the network hashrate. Then
`D_share = f · H · T_S` and `D_main = H · 120 s`. So the window holds `K · 120 / (f · T_S) = 8/f`
shares, up to `W_MAX`. A share is paid in `K = 2` pool blocks on average (a Poisson count), as in
Monero.

| `f` | shares in window | window span | pool blocks / day | max miner outputs / block | max payout outputs / day |
|---|---|---|---|---|---|
| 0.2 % | 2 160 (cap) | 18 h | 1.4 | 257 | 370 |
| 1 % | 800 | 6.7 h | 7.2 | 257 | 1 850 |
| 5 % | 160 | 80 min | 36 | 160 | 5 760 |
| 20 % | 40 | 20 min | 144 | 40 | 5 760 |
| 50 % | 16 | 8 min | 360 | 16 | 5 760 |

The last column is the nominal budget with every share using its own `pd`, before
crossing-share/uncle corrections and random block-count variation. The usual estimate is:

```
nominal outputs/day ≈ min( K · 86 400 / T_S ,  720 · f · (Q + 1) )
                   = min(5 760, 185 040 · f)
```

The first term does not depend on `f`. This is a nominal steady-rate budget estimate, not a
hard cap on a random day: the number of pool blocks fluctuates, and the full crossing share
with its uncles can overshoot `K · D_main`. Under constant share difficulty, a conservative
per-block contribution cap is `ceil(K · D_main / D_share) + MAX_UNCLES`, also limited to at
most `Q = 256` miner outputs by the actual split. Multiplying by the expected pool-block
rate gives an upper expectation for that stated model, not a guarantee for each day or for
arbitrary difficulty histories. The older `Q + 1` / 257 counts in the table are conservative
budget figures; 06 §6.12.5 specifies at most 256 miner outputs. The simulation and a
17-contribution crossing-share counterexample are documented in
[`../benchmarks/p2pool-simulation.md`](../benchmarks/p2pool-simulation.md).

### 4.5 Payout split

Inputs:

- the miner total `M` (from §4.2 rule 4);
- the window's contributions, aggregated per `pd` into entries `(pd_i, w_i)` and sorted by `pd`
  ascending (byte order), with `T = Σ w_i`;
- `Q_eff = min(Q, ⌊M / MIN_COINBASE_OUTPUT⌋)`. In practice `Q_eff = Q`: `M ≥ Q · 10⁶` atomic
  holds for any reward ≥ 0.000256 XKD;
- `seed = SHA3-256("krado/v1/p2pool-split" ‖ consensus_id ‖ header.prev_id ‖ side.parent)`.

**Exact mode** applies if `#entries ≤ Q_eff` and every exact amount is `≥ MIN_COINBASE_OUTPUT`.
Each entry is paid its exact amount:

```
C_i = w_1 + … + w_i
v_i = ⌊C_i · M / T⌋ − ⌊C_{i−1} · M / T⌋
```

The amounts add up to exactly `M`.

**Sampled mode** applies otherwise. It is systematic sampling of `Q_eff` quanta:

```
q   = ⌊M / Q_eff⌋,   r = M − Q_eff · q                       (r < Q_eff)
u   = int_le(seed) mod T                                     (uniform in [0, T); bias < 2^-128)
entry i is hit by every j ∈ [0, Q_eff) with  Q_eff · C_{i−1} ≤ u + j · T < Q_eff · C_i
n_i = number of such j;   v_i = n_i · q   for every entry with n_i ≥ 1
r is added to the entry with the most quanta (lowest index on ties)   (as D81)
```

- Entries with `n_i = 0` get no output.
- Outputs ≤ `Q_eff ≤ 256`.
- `E[n_i] = Q_eff · w_i / T` exactly, so every entry's **expected** payout equals its exact
  share, with the remainder `r < Q` atomic distributed deterministically.
- Large entries get `⌊Q·w_i/T⌋` or `⌈Q·w_i/T⌉` quanta: systematic sampling never deviates by
  more than one quantum.
- Small entries (below one quantum) win one quantum with probability `Q·w_i/T`. This is the
  lottery that Monero v5 introduced for the same reason: a bounded output count and no dust.

**The seed cannot be ground cheaply.** `prev_id` and `parent` are block ids fixed by a PoW
solved before the current share is mined. To bias `u`, an attacker must discard a valid share
or a valid main block. Choosing transactions, timestamps or the own `pd` does not move `u`. The
choice of `pd` (the position in the sort order) cannot change any entry's expectation.

**Output order.** The payee outputs of the claims come first (05 §5.7), then the miner outputs in
entry order.

**Amount sizes.**

- At launch (`M` ≈ 35 XKD): `q` ≈ 0.137 XKD = 1.4·10¹¹ atomic, a 6-byte varint.
- At the tail (`M` ≈ 0.6 XKD): `q` ≈ 0.0023 XKD.

Both are far above `MIN_COINBASE_OUTPUT` (1.4·10⁵ and 2 300 times). At the tail `q` is still about 370 times the
per-input fee of an 8→2 spend (6·10⁻⁶ XKD). P2Pool payouts are never dust.

### 4.6 Parameters

| Name | Value | Notes |
|---|---|---|
| `T_S` | 30 s | §4.7 |
| `K` | 2 | window weight in main difficulties |
| `W_MAX` | 2 160 shares | 18 h at 30 s; binds only below `f` ≈ 0.37 % |
| `UNCLE_DEPTH` | 3 | 90 s at 30 s |
| `MAX_UNCLES` | 4 | per share |
| `UNCLE_PENALTY` | 10 % | lower than Monero main because Tor makes uncles more frequent and less the miner's fault |
| `MIN_SHARE_DIFFICULTY` | 100 000 (devnet 16) | ≈ 50 s of one 2 kH/s desktop; testnet uses the mainnet value (like 05 §5.1); the devnet value stays far below the devnet main difficulty floor of 512 hashes (`POW_LIMIT`, D118) |
| `Q` | 256 | §4.5, D166 |
| split version | 1 | part of `consensus_id` |
| chain name | `"main"` | a later `"mini"` is a parameter change only (D169) |

### 4.7 Why 30-second shares

On a Tor-only overlay:

- one hop between onion services costs about 0.5–1.5 s one way (rendezvous circuits, 6 hops);
- a share pushed in full (about 2.5 KB, §7.3) needs one one-way trip per hop;
- with 8 outbound peers per node the overlay diameter is about 3–4 hops, so a share reaches most
  nodes in about **2–5 s**.

The orphan-or-uncle probability is about `propagation / T_S`: 20–50 % at 10 s, 7–17 % at 30 s.
Uncles recover 90 % of the reward within 3 shares. Beyond depth 3 a share is lost (orphan), and
at 10 s that depth is only 30 s.

30 s also cuts the daily output count (§4.4) by 3 compared with 10 s. The cost: a miner needs 3
times the hashrate for the same share frequency, which is what Monero's nano chain trades.
These are estimates and should be measured on the testnet (§12.3).

---

## 5. Cost of payouts

### 5.1 Per output

| Cost | Value | Source |
|---|---|---|
| Permanent bytes | 32 (`pd`) + 6–7 (`v` varint) ≈ **38 B** | 03 §3.6 |
| Weight | 16 · 38 = **608 WU** | 05 §5.8 (`W'_h`) |
| Fee-equivalent at `F_min`, launch | 608 · 35 184 ≈ 2.1·10⁷ atomic = **2.1·10⁻⁵ XKD** (`F_min` = ⌈4·10⁻³ · 35.18 XKD / Z⌉ = 35 184 atomic/WU) | 05 §5.8 |
| Fee-equivalent at the tail | 608 · 600 ≈ 3.7·10⁵ atomic = **3.7·10⁻⁷ XKD** | |
| Fee-equivalent as a share of the reward | 608 · 4·10⁻³ / 4·10⁶ = **6·10⁻⁷** at any reward (`F_min ∝ base / Z` at `M_L = Z`) | |
| Note-tree leaves | 1 (a note like any other) | 05 §5.3 |
| Epoch aggregation | 2 `C` units (the `CoinbaseOut` at `h`, the `Matured` item at `h + 60`) = 1/32 `CL` leaf + about 1/32 inner node ≈ (15 + 35) / 32 ≈ **1.6 single-thread core-seconds**; S5 shared-server rate: about 6 s per leaf+inner on 32 threads, so ≈ 0.19 s of a 32-thread job; ≈ **1/16 of a 2→2 transaction** (half an `L2` leaf) | 04 §4.5.3; aggregator-overlay §0; epoch-aggregation §11–12 |
| Downstream | the note is eventually spent: 1/7 of an 8→2 consolidation (one `L8` leaf, 371 B) | 07 §7.2, D131 |

The first 2 outputs of every block ride inline in the boundary slot, so a solo block (1 output)
costs no `C` unit.

Coinbase outputs pay **no fee**. The fee-equivalent above is only an opportunity cost, and only
when blocks are full (displaced transactions) or above the median (penalty). Neither happens
while the network is young.

### 5.2 Per P2Pool block (257 miner outputs, no claim)

- Coinbase ≈ 1 + 1 + 2 + 257 · 38 + 1 + 1 + 34 ≈ 9.8 KB.
- **W' ≈ 157 k WU = 3.9 % of `Z`.**
  - During slow start, when `weight ≤ Z`, that space is lost to transactions: about 2.4
    transactions' worth.
  - The daemon must reserve it in the template budget (§8.1).
- Fee-equivalent: 257 · 6·10⁻⁷ = 0.016 % of the reward.
- Aggregation: 255 · 2 / 64 ≈ 8 `CL` leaves ≈ 16 transaction-equivalents ≈ 400 single-thread
  core-seconds (6.7 core-minutes).

### 5.3 Per day (one share chain, bound of §4.4)

| | ≤ 5 760 outputs/day |
|---|---|
| Permanent bytes | ≈ **219 KB/day**, 80 MB/year (solo mining: about 27 KB/day) |
| Note-tree leaves | 5 760/day, 2.1 M/year (depth 32 holds 4.3·10⁹) |
| Aggregation | 11 520 `C` units ≈ **180 `CL` leaves/day** ≈ 9 000 single-thread core-seconds = **2.5 core-hours/day**; ≈ 18 min of one 32-thread job at the S5 rates (6 s per leaf+inner) |
| Downstream consolidation | worst case (every note consolidated alone) about 823 8→2 transactions/day ≈ 823 `L8` leaves; much less with per-window `pd`s and the reference wallet's consolidation of up to 8 notes |

The **downstream consolidation** is the largest P2Pool-induced cost. It scales with the number
of notes a miner receives. This is the main argument for per-window rather than per-share
destinations (§6.2).

---

## 6. Payout destinations and privacy

### 6.1 What is public

Public by protocol:

- every share's `pd`, difficulty, timestamp and main template;
- every coinbase output `(pd, v)`.

In krado this reveals much less than in Monero:

- **A `pd` is unlinkable to every other `pd` of the same wallet** (diversifiers, 02 §2.2).
  Monero's spend/view keys identify the wallet forever.
- **Spends are fully private.** A coinbase note, once in the note tree, is spent with a
  nullifier that reveals nothing about which note it was (03 §3.6). Monero coinbase outputs, by
  contrast, are decoys and inputs with known amounts.
- So the observable is the **pseudonymous income and hashrate of each `pd`**, nothing more,
  unless a `pd` is linked to an identity some other way (reused elsewhere, shown in public, or
  network origin, §6.5).

### 6.2 Granularity of the payout destination (D167)

| Option | Linkage visible on chain | Notes per pool block for a miner with `s` of the window | Outputs per block |
|---|---|---|---|
| (a) **fixed `pd`** (Monero-like, but a dedicated mining `pd`) | all shares and payouts of the miner, forever | 1 | ≤ min(257, miners) |
| (b) **fresh `pd` per window** (rotate by the current parent-window share count; D203) | the miner's shares across overlapping rotation periods | variable; more than 2 possible | ≤ Q = 256; `2 · miners` is not a hard cap |
| (c) **fresh `pd` per share** | none on chain (each share stands alone) | up to `s · 8/f` (one per own share in the window, at most `s · 257` when sampled) | ≤ 257, reached whenever the window has ≥ 257 shares |

Notes on these options:

- The share chain does not care which policy a node uses: all three are valid shares. The
  choice is **node software policy**. D167 sets the reference default.
- **D203 erratum (owner decision 2026-11-23):** keep the existing per-window rule and correct
  the false universal two-destination guarantee. Window spans can change, credited uncles
  can be older than the walked parent-share range, and fresh indices after restarts can
  overlap earlier ones. None of the rotation, saved-next-index, privacy or weight behaviour
  changes. The split's existing 256-miner-output cap still applies. The checked
  three-destination counterexample and actual-API trace are recorded in
  [`../benchmarks/p2pool-simulation.md`](../benchmarks/p2pool-simulation.md).
- **(c) gives the strongest on-chain privacy** but costs real weight. A 10 % miner at `f = 5 %`
  receives about 16 notes per pool block instead of 1. In the long run every note costs 1/7 of
  a consolidation transaction (§5.3): fees for the miner, plus permanent bytes and aggregation
  for everyone.
- Also, (c)'s unlinkability is partly undone by the network (§6.5) and by hashrate continuity
  for large miners.
- **Recommendation: (b) by default, (c) as an opt-in** (`--pd-per-share`) for small miners,
  who rarely have more than one share per window anyway, so (b) and (c) coincide for them.
  (a) only for users who ask for it. This follows 07 §7.8's "fresh subaddress per epoch" rule
  for aggregators: rotate at the natural accounting period.

### 6.3 Where the `pd`s come from: a mining key (D167)

A rotating `pd` needs two things:

- the P2Pool node must derive new `pd`s **without the spending key**;
- the wallet must **detect payouts to all of them**, including after a restore from the seed
  (07 §7.4).

Proposal: a new wallet-level derivation (02 §2.2; not consensus, no circuit change):

```
mine_a     = KDF("mining", view_a, 32)                         mining key of account a
mdiv_{a,j} = KDF_F("mining-div", mine_a, j, 4)                 j = 0, 1, 2, …  (u32)
pd_{a,j}   = H(DS_PD, ok_a ‖ mdiv_{a,j})                       ordinary pd (02 §2.2): spendable as any note of account a
MiningKey  = ok_a (32 B) ‖ mine_a (32 B)                       bech32m, HRP kdm / kdmt, checksum as 01 §1.6
```

- **Capability.** The holder of the mining key can compute the `pd` sequence of account `a`,
  and nothing else. It cannot see any other incoming payment (no `view_a`), cannot spend (no
  `sk`), and cannot even recognise the account's ordinary subaddresses. Leaking it reveals only
  the mining income, which is public anyway, and lets the holder link those `pd`s.
- **Wallet detection** (07 §7.1 step 1).
  - The wallet adds `pd_{a,j}` for `j ≤ j_max + MINING_LOOKAHEAD` to its `pd` table.
  - `j_max` is the highest index seen paid; the suggested lookahead is 10 000. The table costs
    32 B per entry, so 10 000 entries are 320 KB, and lookups stay O(1).
  - Gaps are expected: an index may never be paid (an orphaned share, or a lost quantum lottery,
    §4.5), so the lookahead is generous.
  - With policy (b) a miner uses about 1–200 indices a day, so 10 000 cover weeks of gaps.
- **P2Pool node.** It persists `j`, takes `j + 1` for each new window (or share), and never
  reuses an index after a restart (it saves `j` before using it). Instead of a mining key it
  can take explicit `pd`s.

Alternatives:

- **Fetch fresh subaddresses from the wallet RPC** (`create_address`, as D124 for
  aggregators). This needs a running wallet RPC next to the pool, and every pd costs a KEM key
  and trial decapsulations (02 §2.4: subaddress scanning is linear in the number of
  subaddresses).
- **Reuse deposit diversifiers.** That gives the pool node `dep` secrets it should not hold.
- **A fixed subaddress `pd` only.** Only option (a) of §6.2.

### 6.4 Proving ownership without linking payouts

- **Inside P2Pool, no proof is needed.**
  - A share's `pd` is chosen by whoever mined it, and the PoW commits to it (§4.1). Nobody
    can redirect another share's payout, and only the holder of `sk_a` can spend it.
  - This is why the share chain needs neither signatures nor an identity, and why rotating
    `pd`s cost nothing in the protocol.
  - Monero's model is the same: the address in the share *is* the claim.
- **Towards third parties** (e.g. a miner showing its pool income), selective disclosure works.
  Reveal `(ok_a, mdiv_{a,j})` for exactly the payouts to be shown; anyone checks
  `H(DS_PD, ok_a ‖ mdiv) = pd`.
  - This links the disclosed payouts to each other, and only to each other: undisclosed `pd`s
    stay unlinkable because `mdiv` is a pseudorandom 4-element value.
  - Disclosing the mining key links all of the account's mining payouts.
  - No new proof system is needed, and 07 §7.5 can carry it as a payment-proof variant later.
- **Rejected: an unlinkable claim of accumulated credit.** The idea is to commit shares to
  `H(secret_i)` and later claim the sum with a zero-knowledge proof, with fewer outputs. It needs
  a balance ledger on the share chain (state, rollback, fairness on reorgs) and an extra STARK
  per claim. That is far more machinery than the bounded output count of §4.5 needs.

### 6.5 Network-level linkage (residual)

On-chain unlinkability (b, c) can be undone by an observer that connects to many P2Pool nodes.
Shares first heard on the same TLS connection come from the same origin.

Mitigations in the reference node:

- **Outbound-only by default for mining nodes**: no onion service unless `--onion-bind` is set.
  Each outbound connection is its own Tor circuit.
- **Own shares are relayed exactly like others'**: the same push, no priority, no stem. A stem
  would add latency and orphans.
- **Outbound connections are rotated** every 30 min (reference value), so long-term
  first-heard statistics fragment.
- The node's onion address (if any) is **never inside a share** (contrast Monero), never in the
  main network's `Hello`, and is **separate from `kradod`'s onion address**.

This is documented as a residual leak in 08 §8.4 (new row "P2Pool shares").

### 6.6 Interaction with coinbase maturity

- Payouts are ordinary coinbase notes, spendable after `COINBASE_MATURITY` = 60 blocks (2 h).
  Nothing in P2Pool changes this.
- The share-chain window (≤ 18 h) and maturity are independent. A share keeps earning in
  later pool blocks while earlier payouts mature.
- The wallet shows payouts as immature for 60 blocks after the paying block, like solo coinbase
  outputs.
- A main reorganisation deeper than the paying block removes the payout, exactly as for solo
  miners. Shares are not re-paid: they stay in the share chain with their credit, and the next
  pool block pays the window as it is then.

---

## 7. Share-chain wire protocol

### 7.1 Own overlay, reusing the kd-p2p transport (D164)

The share chain runs on **its own overlay**, built on the same crates and the same pattern as
the aggregator overlay (06 §6.10).

- **Transport.** TCP + **TLS 1.3 with `X25519MLKEM768` only**. Certificates are anonymous and
  ephemeral, as in 6.1. The **ALPN is `krado-pool/1`**: a full node refuses it, and a pool
  endpoint refuses `krado/1` and `krado-agg/1`.
- **Framing and `Hello`.** As 6.7, but `Hello.network_id = consensus_id` (§4.1).
  - A mismatch is a plain disconnect without ban score (D134).
  - The protocol version is 1, and the new services bit `P2POOL` is set (bit 9, if `PUBLIC_RPC`
    of D136 takes bit 8).
  - `Hello` carries no address (as in D138); discovery uses `Peers`.
- **Why not reuse the main P2P connections?**
  - It would put pool traffic and the pool's peer graph on the full nodes. A non-mining node
    would carry shares, and a node's main onion would be linked to its pool activity.
  - Monero keeps p2pool apart from monerod for the same reasons. So does krado's aggregator
    overlay (D98).
  - Reusing the transport *code* gives us the post-quantum TLS, framing, address book,
    bans, Tor proxy, onion listener and D137 circuit limits for free.

### 7.2 Tor-only operation and discovery

- **Outbound.** Every connection goes through the Tor SOCKS5 proxy to `.onion` peers. With
  `--proxy` unset the node refuses to start on the public chains; clearnet is allowed only on
  devnets (D170).
- **Inbound.** Optional, through the node's own onion service (`--onion-bind` with
  `--onion-circuit-id`). D137 limits apply: the PROXY header is required, at most 2 connections
  per circuit, at most 16 onion inbound. The operator's torrc enables `HiddenServicePoWDefensesEnabled`
  (as `docs/testnet.md` §2.3).
- **Discovery inside the overlay only.**
  - Peers come from configured peers, a release list of pool seeds (onion, D127 style) and
    overlay `GetPeers`/`Peers`, with the D140 onion gossip rules.
  - Learned addresses are dialled only while the node has fewer than 8 outbound connections.
  - The main network never carries pool addresses.
- **Network zones** (D196, after this design; spec 06 §6.12.6). Where a node is on clearnet and
  on Tor at once (devnets, or a later relaxation of D170), each network is a zone with its own
  TLS key, advertised address, address book and bans, as the node's (D177) and the aggregator
  overlay's (D185). Own shares originate in the home zone (Tor if the node has a Tor proxy or a
  pool onion service) and are not shown in the other zone until another node has built on
  them or a peer of the other zone sent them back (amended after review, 2026-11-19); shares of
  others flow between the zones.
- **Closed mode** (`--closed`) works as for the aggregator overlay: no address exchange, only
  configured peers. This is how private chains are run (a custom chain name gives a different
  `consensus_id`).

### 7.3 Messages

The type space is overlay-only. `0x01–0x04` are the shared `Ping`/`Pong`/`GetPeers`/`Peers`;
every other main or aggregator type is invalid here.

| Type | Message | Body | Bound |
|---|---|---|---|
| `0x70` | `PoolTip` | `tip_id ‖ side_height ‖ cum_difficulty` | once per connection, then on every tip change, ≤ 1/s |
| `0x71` | `Share` | `flags: u8 (bit 0: coinbase pruned) ‖ Share` | ≤ 256 KiB; pushed unsolicited to every peer that has not announced it |
| `0x72` | `GetShares` | `n ‖ n × id` | 1 ≤ n ≤ 16 |
| `0x73` | `GetShareChain` | `from: id ‖ max: u16` → ancestry ids | max ≤ 512 |
| `0x74` | `ShareChain` | `n ‖ n × id` (from `from` back through the parents) | n ≤ 512 |
| `0x75` | `GetShareTxs` | `share_id ‖ n ‖ n × index` | n ≤ 64 |
| `0x76` | `ShareTxs` | `n ‖ n × (Tx ‖ Witness)` | each witness ≤ `WITNESS_MAX(shape)`; reply ≤ 32 MiB (paged) |
| `0x77` | `NotFound` | `n ‖ n × id` | n ≤ 16 |

**Relay.**

- A valid new share at or near the tip (`side_height ≥ tip − 3`) is pushed in full, with the
  coinbase pruned if it has more than 4 miner outputs.
- A share known to the peer (it announced it as `PoolTip`, or sent it) is not pushed.
- Pushing is one one-way trip per hop, versus three for announce/request/response, which matters
  on Tor.
- A pruned share is completed by recomputing the miner outputs (§4.5) and is then checked
  against `tx_root`.

**Transactions.**

- `GetShareTxs` is used only by a node that wants to validate a live share's body with its
  `kradod` (§4.2) and lacks some of its transactions.
- The reply is submitted to the node's `kradod` only if `kradod` would relay it anyway (it is
  fluffed, not in its stem phase).
- Templates include only transactions that `kradod` has held for ≥ 10 s and that are fluffed
  (template policy, `get_block_template {min_tx_age}`).

**Sync.**

- On start, the node takes the best `PoolTip` and walks back with `GetShareChain`.
- It fetches the missing shares with `GetShares`, up to `2 · W_MAX + UNCLE_DEPTH + 6` shares
  behind the tip (Monero's prune distance). That is about 4 330 shares, about 11 MB.
- It verifies them in order (§4.2), using `kradod` for the main headers.
- Shares whose main parent is below the node's main base (snapshot sync) are accepted on PoW and
  the share-chain rules alone.

### 7.4 Bounds and misbehaviour (reference values, *provisional*)

As 6.8 and 6.10.5 unless stated otherwise.

- **Connections.**
  - ≤ 8 outbound, rotated every 30 min (§6.5).
  - ≤ 32 inbound, of which ≤ 16 through the onion service with ≤ 2 per Tor circuit (D137).
  - ≤ 4 pending TLS handshakes per circuit.
- **Token buckets per peer** (burst / per second): `Share` 16/1 (a share every 30 s plus uncles
  and sync bursts), `GetShares` 64/8 ids, `GetShareChain` 8/1, `GetShareTxs` 64/8 indexes,
  `PoolTip` 4/1. A message that would wait more than 2 s is dropped.
- **Storage.**
  - Valid shares within the prune distance of the best tip (≈ 4 330), plus side branches
    forking within `UNCLE_DEPTH + 10` of the tip.
  - At most 1 024 shares of other branches overall; the lowest `cum_difficulty` is evicted
    first.
  - At most 64 orphan shares (parent unknown) per peer, and 1 024 in total, each for ≤ 60 s
    while the parent is fetched.
- **Verification budget.** RandomX light-mode verification takes about 20–30 ms per share. It
  runs on at most 2 threads, and is done only after rules 1–5 (§7.5).
- **Anti-spam (Monero rule).** A share whose `difficulty` is below the tip's difficulty is
  accepted only if `2 · difficulty ≥` the difficulty of some share within the last `W_MAX`. This
  stops cheap low-difficulty side chains forked deep from the past.
- **Ban scores** (decay 1 point per minute; ban for 24 h at 100):
  - 100 points: malformed, oversized or non-canonical message; invalid PoW; a share that breaks
    a share-chain rule; a pruned share whose recomputed coinbase does not match `tx_root`.
  - 20 points: a `ShareChain` that is not a parent chain.
  - 10 points: an unanswered request.
  - 5 points: an unsolicited reply or a misdirected message.
  - 0 points, ignored: shares of an unknown main parent while `kradod` is behind (retried after
    the next main tip).

### 7.5 Verification order and cost

1. Decode, and check bounds and `extra_nonce` ⇄ `side_commit`. Microseconds.
2. Linkage and difficulty against the stored parent. Microseconds.
3. Main header rules plus the miner total via `kradod` (one local RPC, header-only; about
   0.1 ms).
4. `tx_root`, window and split. Up to 2 160 shares walked, microseconds to about 1 ms.
5. RandomX v2 commitment in light mode (256 MiB cache per seed, 2 seeds kept): 20–30 ms.
6. Optional, for live shares only: `validate_block_template` via `kradod`. Statements are cached
   by `wtxid`, so this is milliseconds.

An attacker must solve the share PoW to get past step 5. Junk without valid PoW costs the
receiver at most one light hash per message, and then the connection (100 points).

---

## 8. Integration

### 8.1 kradod

Two RPC extensions and one template option. All are non-consensus and live on the loopback RPC.

- **`get_block_template`** gains these options:
  - `miner_split: {entries: [{pd, weight}], max_outputs: Q, seed: hex32}`. The daemon assembles
    the coinbase with the exact or sampled split of §4.5 (the shared function in `kd-split`,
    §12.1) instead of one `miner_pd` output.
  - `coinbase_reserve: bytes`. The weight budget of the transaction selection subtracts
    `16 · coinbase_reserve`. Today's fixed 64 KiB reserve covers about 4 KB of coinbase; a
    257-output coinbase needs about 10 KB.
  - `min_tx_age: s` (§7.3).
  - The `extra_nonce` is already a parameter.

  The template stays ≤ `M_S`, so there is no penalty. The weight fixed point and the claim
  section are handled by `assemble_block` as today.

  The result adds:
  - `miner_total`;
  - `txids`, so that the share is built without decoding the body;
  - `seed_height`.
- **`check_template_header {header}`** returns `{valid, error?, miner_total, d_main}`:
  - every header rule of 05 §5.4 except PoW, against the stored parent;
  - `miner_total = cb_total(h) − Σ payout_i` (header-derivable, D67);
  - `d_main` = the main difficulty of that height.

  It uses the code that already checks headers before body download (06 §6.8).
- **`validate_block_template {header, body}`** returns `{valid, error?, missing: [txid]}`: every
  body rule except PoW, with witnesses taken from the mempool and from stored blocks by `txid`.
  It is optional (§4.2) and used for live shares.
- **`submit_block`** is unchanged. A P2Pool node submits every share that meets the main target
  — its own shares from the template it kept, with bodies and witnesses, and others' shares if
  its mempool completes them. Main-chain relay then does the rest.

`kradod` needs **no P2Pool logic** beyond the generic weighted split. That split is also usable
by a centralised PPLNS pool that pays from the coinbase.

### 8.2 kd-stratum and xmrig

- **xmrig: unchanged.** It uses `rx/xkd` and the D54 nonce layout. The blob is
  `serialize(Header)`, and the last 4 bytes of the nonce are the per-job extra nonce. The
  coinbase `extra_nonce` holds the share commitment, so stratum cannot use it, and does not
  need to.
- **kd-stratum** becomes a library with a `JobSource` trait. A source provides the current
  template (header, target, seed), handles `submit(header_with_nonce, pow)`, and signals new
  jobs.
  - The existing daemon upstream (`upstream.rs`) is one implementation.
  - `krado-p2pool` is the other: it embeds the stratum server (default all interfaces,
    `[::]:3333` and `0.0.0.0:3333` as P2Pool, D184), with
    the same limits, vardiff, light-mode verification and bans.
  - Every accepted hash is checked against the **share target** and the **main target**:
    - share target only: a new share, broadcast;
    - main target as well: also `submit_block`;
    - below the share target: counted only for local statistics and vardiff, as Monero's
      autodiff.
- **Jobs are renewed** on every new share-chain tip, because the window and the coinbase change,
  and on every main tip. That is on average every 24 s (30 s shares plus 2 min blocks); xmrig
  handles this rate easily.
- **Payout of remote miners.** Every stratum connection mines for the node's own payout policy
  (Monero's model; the login is a label). The `--login-payout` option first planned here (a
  login carrying a `pd` or a mining key) was withdrawn by owner decision 2026-11-16 (D184): P2Pool
  has none, and the node operator could replace the destination.

### 8.3 krado-p2pool (new binary)

```
krado-p2pool --node-rpc http://127.0.0.1:<port>            own kradod (required, loopback)
             --mining-key kdm1…  |  --payout-pd <hex>  |  --payout-wallet-rpc <url>
             --pd-policy window|share|fixed               (default: window, D167)
             --chain main                                 (D169)
             --proxy 127.0.0.1:9050 --peer <x>.onion:<p>  (Tor-only, D170)
             [--onion-bind … --onion-circuit-id --onion-address …]
             --stratum-bind 127.0.0.1:3333                (default [::]:3333, 0.0.0.0:3333)
             --data-dir …                                 (share store, pd index, peers)
```

It also exposes a local status API (JSON over loopback): tip, own shares in the window, expected
payout, recent pool blocks, peers. The GUI and the CLI wallet can show "P2Pool mining" from it
later.

### 8.4 Wallet

- The mining-key derivation and the lookahead `pd` table (§6.3). These go in `kd-wallet`, with
  C ABI `kd_wallet_mining_key` and `kd_wallet_set_mining_lookahead`, and the wallet RPC
  `get_mining_key`.
- Coinbase detection is unchanged (07 §7.1 step 1).
- The history groups P2Pool payouts per day so that thousands of small entries do not flood the
  UI.
- D131 consolidation already handles many small notes.

---

## 9. Consensus impact

**No change** (D171). Checks against every relevant rule:

| Rule | Limit | P2Pool worst case | OK |
|---|---|---|---|
| `MAX_COINBASE_OUTPUTS` (05 §5.1) | 1 024 | 257 miner + 4 × 128 payee = 769 | yes |
| Coinbase decoding bound (03 §3.6) | 43 103 B (1 024 outputs, 4 claims) | ≈ 9.8 KB + 21.5 KB payee section | yes |
| `extra_nonce` length | ≤ 64 B | 34 B | yes |
| `MIN_COINBASE_OUTPUT` | 10⁶ atomic per miner output | quanta ≥ 2.3·10⁹ at the tail; `Q_eff` falls back if `M < Q · 10⁶`; exact mode only with all amounts ≥ the minimum | yes |
| Block weight (`weight_h ≤ 2 · M_S`; ≤ `Z` in slow start) | 4·10⁶ WU at the floor | coinbase ≤ 157 k WU, reserved in the template budget | yes |
| Penalty | above `M_S` | templates ≤ `M_S` (as today) | none |
| Fee rules | transactions only | coinbase pays no fee | n/a |
| Header economics (`cb_total`, `payout_i`) | header-derivable | P2Pool only reads them | yes |
| `COINBASE_MATURITY`, CBQ | 60 blocks, ≤ 1 024 commitments per slot | unchanged | yes |
| `MAX_EPOCH_LEAVES` | 12·10⁶ per epoch | ≤ 180 `CL` leaves/day from P2Pool | yes |
| PoW | RandomX v2 commitment | identical; the share uses an easier local target | yes |
| No merge mining (D12) | | none | yes |

**Interaction with the epoch claims.** A pool template may claim epochs, like any template. The
payee outputs come first and the share chain checks only the miner outputs. A P2Pool block is
therefore as good a carrier of epoch claims as a solo block. No reserved seats are needed,
because 257 + 512 ≤ 1 024 holds always.

**Main-chain fingerprint.** P2Pool blocks are recognisable: the 34-byte `extra_nonce` tag and
many outputs. This is the same as in Monero and is harmless. Coinbase recipients are public
anyway.

---

## 10. Epoch aggregation and Q7

Q7 asks whether 1 % of emission plus 25 % of fees covers the cost of proving epochs (08 §8.6).
P2Pool adds work that pays no fee: two `C` units per output beyond the second.

| | per day (one chain at the bound) |
|---|---|
| Extra `CL` leaves | ≈ 180 (+ ≈ 180 inner nodes) |
| Extra proving | ≈ 9 000 single-thread core-s = 2.5 core-h (quiet-machine node times: leaf 15 core-s, inner 35 core-s); ≈ 18 min of one 32-thread job at the loaded-server S5 rate |
| For comparison | empty epoch: 23 leaves (≈ 10 min of a 16-thread job, S5); 25 000 tx/day: ≈ 15 500 leaves (≈ 26 h of a 32-thread job, S5) |
| Aggregator revenue | 1 % of base: ≈ 253 XKD/day at launch, 4.3 XKD/day at the tail, plus 25 % of fees |

**Conclusion.** At the per-day bound P2Pool costs aggregators about 1 % of the design-load
proving work. The bound does not depend on the pool's hashrate share and is reached only by
very active pools. **This is not a Q7 problem.**

Two caveats:

1. Each additional share chain (e.g. a `mini`) adds up to its own `K · 86 400 / T_S` outputs a
   day.
2. The **downstream consolidation** of payout notes costs more than the outputs themselves: up
   to about 823 `L8` leaves a day in the worst case (§5.3). Policy (b) of §6.2 and the reference
   wallet's 8-input consolidation keep that well below the worst case.

Options if the testnet shows otherwise:

- lower `Q`, or raise `T_S` or lower `K` (all P2Pool parameters, no fork);
- a consensus rule that charges coinbase outputs beyond the second, e.g. a per-output
  contribution to `agg(h)`. That is a hard fork and is **not recommended** now.

---

## 11. Security analysis

| Threat | Effect | Mitigation / status |
|---|---|---|
| **Block withholding** (submit shares, hide main blocks) | pool loses blocks; withholder loses too | undetectable in every pool design; the economic loss is the withholder's own share of those blocks |
| **Invalid main body in a share** | same as withholding when it meets the main target | §4.2: not a share rule; live shares are checked with `kradod` and the peer scored; templates of honest nodes are valid by construction |
| **Inflated `generated` / fees in the header** | would raise `M` | rule 4: header rules plus the header-derivable `M`; an inconsistent header is an invalid share |
| **Split seed grinding** | bias the lottery for sub-quantum entries | seed from `prev_id` and the parent share id, both fixed by earlier PoW (§4.5); grinding means discarding valid shares or blocks |
| **`pd` sort-position games** | none | exact marginal expectations whatever the order |
| **Share-chain majority (> 50 % of pool hashrate)** | orphan others' shares and take their credit | as Monero; the main chain is unaffected; detectable (uncle and orphan statistics in the status API) |
| **Timestamp manipulation** | skew the share difficulty | trimmed retarget; main timestamp rules (MTP, FTL 900 s); alternative-chain span check |
| **Low-difficulty side chains** | storage and CPU exhaustion | minimum difficulty, the anti-spam rule, the storage caps of §7.4 |
| **PoW-less junk** | CPU | rules 1–5 first; one light hash at most per 100 ban points |
| **Sybil / eclipse of a pool node** | censor its shares, feed it a stale tip | 8 outbound connections over separate Tor circuits, rotated; address-book buckets as 6.8; `PoolTip` comparison; a stale tip only costs its own orphans |
| **Node operator substitutes the `pd` of remote miners** | theft of their shares | single-operator model: every connection mines for the node's own payout, no login names a destination (§8.2) |
| **Harvest-now-decrypt-later of overlay traffic** | link shares to connections later | PQ TLS (`X25519MLKEM768`); Tor itself is classical (08 §8.3), as for the main network |
| **Linking shares via network origin** | undo per-window / per-share privacy | §6.5 mitigations; documented residual |
| **Main-chain reorg** | payouts in reorged blocks vanish | as for solo; shares keep their credit and are paid by later pool blocks |

---

## 12. Implementation plan

### 12.1 Components

| # | Component | Content | Effort (developer-weeks) |
|---|---|---|---|
| 1 | **Spec** | 06 §6.12 "P2Pool overlay" (non-consensus) and 07 §7.10 "P2Pool" (share chain, split, wallet policy); 02 §2.2 mining-key derivation and the `kdm`/`kdmt` HRP; 08 §8.4 row; decision log D164–D171 | 1 |
| 2 | **`kd-split`** (tiny crate) | exact and sampled split, `Q_eff`, seed → `u`; used by `kradod` and `kd-p2pool`; vectors | 0.5 |
| 3 | **`kd-p2pool` core** | `SideData`/`Share` codecs, `consensus_id`, validity rules, window, retarget, uncles, fork choice, alternative-chain sanity, store and pruning, sync state machine; integer-only, no panics on input | 2.5 |
| 4 | **Overlay networking** | on `kd-p2p` transport: ALPN, `Hello` with `consensus_id`, messages `0x70–0x77`, push relay, token buckets, bans, Tor-only dialling, onion listener with D137 limits, discovery with D140 rules, rotation | 1.5 |
| 5 | **`kradod` RPC** | `miner_split`, `coinbase_reserve`, `min_tx_age`, `check_template_header`, `validate_block_template` | 0.5 |
| 6 | **`kd-stratum` as a library** | `JobSource` trait; daemon source (unchanged behaviour); share/main target dispatch | 0.5 |
| 7 | **`krado-p2pool` binary** | config, `pd` policy and index persistence, mining key or wallet-RPC payout, status API, logs | 1 |
| 8 | **Wallet** | mining key, lookahead table, C ABI and RPC, history grouping; GUI "Mining" panel later | 1 |
| 9 | **Tests and simulation** | below | 1.5 |
| | **Total** | | **≈ 10 developer-weeks**; critical path ≈ 5–6 weeks with 2–3 parallel streams (2–3 ∥ 4 ∥ 5–6 ∥ 8) |

Order: spec and the independent reference first (the project's usual flow), then 2–3 with
vectors, then 4–7, then the devnet and testnet runs.

### 12.2 Tests

- **Unit and vectors.**
  - Split: exact sums; every output ≥ `MIN_COINBASE_OUTPUT`; ≤ `Q` outputs; remainder rule;
    `Q_eff` fallback.
  - Window: the `K · D_main` stop, the `W_MAX` cap, uncle overshoot skipping.
  - Retarget with trimming; fork choice; uncle eligibility at the depth boundaries.
  - Every share rule with a negative test.
  - Codecs: round trips and canonical-encoding rejection.
- **Independent Python reference** (`refimpl/`), as for D65 and D83: split, window, retarget,
  `consensus_id`, `side_commit` from the spec text only; cross-checked against the Rust vectors.
- **Statistical test of the sampled split.** Over 10⁶ seeds, the mean payout of every entry is
  within 3σ of its exact share, and the variance matches `q² · p(1 − p)` for sub-quantum entries.
  *Done:* `crates/kd-split/tests/sampled_stats.rs` (10⁴ seeds in every test run, 10⁶ seeds
  `#[ignore]`d). Derivation: the points `u + j·T` hit every integer of an entry's interval
  `[Q·C_{i−1}, Q·C_i)` exactly once as `u` runs over `[0, T)`, so `n_i = ⌊Q·w_i/T⌋ + X_i` with
  `X_i` Bernoulli of `p_i = frac(Q·w_i/T)`: `E[v_i] = M·w_i/T` exactly when `r = 0` (within `r`
  otherwise) and `Var[v_i] = q²·p_i(1 − p_i)` — the design's `q²·p(1−p)` for a sub-quantum
  entry, and the same formula with the fractional part for larger ones. Setup: 311 entries
  (`Q = 256`, `q = 10⁹`, weights above 2⁶⁴), ten designated entries of 0.001 … 12.5 quanta
  checked at 3σ, every other entry at 5σ (a 3σ bound on 300 entries fails about once per run
  by chance), variance tolerance from `Var[(X − p)²] = p(1−p)(1−2p)²`, plus `n_i ∈ {⌊·⌋, ⌈·⌉}`,
  `Σ n_i = Q` and the remainder rule on every seed. **Result of the 10⁶-seed run** (2026-11-20,
  branch `e2e5` on `main` historical-commit-019, 42.7 s): `r = 0`: largest `|z|` 1.73 among the designated
  entries, 2.75 among all; variance / `q²p(1−p)` 0.990 (`p` = 0.001), 1.017 (0.01), 0.998
  (0.1), 0.999 (0.25), 1.000 (0.5), 1.000 (0.77), 1.040 (0.999), 1.001 (3.3), 1.000 (12.5);
  `r = 255`: largest `|z|` 1.84 / 2.92. Pass.
- **Fuzzing.** `Share`, `SideData` and every overlay message decoder (cargo-fuzz, as the
  existing `fuzzing` branch).
- **Integration on the devnet** (build server, `private benchmark working directory (path omitted)`):
  - 3–5 `krado-p2pool` nodes, each with its own `kradod`, xmrig, or the stratum test client of
    `kd-stratum/tests`;
  - devnet minimum share difficulty 16;
  - checks: shares propagate; uncles are included; the found block pays the window exactly; a
    restarted node syncs the share chain; a node with a different chain name is refused at
    `Hello`; a pruned share is completed; `submit_block` paths work; a main reorg is survived.
- **Adversarial integration.** A peer sends invalid PoW, a wrong split, an inflated `generated`,
  a low-difficulty fork, an orphan flood or an oversized share; each is banned or dropped,
  without unbounded memory.
- **Tor runs.** The same devnet with all nodes as onion services through local Tor daemons.
  Measure share propagation, uncle and orphan rates and job latency, and validate the 30 s
  choice (§4.7).
- **Simulation** (`scripts/sim/p2pool.py`, event-driven).
  - Inputs: hashrate distributions (one whale; 100 small miners), propagation latencies of
    0.5–5 s, `T_S ∈ {10, 20, 30, 60}`, `f ∈ {1 %, 5 %, 50 %}`.
  - Outputs: payout variance per miner over a month, orphan rate, outputs per block and per
    day (checks the bound of §4.4), notes per miner per day for policies (a)–(c).
  - *Implementation prepared, month-long server matrix pending (2026-11-23):*
    [`../benchmarks/p2pool-simulation.md`](../benchmarks/p2pool-simulation.md) specifies the
    stationary fixed-difficulty model, assumptions, seeds, matrix and self-checks. It
    separates main-block propagation from share propagation and does not substitute for
    measured Tor runs. Monthly payout variance is computed between independent seeds;
    daily counts are compared with nominal/expected budgets, not a deterministic Poisson
    cap. The report also records a three-destination counterexample to the current-span
    rotation's withdrawn universal two-destination bound (owner erratum D203), without
    changing the policy.
- **Epoch aggregation.** One devnet epoch with P2Pool blocks of 257 outputs, proven by
  `krado-aggregator`, measures the `CL` leaf count and time against §5.
  *Done* with the consensus `EPOCH_LEN` = 720 instead of a devnet epoch (the leaf count depends
  on the epoch length): `crates/kd-epoch/tests/native_packing.rs`
  `p2pool_blocks_of_257_outputs` (leaf counts, every test run) and
  `crates/kd-aggregator/tests/bench_epoch.rs` with `BENCH_P2POOL=k` (real V1 node proofs of a
  synthetic epoch 1 without transactions in which `k` blocks carry a 257-output coinbase,
  maturing inside the epoch). **Leaf count:** a 257-output block puts 255 `C` units in its own
  block and 255 in the block 60 later: **8 `CL` leaves** (64 + 64 + 64 + 63 twice), plus 0–2 extra
  `BL` leaves because each `C` run cuts the `B` run around it; an epoch of empty blocks has 23
  `BL` leaves, with one P2Pool block 24 `BL` + 8 `CL` = 32, with eight 32 `BL` + 64 `CL` = 96 (22
  P2Pool blocks a day, the bound of §5.3, give 176 `CL` leaves). **Time** (2026-11-20, `e2e5`
  historical-commit-060, build server: 36-vCPU VM, Xeon E5-2695 v4, shared, load 18–28; one job of 32 threads,
  `-C target-cpu=native`, Poseidon1 node proofs, key cache): `CL` leaf 2.75–2.84 s, the same as
  a `BL` leaf (2.80–2.81 s); inner nodes 8.7–9.7 s; whole transition tree 315 s (`k` = 0, 47
  node proofs), 400 s (`k` = 1, 63), 1 146 s (`k` = 8, 192): **≈ 85–104 s per P2Pool block**
  on one 32-thread job (≈ 9 leaves and 9 inner nodes), i.e. ≈ 2 700–3 300 thread-seconds, about 7–8×
  the 400 single-thread core-seconds estimated in §5.2 from the S5 rates (Poseidon2 node proofs,
  54-core host): every node proof is ≈ 1.5× slower since D191 and an inner node costs ≈ 3 leaves.
  The bound of §5.3 (≈ 180 `CL` leaves a day) is ≈ 35 min of one 32-thread job a day on this
  machine. Largest node proof 1 585 984 B; peak RSS 8.6 / 9.3 / 11.7 GB. Log:
  `docs/benchmarks/epoch-aggregation-raw/pp9-p2pool-bench.log`.

### 12.3 Calibrate on the testnet

- Share propagation over Tor, which decides `T_S`.
- Uncle and orphan rates, which decide `UNCLE_PENALTY`.
- Real miner counts, which decide `Q` and policy (b) versus (c).
- Aggregation load and consolidation volume from P2Pool payouts (Q7).

---

## 13. Owner decisions

Every item below is a proposal. A recommendation is marked **(rec.)**.

**D164 — Architecture.**
- (a) **(rec.)** A separate `krado-p2pool` process with its own share-chain overlay on the
  kd-p2p transport (ALPN `krado-pool/1`), next to an unmodified `kradod` that gets two RPC
  extensions. This is Monero's split; it keeps pool logic and traffic off full nodes, and it
  reuses the post-quantum TLS, Tor, onion and ban code.
- (b) P2Pool built into `kradod` as a service. One process, but every full node binary carries
  pool code, and the node's main identity and onion address sit next to its pool activity.
- (c) Shares carried as new message types on the main P2P network. No separate peer graph, but
  every full node relays shares, and the main network's resource bounds get a new class of
  traffic.

**D165 — Share-chain parameters.**
- (a) **(rec.)** `T_S = 30 s`, `K = 2`, `W_MAX = 2160`, uncle depth 3, ≤ 4 uncles, penalty 10 %,
  minimum difficulty 100 000 (devnet 16). Over Tor about 7–17 % uncles, ≤ 5 760 payout
  outputs a day.
- (b) Monero main: `T_S = 10 s`, penalty 20 %. About 3 times finer shares for small miners, but
  about 20–50 % uncles and orphans over Tor and ≤ 17 280 outputs a day.
- (c) `T_S = 20 s`: in between.
- (d) `T_S = 60 s`: few orphans, but small miners rarely find shares.

**D166 — Payout split and output bound.**
- (a) **(rec.)** Exact proportional split when the window has ≤ `Q` payees, otherwise
  systematic sampling of `Q = 256` quanta. ≤ 257 miner outputs per block structurally, unbiased
  expectations, no dust.
- (b) The same with `Q = 128`. Half the per-block worst case (≈ 4.9 KB, 4 `CL` leaves), more
  lottery variance for miners below 1/128 of the window.
- (c) The same with `Q = 512`. Lowest variance, still within 1 024 with four full claims
  (512 + 512), but ≈ 19.5 KB coinbases.
- (d) No rounding; instead the window is truncated at `Q` distinct `pd`s (Monero-like exact
  payouts). Per-share `pd`s then shrink everyone's window, and the bound depends on miner
  behaviour.

**D167 — Payout destinations and privacy.**
- Default rotation policy:
  - (a) fixed `pd`;
  - (b) **(rec.)** a fresh `pd` per window (the current-span rule; no hard two-live-pd bound,
    corrected by owner erratum D203);
  - (c) a fresh `pd` per share (opt-in `--pd-per-share`).

  (c) gives the most on-chain unlinkability, but up to about 16 times more notes for large
  miners, hence consolidation fees, chain bytes and aggregation. (b) links a miner's shares
  only within about 1–2 windows.
- Source of the `pd`s:
  - (i) **(rec.)** a new wallet-level **mining key** `ok_a ‖ mine_a` (02 §2.2 addition,
    HRP `kdm`/`kdmt`), which derives only the mining `pd` sequence, with a 10 000-entry wallet
    lookahead;
  - (ii) fresh subaddresses from the wallet RPC (as D124; KEM keys per `pd`, a wallet RPC must
    run);
  - (iii) explicit `pd`s only.
- Remote stratum logins with their own payout: **(rec.)** off by default, opt-in as "trusted
  node".

**D168 — Scope of share validity.**
- (a) **(rec.)** Share-chain rules are header-derivable: main header rules except PoW, the miner
  total from headers, `tx_root` from the coinbase and txids, the exact split, and the share
  PoW. Main-body validity is checked for live shares as policy (log and score), not as a rule.
  This is deterministic across honest nodes and makes sync cheap. An invalid body equals
  withholding, which no pool prevents.
- (b) Full main-block validity, except PoW, as a share rule via `kradod`. This rejects broken
  templates outright, but validity then depends on the node's mempool and witnesses (splits
  between honest nodes) and on historical state during sync.

**D169 — Share chains at launch.**
- (a) **(rec.)** One chain, `main`. The chain name is part of `consensus_id`, so a `mini` is a
  parameter change later with no code, added when hashrate makes small miners' shares too
  rare.
- (b) `main` and `mini` from the start, as Monero. This splits the young testnet's small
  hashrate and doubles the daily output bound.

**D170 — Network policy.**
- (a) **(rec.)** Tor-only on testnet and mainnet: onion peers, an optional onion listener with
  D137 limits, overlay-only discovery with D140 rules, an onion address separate from
  `kradod`'s and never inside shares, outbound connections rotated every 30 min. Clearnet only
  on devnets.
- (b) Also allow clearnet peers (Monero-like). Lower latency and fewer uncles, but the share
  origin is IP-linkable, against the Tor-only public network.

**D171 — Consensus.**
- (a) **(rec.)** No consensus change. All limits hold (§9), and the aggregation cost is ≈ 1 % of
  the design load (§10). Re-evaluate after the testnet.
- (b) A per-output aggregation charge for coinbase outputs beyond the second, paid into
  `agg(h)`. This is a hard fork; it would make P2Pool pay its own aggregation, but it is not
  needed at the computed scale.

---

## 14. Open questions

1. Share propagation and orphan rate over Tor. These decide `T_S` (§4.7) and are to be measured
   on the devnet Tor run before the testnet.
2. Whether `validate_block_template` for live shares (§4.2) is worth its RPC load at 30 s
   shares, or whether it should run only for shares that come close to the main target.
3. Mining-key encoding and HRP (`kdm`/`kdmt`). This needs an `01 §1.6` entry and a checksum
   label (D103/D108 style).
4. Whether the GUI should start `krado-p2pool` itself ("one-click P2Pool"), as Feather/Monero
   GUI do with p2pool, or only show its status.
5. Whether the reference daemon's own built-in miner (`--mine`) should be able to mine for a
   local `krado-p2pool` (a `JobSource` in-process), for users without xmrig.
