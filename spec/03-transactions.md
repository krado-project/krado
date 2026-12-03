# 03 — Notes, channels and transactions

## 3.1 Note

| Field | Type | Notes |
|---|---|---|
| `pd` | digest | payment destination (02 §2.2) |
| `v` | u64 | value in atomic units (10^-12 coin) |
| `rho` | digest | unique per note, derived from transaction data |
| `rcm` | digest | commitment randomness |

```
cm = H(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm)        wide digest, 40 bytes, on chain
nf = H(DS_NF, nk ‖ rho)                          digest, 32 bytes, on chain when spent
```

`rcm` of channel outputs is derived from the channel secret `K` (§3.2), so the hiding of `cm` is exactly as strong as the secrecy of `K` — the same assumption that protects `enc_v`.

### rho

- Transaction output `j`: `rho = H(DS_RHO, nf_0 ‖ [j])`, where `nf_0` is the first nullifier of the transaction. Nullifiers are globally unique (consensus), hence `rho` is unique and so is every future nullifier. The circuit enforces this derivation (04).
- Coinbase output `k` at height `h`: `rho = H(DS_CBRHO, limbs(h) ‖ [k])`.

## 3.2 Channels

A **channel** is a 32-byte secret `K` shared by a payer and a recipient, plus a counter `n` (u32). Every broadcast payment over a channel uses a new counter value (07 §7.3).

```
tag_n   = KDF("tag", K, n, 8)                        8 bytes, on chain
mask    = KDF("out-mask", K, n, rho, 8)
rcm     = KDF_F("out-rcm", K, n, rho, 8)
enc_v   = u64le(v) XOR mask                          8 bytes, on chain
```

The recipient indexes tags in a hash table (07 §7.1). On a hit it reads `rho` from the transaction, derives `mask` and `rcm`, decrypts `v` and **verifies** `cm`. This check is also the integrity check of `enc_v`.

The tag is only a lookup hint. A wallet holding `T` expected tags sees a false positive with probability `T / 2^64` per output, discarded by the `cm` check.

| Channel kind | `K` | Who knows `K` |
|---|---|---|
| Contact | `KDF("contact", ss, 32)` from the first-contact KEM | payer and recipient |
| Deposit | `dep_{a,j}` from the deposit address | recipient and whoever has the address |
| Self (change) | `self_a` (outgoing key, 02 §2.2) | owner (FVK) only |

Channels are unidirectional: a contact channel A→B is unrelated to any channel B→A.

**Counter bound** (wallet rule, not consensus; D190): wallets never build a payment output — nor an authorized account's change — on a counter `n ≥ MAX_CHANNEL_COUNTER = 2^20`, and signers refuse one (07 §7.3, §7.14); a recipient's deep scan covers every counter below it (07 §7.1). Consensus accepts any `u32`: a payer that ignores the rule only hides its own payment from the payee's normal scan.

**Uniqueness requirement.** `(K, n)` MUST never be used in two different broadcast transactions, even if one of them never confirms: a rebuilt transaction spending the same notes has the same `nf_0`, hence the same `rho`, and with the same `n` it would reuse `mask` and leak `v₁ XOR v₂`.

## 3.3 First contact

To pay a full address `(pd, xwing_pk)` without an existing channel:

```
r         = 32 bytes from the OS CSPRNG
eseed     = KDF("encaps", out_a, nf_0, j, SHA3-256(FullAddress), r, 64)   # plain (unlabelled) SHA3-256 of the 1248-byte address
(ct, ss)  = XWing.EncapsDerand(xwing_pk, eseed)
K         = KDF("contact", ss, 32)
n         = 0
```

`out_a` is the outgoing root of the paying account, `nf_0` the first nullifier of this transaction, `j` the output index. Fresh randomness `r` guarantees that `eseed` never repeats, even when a transaction is rebuilt from the same inputs or the same `nf_0` is used towards a different recipient. Repeating `eseed` across recipients would be fatal: a recipient who decapsulates learns the ML-KEM message and could compute the ML-KEM part of another recipient's secret. Binding `out_a` and the address keeps a bad RNG from producing repeated `eseed` across wallets or recipients. The wallet stores `eseed` per first-contact output (needed for payment proofs, 07 §7.5).

The output carries `ct` in addition to the normal fields. The recipient trial-decapsulates every first-contact ciphertext with each of its subaddress keys and accepts when `tag_0` derived from the result equals the output tag **and** `cm` verifies; it then registers the contact channel. ML-KEM implicit rejection makes a wrong key produce a random `K`, which fails the checks.

Later payments from the same payer to the same subaddress use `n = 1, 2, …` without a ciphertext. If the payer loses channel state (e.g. restore from seed without its contact list), it makes a new first contact; recipients support any number of channels per subaddress.

## 3.4 Output encoding

```
Output (plain)          = cm (40) ‖ tag (8) ‖ enc_v (8)                   56 bytes
Output (first contact)  = cm (40) ‖ tag (8) ‖ enc_v (8) ‖ ct (1120)     1176 bytes
```

Change outputs use the self channel and `pd_int`, so all plain outputs look alike.

## 3.5 Transaction

```
Tx {
  version         : u8   = 1
  kind            : u8   bit 0     shape: 0 = 2→2, 1 = 8→2
                         bit 1     output 0 is first contact
                         bit 2     output 1 is first contact
                         bit 3     MUST be 0 (was "registry record present", removed by D132)
                         bits 4–5  fee tier index into FEE_TIERS
                         bits 6–7  MUST be 0
  anchor          : u8   anchor_height mod 256
  nullifiers      : [32 B; n_in]          n_in = 2 or 8
  outputs         : [Output; 2]
}
```

- **Anchor.** The anchor height is the unique `h' ∈ [max(0, h − ANCHOR_WINDOW), h − 1]` with `h' ≡ anchor (mod 256)`, where `h` is the height of the including block. It is unique because `ANCHOR_WINDOW < 256`; if no such `h'` exists the transaction is invalid.
- **Fee.** There is no fee field. The fee is implied: `fee = FEE_TIERS[tier] · F_min(anchor_height) · nominal_weight(kind)` (05 §5.8). Every wallet pays an identical fee for an identical tier.

Sizes:

| Shape / content | Bytes | Nominal weight (05 §5.8, v1 parameters) |
|---|---|---|
| 2→2, plain outputs | 3 + 64 + 112 = **179** | 81 712 |
| 2→2, one first contact | **1 299** | 99 632 |
| 8→2, plain outputs | **371** | 91 543 |

The largest transaction is an 8→2 transaction with two first-contact outputs: 3 + 256 + 2 · 1 176 = 2 611 bytes.

There is no memo, no extra field and no transparent component.

**Dummy inputs.** A wallet with a single note fills the second input with a dummy of value 0 (04 §4.3). Its nullifier is indistinguishable from a real one.

### Transaction id and witness

```
txid    = SHA3-256("krado/v1/txid"  ‖ serialize(Tx))
Witness {
  n_proofs : u8                                         v1: MUST be 1
  proofs   : [ (system_id: u8, len: varint, bytes) ; n_proofs ]
}
wtxid   = SHA3-256("krado/v1/wtxid" ‖ serialize(Tx) ‖ serialize(Witness))
```

`txid` is a public input of the proof (04), so the proof authorises exactly this transaction, including tags, ciphertexts and fee tier. It is also the message of the authorization signature of owner type 1 (02 §2.8, 04 §4.2, D151): the signer signs `txid`, which it recomputes from the transaction (07 §7.14). `system_id = 1` is the v1 transaction circuit; other ids are reserved for a second independent circuit (D10).

The block commits to the exact witnesses through `witness_root` (05 §5.2). A block is invalid if any committed witness fails to verify. Before relay, transactions are identified by `txid` and `wtxid`.

## 3.6 Coinbase

```
Coinbase {
  version      : u8      = 1
  height       : varint  MUST equal the block height
  n_out        : varint  0 ≤ n_out ≤ MAX_COINBASE_OUTPUTS
  outputs      : [ (pd: 32 B, v: varint) ; n_out ]
  n_claims     : u8      MUST equal k_h, the number of epochs the block claims (05 §5.7); ≤ MAX_EPOCH_PROOFS_PER_BLOCK
  claims       : [ n_leaves: varint, 1 ≤ n_leaves ≤ 2^23 ; n_claims ]
  extra_nonce  : u8 length ≤ 64, then bytes
}
```

The decoding rules of the claims section (D82, D83): `n_claims ≤ MAX_EPOCH_PROOFS_PER_BLOCK`, every `n` a u64 varint with `1 ≤ n ≤ 2^23` (the leaf counts `I_24` can cover; every valid epoch has `n(E) < 2^23`, 05 §5.10; D94); a coinbase violating them is malformed (a decoding failure). `n_claims = k_h` is a body rule (05 §5.4).

`n_claims` and `claims` (D76, D80, D83) record, for each claimed epoch proof, the leaf count `n` of its transition tree; it fixes the number `P(n) ≤ MAX_EPOCH_PAYEES` of payee positions of claim `i` and their work units (04 §4.5.7). The payout destinations of the positions are those of payee group `i` among the outputs, one output per position in positional order (05 §5.7), so the positional payee list is published permanently without storing a `pd` twice. Together with the payee outputs they form the coinbase's **payee section**, whose weight is covered by `EPOCH_PROOF_WEIGHT` (05 §5.8). A leaf count outside its bounds is a decoding failure. Decoding bound: 43 103 bytes (1 024 outputs, 4 claims).

Coinbase outputs are **public notes**: `pd` and `v` are visible. `rho` (§3.1) and `rcm = H(DS_CBRCM, limbs(h) ‖ [k])` are computable by everyone, so every node computes `cm` itself and no `cm` is stored. A P2Pool-style payout to hundreds of miners costs ~40 bytes per miner, and pool participants can verify payouts. Every `pd` MUST be canonical and every miner output MUST have `v ≥ MIN_COINBASE_OUTPUT` (05 §5.7), so that coinbases cannot cheaply fill the note tree. In a block that claims `k_h` epochs the first outputs are the **payee outputs**: for each claim `i` in order, one output per payee position of the epoch proof's positional list (also where positions share a `pd`), paying that position's share of `payout_i` (05 §5.7, §5.10); they are exempt from `MIN_COINBASE_OUTPUT` and may have `v = 0`. The coinbase commitments enter the coinbase-maturity queue of the state and the note tree after `COINBASE_MATURITY` blocks (05 §5.3).

Once spent, a coinbase note is as private as any other note: its nullifier depends on `nk`, which only the owner knows.

The miner discovers its coinbase notes by matching `pd` against the `pd` values of its own subaddresses (O(1)). Miners SHOULD use a dedicated subaddress for mining.

The genesis block is fully determined by announced parameters (05 §5.11).
