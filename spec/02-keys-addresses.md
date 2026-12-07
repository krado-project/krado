# 02 — Keys and addresses

## 2.1 Seed

The seed is **26 words** from the BIP-39 English list (11 bits per word) and carries **256 bits of entropy** (Grover search ~2^128; D341), a wallet **birthday** and **feature bits**.

| Field | Bits |
|---|---|
| entropy | 256 |
| birthday: months since genesis, `floor((t − GENESIS_TIME) / 2 629 746)` | 10 |
| features / version | 3 |
| checksum: first 17 bits of `SHA3-384("krado/v1/seed-checksum" ‖ payload)` | 17 |
| **total** | **286 bits = 26 words** |

Bit layout: `payload = entropy (256) ‖ birthday (10) ‖ features (3)` = 269 bits, MSB-first. `payload_bytes` = the 269 bits packed MSB-first into 34 bytes with the last 3 bits zero; the checksum is computed over `payload_bytes`. The 286-bit string `payload ‖ checksum` is split into 26 groups of 11 bits, MSB-first, each indexing the BIP-39 English wordlist. v1 decoders reject `features ≠ 0` and any word count other than 26 (the 24-word phrases of the earlier format are not accepted; no network used them).

An optional passphrase MAY be applied: `master = KDF("master", entropy (32 bytes), NFKD(passphrase) as UTF-8, 64)` (Unicode NFKD normalisation, as in BIP-39). Words are matched exactly in lower case (no abbreviations). Without a passphrase the empty string is used. The birthday is not secret and is not an input to `master`.

## 2.2 Key hierarchy

```
master (64 B)
├── sk_a        = KDF_F("spend", master, a, 9)                spending key of account a (a digest, 01 §1.1)
│   ├── ak_a    = H(DS_AK, sk_a)                              authorization key (not secret by itself)
│   └── nk_a    = H(DS_NK, sk_a)                              nullifier key
│       └── ok_a = H(DS_OK, [owner_type = 0] ‖ ak_a ‖ nk_a)   owner key (a wide digest, D338)
├── view_a      = KDF("view", master, a, 32)                   incoming view root of account a
│   ├── d_{a,i}       = KDF_F("div", view_a, i, 4)             diversifier of subaddress i
│   ├── kemseed_{a,i} = KDF("kem", view_a, i, 32)              X-Wing key seed of subaddress i
│   ├── dep_{a,j}     = KDF("deposit", view_a, j, 32)          secret of deposit address j
│   ├── ddiv_{a,j}    = KDF_F("deposit-div", view_a, j, 4)     diversifier of deposit address j
│   └── mine_a        = KDF("mining", view_a, 32)               mining key root (2.7)
│       └── mdiv_{a,j} = KDF_F("mining-div", mine_a, j, 4)    diversifier of mining destination j
└── out_a       = KDF("out", master, a, 32)                    outgoing root of account a
    ├── self_a        = KDF("self", out_a, 32)                 change (self) channel secret
    └── d_int_a       = KDF_F("internal-div", out_a, 4)        diversifier of the internal (change) destination
```

`a`, `i`, `j` are u32. Account 0, subaddress 0 is the **primary address**. The KDF labels `auth-nsk`, `auth-sign` and `auth-rho` derived the secrets of owner type 1; they are retired with it (D390) and MUST NOT be reused. `out_a` is also an input of first-contact encapsulation randomness (03 §3.3).

### Payment destination

```
pd     = H(DS_PD, ok ‖ d)            for subaddress / deposit diversifiers
pd_int = H(DS_PD, ok ‖ d_int_a)      destination of change outputs (never shown as an address)
```

A note commits to `pd`. Different diversifiers give unlinkable `pd` values for the same owner.

`ok` and `pd` are **wide digests** (13 elements, 52 bytes; D338, D369). `nk` reaches a note only through `ok` and `pd` (04 §4.2, constraints 2–5), so two key sets of one owner with `nk ≠ nk'` and one `ok` (or one `pd`) would open one note commitment with two different nullifiers, i.e. a double spend; this is a collision, not a preimage, of `ok` or `pd` (08 §8.2). With 8-element digests it cost ~2^124 classical and ~2^99 quantum (CNS); 13 elements give ~2^201 classical, ~2^161 CNS and ~2^134 BHT (01 §1.2, D369; 11 elements gave ~2^170 and ~2^136 CNS).

### Owner types

`owner_type` is the first element absorbed into `ok`.

| Type | Meaning | Status |
|---|---|---|
| 0 | key: spender proves knowledge of `sk` | **active** |
| 1 | authorized (a signer separate from the prover; D151, removed by D390) | reserved |
| 2 | m-of-n | reserved |

The circuit computes `ok = H(DS_OK, [0] ‖ ak ‖ nk)` for every input with the owner-type element fixed to the constant 0 (04 §4.2, constraint 2): consensus accepts only type 0 (D11, D390). Types 1 and 2 are reserved; using one needs a new transaction circuit. A full viewing key or a wallet file with an owner type other than 0 is refused (2.8, 07 §7.13). A `pd` is opaque, so nobody can tell whether it was derived from an `ok` with `t ≠ 0`; a note paid to such a `pd` cannot be spent, because an input opens it only with a type-0 preimage of that `ok` (01 §1.1).

## 2.3 Viewing keys

| Key | Contents | Capabilities |
|---|---|---|
| Incoming viewing key (IVK) | `view_a`, `ok_a` | detect and decrypt payments **received from others** (subaddresses, deposit addresses); derive all addresses. Does **not** see change, outgoing payments or spends. |
| Full viewing key (FVK) | IVK + the owner type `t = 0`, `out_a`, `ak_a`, `nk_a` (encoding 2.8) | + change outputs, nullifiers (spends), and the total value sent by each transaction (inputs − change − fee). Recipients and per-output values of *outgoing first contacts* (and later payments on those contact channels) are visible only with the wallet's stored contact list / `eseed`s, because first-contact randomness includes fresh RNG output (03 §3.3) |
| Mining key (2.7) | `ok_a`, `mine_a` | derive the mining destinations `pd_{a,j}` of 2.7 (and so recognise payouts to them, which are public coinbase outputs); nothing else: no other address, no incoming payment, no spend |
| Spending key | `sk_a` | spend |

Neither viewing key can spend (that needs `sk`).

## 2.4 Full address (subaddress)

```
FullAddress = pd_{a,i} (52 B) ‖ xwing_pk_{a,i} (1216 B)          1268 bytes
```

Encoded with HRP `kdf` with an 8-byte checksum inside the jumbled payload (01 §1.6; 2 052 characters); intended for QR codes and payment URIs. Every subaddress is independent (different `pd`, different KEM key), so two subaddresses of one wallet are unlinkable.

Scanning cost grows linearly with the number of subaddresses: every first-contact ciphertext is trial-decapsulated with every subaddress key. Wallets SHOULD keep at most a few thousand active subaddresses per account. Services that need millions of payment identifiers use deposit addresses.

## 2.5 Deposit address

```
DepositAddress = pd'_{a,j} (52 B) ‖ dep_{a,j} (32 B)          84 bytes,   pd' = H(DS_PD, ok ‖ ddiv_{a,j})
```

Encoded with HRP `kdd` with the 8-byte payload checksum (01 §1.6; 158 characters). A deposit address *is* a channel secret (03 §3.2): no KEM, O(1) detection, unlimited count.

**Disclosure property (normative warning for wallets):** anyone who learns a deposit address can recognise incoming payments to it and their values (not spends, not other addresses). Deposit addresses are meant for a single payer each (e.g. one exchange customer). Wallet UIs MUST label them accordingly.

## 2.6 Short address and registry (removed)

There is no short address and no on-chain address registry (D132, user decision: removed before the testnet; superseding D28, D102 and their sub-decisions). An address is given to a payer as its full encoding (2.4, e.g. as a QR code or a payment URI) or as a deposit address (2.5). The HRPs `kds` / `kdst` and the SHA3 label `registry` are retired and reserved (01 §1.3, §1.6).

## 2.7 Mining key

Wallet-level derivation for P2Pool payouts (D167; not consensus, no circuit change). A P2Pool node needs a fresh payout destination for every PPLNS window (06 §6.12, 07 §7.12) without holding the wallet's view or spending keys, and the wallet must find the payouts after a restore from the seed:

```
mine_a     = KDF("mining", view_a, 32)                       mining key root of account a
mdiv_{a,j} = KDF_F("mining-div", mine_a, j, 4)               j = 0, 1, 2, … (u32)
pd_{a,j}   = H(DS_PD, ok_a ‖ mdiv_{a,j})                     mining destination j of account a
MiningKey  = ok_a (52 B) ‖ mine_a (32 B)                     84 bytes
```

`pd_{a,j}` is an ordinary payment destination of account `a` (2.2): a note paid to it is spent like any other. The mining key is encoded with HRP `kdm` (testnet `kdmt`) as a long encoding with the payload checksum (01 §1.6; 158 characters); decoders check that `ok_a` is canonical. Its holder can compute the sequence `pd_{a,0}, pd_{a,1}, …` and nothing else: without `view_a` it cannot derive subaddresses, deposit addresses or channel secrets, so it cannot see any other incoming payment, and without `sk_a` it cannot spend. Leaking it links the account's mining payouts to each other (they are public coinbase outputs anyway), nothing more. To show a single payout to a third party, the owner reveals `(ok_a, mdiv_{a,j})`, which anyone checks against `pd_{a,j}`; undisclosed destinations stay unlinkable because `mdiv` is pseudorandom.

## 2.8 Owner type in the full viewing key

The FVK is encoded as `kdx` = `[t] ‖ view_a ‖ out_a ‖ ak_a ‖ nk_a` (137-byte payload, 145 bytes encoded, 01 §1.6, D172, D342) with the owner-type byte `t = 0`; the decoder computes `ok_a = H(DS_OK, [0] ‖ ak_a ‖ nk_a)` and rejects every other value of `t` (1 and 2 are reserved, D390). Owner type 1 (authorized accounts with a separate signer, D151) was removed before publication (D390); its KDF labels `auth-nsk`, `auth-sign` and `auth-rho` are retired (2.2).
