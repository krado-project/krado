# 02 — Keys and addresses

## 2.1 Seed

The seed is **24 words** from the BIP-39 English list (11 bits per word) and carries **240 bits of entropy** (Grover search ~2^120), a wallet **birthday** and **feature bits**.

| Field | Bits |
|---|---|
| entropy | 240 |
| birthday: months since genesis, `floor((t − GENESIS_TIME) / 2 629 746)` | 10 |
| features / version | 3 |
| checksum: first 11 bits of `SHA3-256("krado/v1/seed-checksum" ‖ payload)` | 11 |
| **total** | **264 bits = 24 words** |

Bit layout: `payload = entropy (240) ‖ birthday (10) ‖ features (3)` = 253 bits, MSB-first. `payload_bytes` = the 253 bits packed MSB-first into 32 bytes with the last 3 bits zero; the checksum is computed over `payload_bytes`. The 264-bit string `payload ‖ checksum` is split into 24 groups of 11 bits, MSB-first, each indexing the BIP-39 English wordlist. v1 decoders reject `features ≠ 0`.

An optional passphrase MAY be applied: `master = KDF("master", entropy (30 bytes), NFKD(passphrase) as UTF-8, 64)` (Unicode NFKD normalisation, as in BIP-39). Words are matched exactly in lower case (no abbreviations). Without a passphrase the empty string is used. The birthday is not secret and is not an input to `master`.

## 2.2 Key hierarchy

```
master (64 B)
├── sk_a        = KDF_F("spend", master, a, 8)                spending key of account a
│   ├── ak_a    = H(DS_AK, sk_a)                              authorization key (not secret by itself)
│   └── nk_a    = H(DS_NK, sk_a)                              nullifier key
│       └── ok_a = H(DS_OK, [owner_type = 0] ‖ ak_a ‖ nk_a)   owner key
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

`a`, `i`, `j` are u32. Account 0, subaddress 0 is the **primary address**. `out_a` is also an input of first-contact encapsulation randomness (03 §3.3).

### Payment destination

```
pd     = H(DS_PD, ok ‖ d)            for subaddress / deposit diversifiers
pd_int = H(DS_PD, ok ‖ d_int_a)      destination of change outputs (never shown as an address)
```

A note commits to `pd`. Different diversifiers give unlinkable `pd` values for the same owner.

### Owner types

`owner_type` is the first element absorbed into `ok`.

| Type | Meaning | Status |
|---|---|---|
| 0 | key: spender proves knowledge of `sk` | **active** |
| 1 | authorized (D151): `ok = H(DS_OK, [1] ‖ A ‖ nk)`, `nk = H(DS_NK, nsk)`; a spend requires knowledge of `nsk` **and** an in-circuit hash-based signature on `txid` under the auth root `A` (2.8, 04 §4.2) | **active** |
| 2 | m-of-n: `A` commits to a key set and a threshold | reserved |

The circuit computes `ok = H(DS_OK, [t] ‖ X ‖ nk)` for every input with a private type flag `t ∈ {0, 1}` and `X = ak` (`t = 0`) or the transaction's auth root `A` (`t = 1`). Outputs commit only to `pd`, and every transaction carries one signature slot (real or dummy, 04 §4.3), so the owner type of a recipient or of a spent note is never visible on chain.

## 2.3 Viewing keys

| Key | Contents | Capabilities |
|---|---|---|
| Incoming viewing key (IVK) | `view_a`, `ok_a` | detect and decrypt payments **received from others** (subaddresses, deposit addresses); derive all addresses. Does **not** see change, outgoing payments or spends. |
| Full viewing key (FVK) | IVK + the owner type `t`, `out_a`, `X_a`, `nk_a` with `X_a = ak_a` (`t = 0`) or the auth root `A_a` (`t = 1`, 2.8) | + change outputs, nullifiers (spends), and the total value sent by each transaction (inputs − change − fee). Recipients and per-output values of *outgoing first contacts* (and later payments on those contact channels) are visible only with the wallet's stored contact list / `eseed`s, because first-contact randomness includes fresh RNG output (03 §3.3) |
| Mining key (2.7) | `ok_a`, `mine_a` | derive the mining destinations `pd_{a,j}` of 2.7 (and so recognise payouts to them, which are public coinbase outputs); nothing else: no other address, no incoming payment, no spend |
| Spending key | `sk_a` | spend |

Neither viewing key can spend (that needs `sk`).

## 2.4 Full address (subaddress)

```
FullAddress = pd_{a,i} (32 B) ‖ xwing_pk_{a,i} (1216 B)          1248 bytes
```

Encoded with HRP `kdf` with an 8-byte checksum inside the jumbled payload (01 §1.6; 2 020 characters); intended for QR codes and payment URIs. Every subaddress is independent (different `pd`, different KEM key), so two subaddresses of one wallet are unlinkable.

Scanning cost grows linearly with the number of subaddresses: every first-contact ciphertext is trial-decapsulated with every subaddress key. Wallets SHOULD keep at most a few thousand active subaddresses per account. Services that need millions of payment identifiers use deposit addresses.

## 2.5 Deposit address

```
DepositAddress = pd'_{a,j} (32 B) ‖ dep_{a,j} (32 B)          64 bytes,   pd' = H(DS_PD, ok ‖ ddiv_{a,j})
```

Encoded with HRP `kdd` with the 8-byte payload checksum (01 §1.6; 126 characters). A deposit address *is* a channel secret (03 §3.2): no KEM, O(1) detection, unlimited count.

**Disclosure property (normative warning for wallets):** anyone who learns a deposit address can recognise incoming payments to it and their values (not spends, not other addresses). Deposit addresses are meant for a single payer each (e.g. one exchange customer). Wallet UIs MUST label them accordingly.

## 2.6 Short address and registry (removed)

There is no short address and no on-chain address registry (D132, user decision: removed before the testnet; superseding D28, D102 and their sub-decisions). An address is given to a payer as its full encoding (2.4, e.g. as a QR code or a payment URI) or as a deposit address (2.5). The HRPs `kds` / `kdst` and the SHA3 label `registry` are retired and reserved (01 §1.3, §1.6).

## 2.7 Mining key

Wallet-level derivation for P2Pool payouts (D167; not consensus, no circuit change). A P2Pool node needs a fresh payout destination for every PPLNS window (06 §6.12, 07 §7.12) without holding the wallet's view or spending keys, and the wallet must find the payouts after a restore from the seed:

```
mine_a     = KDF("mining", view_a, 32)                       mining key root of account a
mdiv_{a,j} = KDF_F("mining-div", mine_a, j, 4)               j = 0, 1, 2, … (u32)
pd_{a,j}   = H(DS_PD, ok_a ‖ mdiv_{a,j})                     mining destination j of account a
MiningKey  = ok_a (32 B) ‖ mine_a (32 B)                     64 bytes
```

`pd_{a,j}` is an ordinary payment destination of account `a` (2.2): a note paid to it is spent like any other. The mining key is encoded with HRP `kdm` (testnet `kdmt`) as a long encoding with the payload checksum (01 §1.6; 126 characters); decoders check that `ok_a` is canonical. Its holder can compute the sequence `pd_{a,0}, pd_{a,1}, …` and nothing else: without `view_a` it cannot derive subaddresses, deposit addresses or channel secrets, so it cannot see any other incoming payment, and without `sk_a` it cannot spend. Leaking it links the account's mining payouts to each other (they are public coinbase outputs anyway), nothing more. To show a single payout to a third party, the owner reveals `(ok_a, mdiv_{a,j})`, which anyone checks against `pd_{a,j}`; undisclosed destinations stay unlinkable because `mdiv` is pseudorandom.

## 2.8 Authorized accounts (owner type 1)

An authorized account separates the right to **prove** a spend from the right to **authorize** it (D151): the prover (a PC) holds `nsk` and sees everything an FVK sees, and the signer (a hardware device or a software signer) holds a stateful hash-based signing key and signs the transaction id. Neither can spend alone.

```
nsk_a   = KDF_F("auth-nsk", master, a, 8)          proof-authorization secret of account a (the prover)
nk_a    = H(DS_NK, nsk_a)                          nullifier key
ss_a    = KDF_F("auth-sign", master, a, 8)         secret seed of the signing key (the signer only)
root_a  = XMSS root of height h ≤ H_MAX = 20 over the leaves of ss_a (01 §1.2, D152)
A_a     = A(root_a, h)                             auth root
ok_a    = H(DS_OK, [1] ‖ A_a ‖ nk_a)               owner key; pd, view_a, out_a as in 2.2
```

`view_a`, `out_a`, diversifiers, subaddresses, deposit addresses and the self channel are derived exactly as for a type-0 account (2.2, 2.4, 2.5); only `ok` differs, so addresses of the two types are indistinguishable. `KDF_F` labels `"auth-nsk"` and `"auth-sign"` are distinct from every type-0 label; the account index space is shared (a wallet uses an account either as type 0 or as type 1). A hardware device derives `ss_a` from its own seed and reports only `(h, A_a)`; the PC then needs `nsk_a` (from the wallet's seed, or exported by the device) to prove.

The **signing key** is an XMSS tree of `2^h` one-time keys (01 §1.2). A leaf MUST NOT sign two different transaction ids; the signer's state rules are in 07 §7.13. The key is exhausted after `2^h` signatures; the account's notes are then swept to a new account.

**Viewing keys of an authorized account.** The FVK holds `view_a`, `out_a`, `nk_a` and `A_a` (in place of `ak_a`), marked by its owner-type byte `t = 1` (encoding `kdx` = `[t] ‖ view_a ‖ out_a ‖ X_a ‖ nk_a`, 129 bytes, 01 §1.6, D172): it computes `ok_a`, nullifiers and every address. Addresses and the IVK have the same format for both types. `nsk_a` is not a viewing key: it lets its holder prove, but no proof is valid without a signature from the signer.
