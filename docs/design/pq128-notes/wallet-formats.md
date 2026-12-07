# Wallet-visible format changes (pq128) — input for spec 07

> *Record.* This file predates D390, which removed owner type 1 and the transaction signature slot before publication; the current transaction-proof shape is in spec 04 §4.1 and D391.

Wallet file
- crypt.rs: file header version byte 1 -> 2 (`KDWALLET` || 2 || ...). Version-1 files are refused with
  `Corrupt("unsupported wallet file version")`; no migration (no network existed).
- Every record now uses the new widths (decoders are type-driven `r.array::<N>()`, exact lengths, trailing bytes rejected):
  - NoteRec: pd 44, rho 36, rcm 36, cm 44, nf 36, received txid 48, spent (height, txid 48).
  - InChannelRec / OutChannelRec: pd 44, fc_txid 48; OutChannelRec.address = 1260-B full or 76-B deposit payload.
  - FcRef.outpoint (T::OutOpened value): txid 48 || index = 49 B (was 33).
  - BlockRec: id 48 (note_root 44, work U256 32 unchanged).
  - SentRec: anchor_root 44, inputs 36 B each, recipient pd 44, txid key 48.
  - Chain tip record (T::Chain "tip"): height u64 || block id 48 = 56 B (was 40).
  - Key record kind 3 (authorized account): account u32 || flag || A (auth root, 36 B) || master 64 || phrase;
    offsets 5..41 / 41..105 (were 5..37 / 37..101).
  - Frozen-note keys and coin ids: rho 36 B.
- Unchanged: channel ids `SHA3-256([dir] || K)` 32 B (wallet-internal key, not a chain id), tags 8 B,
  Argon2id file key 32 B, eseed 64 B, RandomX hash output 32 B, `kdn` SPKI fingerprint 32 B.

Seed
- 26-word phrase (256-bit entropy, kd_crypto::seed); CLI `create` prints 26 words, `restore` prompt
  "Seed phrase (26 words)", docs of Wallet::create/restore*.

Payment proofs (proofs.rs)
- Encoding VERSION 1 -> 2; OutputRef.txid 48 B; pd checked as 44-B wide digest; deposit pd 44 B.

Signer (type-1, signer.rs / prover.rs)
- Auth values D9 (9 elements); implied_auth_root takes a 48-B txid (authsig::TXID_BYTES);
  SignRequest.txid 48 B; Pays::Recipient / payments carry 44-B pd; pd_int is a wide (11-element) digest.
  Signature bytes come from kd_crypto::authsig (9849 + 36h); the wallet pins no signature length.

RPC / CLI JSON
- txid params/results: 96 hex chars (error text "txid must be 48 bytes of hex"); block ids / genesis id 96 hex.
- `miner-pd` / subaddress pd: 88 hex chars (44 B).
- Addresses: strings per kd_crypto::address (2039 / 145 / 145 / 242 / 145 chars mainnet).
- Unchanged: `--genesis-btc-hash` 32 B (64 hex), RPC auth token 32 B.

Tx size estimate (build.rs tx_len): 3 + 36*n_in + 2*60 + KEM_CT_BYTES*first_contacts.

PoW (headers.rs / pow.rs)
- Wallet PowHasher keeps a 32-B RandomX key = kd_pow::rx_key(seed block id 48 B) (first 32 bytes), same as kd-node.
  Test MockPow = first 32 B of labelled SHA3-384.
