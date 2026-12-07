# node and network sweep (pq128 formats) — notes

> *Record.* This file predates D390, which removed owner type 1 and the transaction signature slot before publication; the current transaction-proof shape is in spec 04 §4.1 and D391.

## Remaining SHA3-256 (non-consensus, own tags; by decision)
- crates/kd-p2pool/src/params.rs:137-147 `tagged_hash` (SHA3-256): `side_commit` (share.rs:129, "krado/v1/p2pool-side"), split seed ("krado/v1/p2pool-split", params.rs:147), consensus_id. Carried fields widened (parent/uncles/txids 48, pd 44, prev_id 48); outputs stay 32 B.
- crates/kd-agg-net/src/codec.rs:46-48 `claim_id = SHA3-256("krado/v1/agg-claim" ‖ secret)[..16]`
- crates/kd-agg-net/src/manifest.rs:140 `manifest_id` (ManifestId = [u8;32], manifest.rs:50); manifest.rs:572 test synthetic
- crates/kd-agg-net/src/proof.rs:111 `proof_id` ("krado/v1/agg-node"); proof.rs:374,387,529 mock-node test hashes
- crates/kd-agg-net/src/stamp.rs:72-87 `stamp_hash` ("krado/v1/agg-stamp")
- crates/kd-agg-net/src/engine.rs:373, 743 (overlay dedupe/relay hashes)
- crates/kd-aggregator/src/keys.rs:29 `kd_crypto::kdf::sha3_256(descriptor)` (key-set fingerprint, local)
- Unchanged by brief: kdn RPC fingerprint SHA-256(SPKI) 32 B (kd-p2p message.rs RpcEndpoint/PublicNodes), Hello network_id 32 B (KDF output; input genesis id now 48 B, handshake.rs network_id).

## RandomX key (decision B: K = block_id[..32])
- helper: crates/kd-pow/src/seed.rs `rx_key(block_id) -> [u8;32]` (exported from kd-pow lib.rs)
- derivation sites: kd-node node.rs connect (`pow_hash(&kd_pow::rx_key(&seed), …)`), node.rs PowJob builder (`seed: kd_pow::rx_key(&seed)`), node/headersync.rs PowJob, node/historic_templates.rs:~287 (template_result gets the key), rpc.rs get_block_template `"seed": hex(rx_key(next_seed_id()))`, miner.rs `rx_key(&n.next_seed_id())`.
- stratum/P2Pool `seed` stay 32 B (kd-stratum job.rs/verify.rs `Seed=[u8;32]`, kd-p2pool main_rpc/chain).
- xmrig: contrib/xmrig untouched; header blob 255..327 B < 408 B limit; nonce still last 8 B.

## Size pins changed
- kd-p2p: MAX_VALID_COMPACT_BLOCK_LEN 14 078 155; EpochProof body 2 005 606; CompactBlock structural 38 145 427; SnapshotManifest 5 588 900; SnapshotChunk 4 718 610; StateFields 336 051; GetStateFields 51; Tx 16 779 889; BlockNotFound 6 147; short-id pins b7b37dd465cb / 98f5af2ec6aa (SHA3-384 prefix).
- kd-agg-net: Node max_len 2 005 654; PD_BYTES = WIDE_BYTES.
- kd-p2pool codec max_len: ids 48 (PoolTip, GetShares, ShareChain, GetShareTxs).
- kd-storage: Id 48; nf leaf 72 B (NF_LEAF_BYTES), nf_next 36; tx_index values 52; sigma 168; frontier LedgerNode 145 B, header bound MAX_PARAMS+320; WorkFact 88 B, WorkIndexState offsets +32. No schema-version bump (relaunch: fresh DBs).
- kd-node: historic_templates.rs record = block_id 48 ‖ inputs (was sliced as 32 — bug fixed); tailproofs record 56; boundary canonical<44>.

## spec/06-network.md
Width-only edits: ids 48 (D340), short id SHA3-384 prefix, σ 168, snapshot frontier/queue/roots 44, chunk leaves 36+36, header/tx/coinbase/epoch-proof bounds and message max sizes, payee pd 44 (D344), P2Pool SideData/Share widths.
