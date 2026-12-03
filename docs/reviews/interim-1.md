# Interim review 1 (p2p transport, pow FFI, storage, crypto) — 2026-10-21

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Independent reviewer; findings verified by the lead before acting.

| # | Severity | Finding | Disposition |
|---|---|---|---|
| M1 | medium | RandomX JIT fallback never triggers on W^X hosts (upstream ignores `mprotect` errors) → crash | fix: explicit JIT policy + env override + self-test helper binary |
| M2 | medium | 64 shared handshake slots, 20 s, no per-IP cap → inbound starvation | fix: per-IP/subnet caps, short first-byte deadline, random drop |
| M3 | medium | own transaction fluffed when no outbound peer | fix: `Route::Hold` |
| M4 | medium | `Hello` may reveal onion/I2P address on clearnet | fix: send only on same anonymity network |
| L1 | low | Dandelion differs from Dandelion++ (per-hop coin, single relay, unbounded embargo) | fix: per-epoch modes, two relays, bounded embargo |
| L2 | low | `jsonrpsee` http-client enables `rustls/tls12` in the workspace | fix: server-only in normal deps, client as dev-dep, CI check |
| L3 | low | C++ exceptions could unwind through FFI; unbounded seed length | fix: seed ≤ 64 bytes, unwind handling |
| L4 | low | registry bucket indexing / unbounded result; nullifier overwrite | fix |
| L5 | low | no zeroize; non-constant-time `PartialEq` on secrets; `Debug` of decoded viewing keys; low-order X25519 half accepted | deferred until M1b merges (same crate), then fix |
| L6 | info | `reserve_exact` per chunk | fix |

# Interim review 2 (consensus state, node core) — 2026-10-21

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | high | `submit_block` did not check `epoch_root`; tampered epoch proofs poisoned honest blocks | fixed: all three roots checked before storing; mismatch = `BadBody` (peer fault), never `mark_invalid` |
| 2 | high | `mark_invalid` O(nodes × height) | fixed: children index, descendants-only marking |
| 3 | high | templates could include transactions whose statement changed after a reorg | fixed: entries store their statement; mempool re-checked after every tip change; templates skip mismatches |
| 4 | medium | anchor expiry / gc never called | fixed (`after_tip_change`) |
| 5 | medium | proof verified before cheap mempool checks | fixed: `Mempool::plan` before `verify_tx` |
| 6 | medium | FTL not enforced | fixed: `NodeError::Future`, injectable clock |
| 7 | medium | reorg/connect/disconnect not atomic on errors; no reorg depth limit; unbounded undo map | fixed: storage commit before tree insert, state undone on storage failure, rollback on any error, undo horizon with pruning, `DeepReorg` refusal |
| 8 | medium | no epoch-proof intake; per-block clone of big state | fixed: pending pool, template inclusion with payouts, RPC; validate-then-commit without cloning; sorted median windows |
| 9 | low | Params unvalidated; extra_nonce > 64 in templates; n_ep checked late; full-tree root | fixed; registry index entries are not removed on disconnect (non-consensus, harmless: records are self-authenticating) — documented |
| tests | | missing coverage listed by the reviewer | added: exact undo across maturity/carry/epoch proof, payout/depth rules, MTP/2^40/PoW, slow-start cap, tampered body, future block, mempool after reorg, epoch proof flow |

# M1 review (crypto, keys, notes, channels) — 2026-10-21

Independent Python reference (spec-only, own Poseidon2 from the constants file): **all m1b.json vectors match** (`refimpl/check_m1b_vectors.py`). Adversarial reviewer: no critical/high findings.

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | medium | `receive_first_contact` did not enforce tag/cm and propagated decapsulation errors (hostile ciphertext could stop scanning) | fixed: `scan_first_contact` (decaps error = not mine; tag_0 and cm required) |
| 2 | medium | first-contact randomness supplied by caller | fixed: `first_contact` draws `r` from the OS CSPRNG; `first_contact_derand` only for vectors/proofs |
| 3 | medium | spec claimed FVK sees outgoing first contacts | spec 02 §2.3 / 08 §8.4 corrected (needs stored contact list) |
| 4 | low-med | secret hygiene (no zeroize, Debug leaks) | Debug redacted for `FirstContact`, decoded addresses/keys; zeroize + constant-time eq scheduled after wallet merge |
| 5 | low | consensus adapter fails open | debug builds panic on the (unreachable) path; release returns a fixed value |
| 6 | low | small-order X25519 halves accepted in addresses | fixed: rejected at decode |
| 7 | info | vectors self-generated | closed by the independent Python reference |
| 8 | info | decapsulation re-expands keys | scheduled (wallet scanning performance) |
| refimpl | | Hs/ds/empty-input rules, statement order, permutation structure not stated in spec | spec 01 §1.2 and 04 §4.2 amended |

# M7 review (wallet) — 2026-10-21

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | high | self channel without `W_self`; reserved counters never released → spending can brick | hardening agent: W_self=1000/gap 500 + release of never-broadcast counters |
| 2 | high | no encryption at rest; mnemonic in argv; Debug leaks | hardening agent: Argon2id + XChaCha20-Poly1305, zeroize, stdin/env mnemonic, Debug redaction |
| 3 | medium | `dechunk` overflow → panic from a malicious node | hardening agent |
| 4 | medium | deposit counters reused after restore | hardening agent: history scan before first use |
| 5 | medium | PoW/target of node data not verified; no max-fee guard | hardening agent: ASERT + RandomX light verification (configurable), fee cap |
| 6 | medium | wallet-rpc unauthenticated, no Host filter | hardening agent: token/login, Host allowlist, refuse public bind without auth |
| 7 | med-low | lagging node forces full rescan | hardening agent |
| 8 | low | HTTP deadlines/size limits, no SOCKS | hardening agent |
| 9 | low | mock prover on non-devnet only warns; FFI param mismatch; close outside catch_unwind; birthday validation | hardening agent |
| 10 | — | FFI otherwise sound; detection, note tree, spending, counters, payment proofs conform | — |

# M6 review (networking, daemon) — 2026-10-21

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | critical | CompactBlock: no PoW check, 10^6 duplicate short ids → mass cloning of mempool witnesses (OOM) | fix agent: header PoW before allocation, dedup, caps, byte budgets |
| 2 | high | zero-work headers stall sync; unbounded witness buffering | fix agent: header PoW/work checks, timeout penalties, byte bounds |
| 3 | high | outgoing queues counted in messages (GBs per connection) | fix agent: byte budgets, rate limits |
| 4 | high | unbounded proof-verification tasks; exact-IP bans; RPC verifies on async workers | fix agent: semaphores, prefix bans, async RPC + spawn_blocking |
| 5 | high | Dandelion++ embargo always fires; stem txs detectable; tx_proxy_only leaks on clearnet | fix agent: embargo cancel on InvTx, hidden stem pool, Tor-only fluff |
| 6 | medium | address-book poisoning / eclipse | fix agent: solicited Peers, buckets, eviction, filtering, sampled answers |
| 7 | medium | honest peers banned during long syncs | fix agent: pause requests, score decay |
| 8 | medium | inbound slot exhaustion; onion bans on 127.0.0.1 | fix agent: per-prefix caps, onion keyed separately |
| 9 | low | cheap side branches stored; JIT probe without timeout; public RPC bind | fix agent |
