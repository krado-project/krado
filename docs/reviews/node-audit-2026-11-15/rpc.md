# kradod audit — RPC server and post-quantum RPC TLS

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Scope: `crates/kd-node/src/rpc.rs`, `rpc/http.rs`, `rpc/gate.rs`, `config.rs` (RPC options),
`main.rs` (listener and key setup), `crates/kd-tls/src/*`, and the wallet side of node-key
pinning (`crates/kd-wallet/src/http.rs`, `nodekeys.rs`, `discovery.rs`), at `main` historical-commit-022.
Dependency behaviour was read from the pinned sources in `~/.cargo/registry` (jsonrpsee-server /
-core / -types 0.26.1, hyper 1.12.0, rustls 0.23.46, rustls-webpki 0.103.16, aws-lc-rs 1.18.1).
Read-only audit; nothing was built or run, so DoS magnitudes are estimates from the code.

Severity counts: **critical 1, high 2, medium 4, low 8, quality 6**.

---

## Critical

### C1 — Request parsing amplifies an 81 MB body into GBs of memory: remote OOM of a public/onion node

- **Where:** `rpc.rs:488-494` (`EpochArg`, `#[serde(untagged)]`, used by `get_epoch_manifest`
  via `obj()` at `rpc.rs:967`); `rpc.rs:619` (`get_public_nodes`:
  `p.sequence().optional_next::<Value>()`); JSON-RPC batches (jsonrpsee-server 0.26.1
  `server.rs:1321`: `serde_json::from_slice::<Vec<&JsonRawValue>>(body)`, the batch length 16 is
  checked only *after* the whole array is parsed); the body limit `rpc.rs:1203,1210` applies one
  limit (`max_rpc_body`, 81 048 576 B at the floor median) to every method.
- **Scenario:** a public client (clearnet bind, or onion circuit) sends
  `{"jsonrpc":"2.0","id":1,"method":"get_epoch_manifest","params":[[0,0,0,…]]}` with ~81 MB of
  `0,`. `Params::one` parses the first element as `EpochArg`; an untagged enum first buffers
  the whole value into serde's private `Content` (32 B per element): ~40 M elements → 1.3 GB at
  exact capacity, up to 2.6 GB with `Vec` doubling. `get_public_nodes` with the same payload
  builds a `serde_json::Value` (32 B per element, same order). A batch body `[0,0,0,…]` builds a
  `Vec<&RawValue>` (16 B per element: ~650 MB–1.3 GB) before the "too big batch" check. Each
  client key may have 4 requests in progress and each listener 16 (`http.rs:83`,
  `rpc.rs:112`): an attacker sends 4–16 bodies to just before their end and completes them at
  once → 5–40 GB of simultaneous allocations → the kernel OOM-kills kradod. Upload cost
  ≈ 4 × 81 MB per attempt from one address (or 4 Tor circuits); the body pace (16 KiB/s
  minimum) does not stop a fast sender.
- **Spec:** 06 §6.8 "nothing a peer sends may make memory or CPU use grow without bound";
  the 81 MB request limit exists only for `submit_block` (D135).
- **Confidence:** plausible — every code path confirmed by reading (rpc.rs, jsonrpsee
  `handle_rpc_call`, `Params::one`/`ParamsSequence::next_inner`, serde untagged buffering);
  the GB figures are computed, not measured.
- **Fix direction:** per-method body limits (only `submit_block`, and `send_raw_transaction`
  / `submit_epoch_proof` at their own maxima, need large bodies; everything else ≤ a few KB),
  enforced in `BodyLimitLayer` by peeking the method or by a small default limit plus a large
  one only for the submit methods; drop `#[serde(untagged)]` and `Value` parsing of params;
  reject batches by byte size before parsing.

---

## High

### H1 — `get_net_stats` is served to every public and onion client: peer IPs, stem relays, onion↔clearnet linkage, stem-send timing

- **Where:** `rpc.rs:603-610` (registered for every listener, no restriction);
  `net/stats.rs:360-388` (`addr`, `direction`, `kind`, `uptime`, `bytes_in`, `bytes_out` per
  peer), `net/stats.rs:206-213` (`addr` = IP:port, onion target of proxied peers,
  "onion service, <circuit>" for inbound onion peers).
- **Scenario:**
  1. *Onion↔IP link (D42):* the onion RPC listener answers with the node's clearnet peers'
     IP addresses. An attacker connects over P2P from a known IP to many clearnet nodes, then
     calls `get_net_stats` on an onion RPC endpoint: if its IP appears, the onion service is
     that clearnet node. Conversely, on a clearnet bind the list shows "onion service, …"
     inbound peers and Tor-proxied outbound targets, i.e. that this IP runs an onion service.
  2. *Dandelion++ stem relays:* every `direction: outbound` peer is a stem relay — exactly
     what 06 §6.8 hides from `Peers` and `get_public_nodes` ("never … its current outbound
     peers … they are its Dandelion++ stem relays").
  3. *Stem timing:* per-peer `bytes_out` is shown even though per-peer `StemTx` counters were
     removed (`PRIVATE_PER_PEER`). Polling shows one outbound peer's `bytes_out` jump by a
     transaction's size (tens of KB of witness) while no other peer's does → the node just
     stemmed a transaction (originated or relayed) and to whom.
  The interim review (`docs/reviews/interim-2.md` #2) already classed this data as sensitive
  for browsers; D135/D137 later opened the same methods to the internet and Tor.
- **Spec:** 06 §6.8 Onion addresses (D42: never link identities), Public RPC endpoints
  (outbound peers hidden), last paragraph of 6.8 (`get_net_stats` must not reveal where a
  transaction came from), 06 §6.3 stem pool.
- **Confidence:** confirmed (code path read end to end).
- **Fix direction:** serve `get_net_stats` (and arguably the peer counts of `get_info`) only to
  trusted listeners (loopback bind / loopback source), i.e. a method allow-list per listener.

### H2 — `send_raw_transaction` is a stem-pool membership oracle for public clients

- **Where:** `rpc.rs:813-819` (`stem = true` with networking; `prepare_tx` before any proof
  check, error text returned to the caller), `node.rs:1991-2007` (`plan_with`, `verified =
  false`), `mempool.rs:211-226` (`Duplicate` / `Conflict`).
- **Scenario:** an adversarial stem relay receives `StemTx` (tx + witness) and, during the
  stem phase, submits the identical bytes to every public RPC node (`get_public_nodes` lists
  them): a node holding it in its stem pool answers −32002 "already in mempool" at once (the
  same-wtxid case is deliberately not exempted: `docs/qa-network.md` N5 assumed "only a peer
  that holds the real witness can send it", but every downstream stem relay holds it), a node
  that does not hold it accepts it. Cheaper and without any backoff strike: alter one output
  field (new txid, same nullifiers, the old witness) and submit with tier ≤ the original —
  a stem-pool holder answers "conflicts with a mempool transaction" *before* proof
  verification, a non-holder verifies, fails and only then applies the gate. The set of
  holders is the upstream stem path; with H1 (each node's outbound peers) the adversary orders
  it and identifies the originator.
- **Spec:** 06 §6.3 Stem pool ("invisible until fluffed … It never reveals to another peer
  that it held it"), D55.
- **Confidence:** confirmed (code path); exploitation needs path nodes with a public RPC.
- **Fix direction:** for RPC submissions answer a transaction that matches (txid or nullifier)
  a stem-pool entry exactly as an unknown one (verify the proof, then report success /
  "accepted" without re-admitting), and never return pool-policy results before verification
  to public clients.

---

## Medium

### M1 — 4 client keys lock out the whole public (or onion) RPC with slow request bodies

- **Where:** `rpc.rs:112,1208` (`max_connections(16)` = requests in progress per listener);
  jsonrpsee-server `server.rs:1043` takes that permit in `TowerServiceNoHttp::call` *before*
  `call_with_service` reads the body; `http.rs:220-229` body pace (deadline = 10 s +
  received/16 KiB/s); `http.rs:83` 4 requests per client.
- **Scenario:** 4 clients (4 IPv4 addresses, one IPv6 /62, or 4 Tor circuits on the onion
  listener) each open 4 requests with `Content-Length: 81 000 000` and send exactly 16 KiB/s:
  each request legally lasts ≈ 82 min and holds one of the 16 global permits; every other
  client gets HTTP 429. Cost 256 KiB/s. On a `0.0.0.0` public bind this includes the node's own
  kd-stratum / aggregator / kd-wallet-rpc. Requests waiting in `VerifyGate::admit` or on the
  manifest mutex also hold permits.
- **Spec:** 06 §6.8 claims "A client address thus holds at most its share, and every other
  address is served while it does"; with 16 total / 4 per client that holds only up to 4
  clients. ("many addresses can still fill the global caps" is acknowledged, but 4 is not many.)
- **Confidence:** confirmed (code path).
- **Fix direction:** small body limits for non-submit methods (C1) make slow bodies short;
  raise the global cap relative to the per-client cap, or take the global permit only after
  the body arrived; a total-time cap per request body.

### M2 — The onion RPC listener hands out the node's clearnet view in `get_public_nodes`

- **Where:** `rpc.rs:612-642`; `net/manager.rs:970-976` (`public_sample` filtered only by
  `serves_endpoints_of`, no knowledge of which listener asked); `RpcEvents::public_nodes` has
  no listener parameter.
- **Scenario:** a dual-stack node with an onion RPC returns IP endpoints to onion clients. IP
  endpoints are reported directly by clearnet peers with an unverified `fp`. An attacker
  connects over clearnet P2P to many nodes and advertises its own IP endpoint with a different
  fingerprint to each node `k`; querying an onion RPC's `get_public_nodes` and seeing the
  `(ip:port, fp_k)` pair soon after (before gossip spreads it) links the onion service to
  clearnet node `k`.
- **Spec:** 06 §6.8 allows "IP endpoints only if the node is on clearnet", but D42 and the
  P2P rules keep the two views apart; the RPC is the only place they mix. Spec-level.
- **Confidence:** code path confirmed; the linking attack is plausible (probabilistic, gossip
  timing).
- **Fix direction:** on the onion listener return onion endpoints only (pass the listener kind
  to `public_nodes`), and amend 06 §6.8.

### M3 — `submit_block` proof-of-work checks of public clients are unlimited

- **Where:** `rpc.rs:730-747` (RandomX light hash outside the lock, no `VerifyGate`),
  `pow.rs:43-48` (a light VM per hash).
- **Scenario:** a public client takes `get_block_template` (public too) and loops
  `submit_block` with a random nonce: each call costs the node one RandomX light hash
  (≈ 26 ms, D150) plus VM setup, after decoding the body. 16 concurrent per listener (4 per
  client) keep 16 cores hashing indefinitely, competing with block and transaction
  verification. D142(e) limits exactly this class (work a public client causes for free) only
  for STARK proofs.
- **Spec:** 06 §6.8 (CPU bounded per client; D142 rationale).
- **Confidence:** confirmed (code path); cost figure from D150.
- **Fix direction:** route public `submit_block` PoW checks through the `VerifyGate` (slots +
  backoff after an insufficient PoW), or restrict mining methods to trusted listeners.

### M4 — Heavy read methods: node-lock monopolisation and response-memory pinning by public clients

- **Where:** `rpc.rs:762-790` `get_blocks` (up to 500 blocks read, decoded/re-encoded and
  hex-encoded while holding the node lock; `epoch_proofs` defaults to `true`); `rpc.rs:792-804`
  `get_witnesses` (a whole block's witnesses); `rpc.rs:842-854` `get_mempool` (sort of the
  whole pool under the lock); `rpc.rs:644-689` `get_block_template` and `rpc.rs:691-718` /
  `node.rs:2272-2299` `check_template_header` (econ undo over up to `undo_horizon` blocks,
  twice) — all public, none rate-limited per client; response limit `rpc.rs:135-139`
  (`2·50·M_L` worth, up to 4 GiB); `http.rs:541-563` write stall only (30 s *without any*
  progress, no minimum rate).
- **Scenario:** (a) one client keeps 4 such calls in flight back to back: the node lock is
  held most of the time and P2P block/transaction processing stalls. (b) With full blocks
  (≈ 0.5 MB body each at the floor, more as `M_L` grows) one `get_blocks {count: 500}` builds
  ~0.5–1 GB of hex plus JSON; 16 in parallel per listener, or batches of 16 such calls, exhaust
  memory; a client that then reads 1 byte every 29 s pins each response buffer on up to 64
  connections indefinitely. Severity depends on chain content (empty blocks: harmless).
- **Spec:** 06 §6.8 (bound what each client can hold; D142 only covered proofs and manifests).
- **Confidence:** plausible (paths confirmed, costs not measured).
- **Fix direction:** cap `get_blocks` by response bytes (e.g. stop at 16–32 MB) and default
  `epoch_proofs` to false for public clients; release the node lock per block; a minimum
  response rate; per-client token buckets for the lock-holding methods; P2Pool/mining methods
  only on trusted listeners.

---

## Low

- **L1 — TOFU race overwrites a remembered key and labels it a user pin** —
  `kd-wallet/src/nodekeys.rs:521-552`. Two connections to one endpoint (e.g. `JsonRpc::clone`
  for sync and send) both call `expect` before any record exists; the first completes with
  key K1 (stored as `tofu`), the second completes with K2 (e.g. an interceptor on that
  connection only) and `confirm` takes the `(Some(r), Pin::User(_))` arm meant for an
  explicit URL fingerprint: R := K2 with `source: url`, notice "matches the fingerprint you
  gave". Spec 07 §7.11 table (no `F`, `R` exists, `P ≠ R.fp` → blocked). Only within the
  first-use window, where TOFU is weak anyway. Confirmed. Fix: in `confirm`, for
  `Pin::User(None)` with an existing different R, do not overwrite (report Changed).
- **L2 — A failing gossip entry forgets another entry's advertised key** —
  `kd-wallet/src/discovery.rs:614-621`, `nodekeys.rs:428`. `forget_advertised(e.key())` is keyed
  by `host:port` only: an attacker gossiping `X#F_bad` makes that entry fail 3 times, which
  forgets the genuine advertised record `(X, F_real)`; the next `X#F_bad` attempt is then a
  plain "no R" case. Spec 07 §7.11: a record is forgotten "together with *its* discovered
  entry". Needs an on-path attacker for X to gain anything. Confirmed. Fix: forget only if
  `record.fp` equals the failed entry's fingerprint.
- **L3 — Node-key records can be lost across processes; file mode** —
  `nodekeys.rs:576-628`. `save` writes the whole in-memory `node_keys` subtree; another
  process (kd-wallet-cli and kd-wallet-rpc on one `<wallet>.nodes.json`, two krado-lite
  instances) holding an older map drops records the first wrote; `FILE_LOCK` is per process.
  A lost record silently turns a later key change into a first use (the exact risk 07 §7.11
  cites). Also the `.tmp` is opened with `create(true).truncate(true)`: a pre-existing `.tmp`
  keeps its mode, so the renamed file may not be `0600`. Confirmed. Fix: merge records on
  write (re-read, apply only this process's changes) under an OS file lock; `create_new` after
  removing the tmp (as `kd-tls::server::write_key_file` does).
- **L4 — Gate and limits on loopback sources of a public bind diverge from D142(e)** —
  `http.rs:504-511` attaches `ClientKey::Addr(127.0.0.1)` to loopback-source requests, so
  `gate.rs:96-110` slots and backoff apply ("loopback clients are not limited", D142(e)); all
  users behind a local reverse proxy share one backoff (one bad proof blocks all for up to
  10 min). Confirmed. Fix: no client key for loopback sources, or document.
- **L5 — Loopback bind speaks HTTP/2** — jsonrpsee's own accept loop (`rpc.rs:1221`) uses
  hyper-util `auto::Builder` with hyper's `http2` feature (jsonrpsee-server 0.26.1 Cargo.toml,
  `server.rs` `process_connection`), so h2c prior-knowledge is served; 06 §6.8 "HTTP/1.1 only".
  Trusted listener, low impact. Confirmed.
- **L6 — RPC key file robustness** — `kd-tls/src/server.rs:205-235`: no fsync of the data
  directory after the rename, so a crash right after first creation can lose the key and the
  next start silently creates a new one (fingerprint change → wallets blocked: "never replaced
  silently"); `load_or_create` does not check or warn about permissions of an existing key
  file; nothing checks that `rpc-key-clearnet.p8` and `rpc-key-onion.p8` differ (06 §6.11
  "MUST differ"; e.g. one copied over the other); `--rotate-rpc-key` (`main.rs:160-174`)
  does not refuse while the node runs (the running node keeps serving the old key while the
  operator publishes the new URL). Confirmed.
- **L7 — Public clients' transactions are persisted as "own" and never cleaned while running**
  — `rpc.rs:833` `remember_own_tx` for every public submission; records leave only when mined
  `undo_horizon` deep (`node.rs:1608-1620`) or when rejected on resubmission at the next
  start (`main.rs:316`). Records of replaced, evicted, expired or double-spent transactions
  accumulate on disk (and are all re-verified at the next start). Each costs the attacker a
  fee for a conflicting mined transaction, so it is cheap but not free. Confirmed.
- **L8 — No `Host` filter for loopback-source plain HTTP on a `0.0.0.0` bind** —
  `rpc.rs:1053-1056` disables the filter for any non-loopback bind, but such a bind still
  serves plain HTTP to loopback sources (`http.rs:713`); DNS rebinding from a browser on the
  node's own host then depends on the `Origin` check alone (modern browsers send `Origin` on
  every POST, so it holds today). Fix: apply the loopback host filter to plain-HTTP
  loopback-source requests of a public bind. Confirmed (path), low impact.

## Quality

- **Q1** — `docs/testnet.md` §2.4 method table lacks `check_template_header`,
  `get_pending_epoch_proof`, `get_epoch_manifest`; the 07 §7.8 optional
  `validate_block_template` is not implemented (fine, optional). `rpc.rs:1` cites "07 §7.7".
- **Q2** — `rpc.rs:770` `get_blocks`: a missing stored header becomes an empty string
  (`unwrap_or_default`) instead of an error.
- **Q3** — `kd-wallet/src/http.rs:99-146` `Endpoint::parse` does not validate the path (spaces,
  CR/LF go into the request line built at `request_head`); user-supplied URLs only.
- **Q4** — `kd-wallet/src/http.rs:286-301` `response_complete` re-runs `dechunk` (with a copy)
  after every read whose tail looks final: a malicious node can make the wallet's reading
  quadratic up to the 64 MB limit (bounded by the 60 s deadline).
- **Q5** — D158(a) (20 s instead of 10 s before the first request) is already pending owner
  review; the alternative wrapper is cheap (`tokio::time::timeout_at` around the first
  `poll_read_head` is not available, but a `StallIo`-style read deadline until the first
  request head would do).
- **Q6** — `PqdsaKeyPair::from_pkcs8` (`server.rs:136`) also accepts the expanded ML-DSA
  private-key form; spec 06 §6.11 names the seed form. Harmless leniency; consider rejecting
  non-seed files for canonicity.

---

## Checked and found correct

- **TLS profile:** server and client providers offer only `X25519MLKEM768` and the two 256-bit
  TLS 1.3 suites (`profile.rs`); TLS 1.2 not linked; both sides run `check_negotiated` after the
  handshake (server: ALPN optional, client: ALPN required); server: no client auth,
  `NoServerSessionStorage`, 0 tickets, no early data; client: resumption disabled, no SNI, no
  early data; no classical fallback group anywhere.
- **Signature path (D159):** the certificate is signed by the aws-lc-rs `PqdsaKeyPair` through
  rcgen's `SigningKey`; the own certificate is re-parsed and must carry an ML-DSA-65 SPKI;
  the client offers only `mldsa65`, verifies `CertificateVerify` with an ML-DSA-65-only
  algorithm table against the same certificate whose SPKI it pinned.
- **Fingerprint (D160):** SHA-256 over the SPKI *with* its outer SEQUENCE (rustls-webpki
  0.103.16 `subject_public_key_info` re-wraps the content); exact 1 974-byte ML-DSA-65 prefix
  check; bech32m `kdn`, 62 chars, case rules, bech32 (not m) rejected, padding canonical
  (round-trip check), known-answer test.
- **Key files:** PKCS#8 seed form via `to_pkcs8v1`, created `0600` with `create_new` on a fresh
  tmp + rename, never replaced on a malformed file, rotation explicit; two distinct keys
  generated per listener kind; the advertised endpoint carries the key of the listener that
  serves it (`RpcKeys::for_endpoint`).
- **First-byte detection and plain refusal:** `peek` without consuming; `0x16` → TLS; plain
  HTTP only for loopback sources of a public bind (IPv4-mapped loopback canonicalised); fixed
  403 text per spec; handshake budget 16 + 2/s per client checked before the handshake; PROXY
  header + first byte + handshake within the 10 s deadline from accept.
- **PROXY protocol trust:** only on `--rpc-onion-bind`, which must be loopback (checked in
  `config.rs:333` and again in `serve_with_options`); strict header parser, ≤ 107 bytes,
  byte-wise reads (no over-read into the TLS record); a clearnet client cannot reach it.
- **Connection accounting:** global/per-client counts released on drop, onion connections
  hold a global slot before the circuit is known; per-client map bounded by open connections;
  handshake-bucket and gate tables bounded at 4 096 with eviction.
- **hyper 1.12 header timeout** restarts for every keep-alive request (idle connections close
  after 10 s); body limit by `Content-Length` (413 before reading) and by counting chunked
  bodies; jsonrpsee pre-allocates at most 16 KiB per body.
- **Browsers:** HTTP only (no WebSocket upgrade), any `Origin` refused, loopback `Host`
  filter on the loopback bind and the onion listener (onion name from `--public-rpc`).
- **Batches:** executed sequentially (no concurrency amplification), notifications not
  executed.
- **Handlers / panics:** every handler parses with `?`, hex via `hex::decode`, ids length-checked,
  heights/epochs use `checked_*`/`saturating_*`, `epoch_commitment`/`agg`/`f_min_at`/
  `leaf_count`/`manifest_last_id` use `get`/`checked_sub` — no panic on any argument found;
  `extra_nonce` ≤ 64 bytes and `coinbase_reserve` saturating in `block_template_with`;
  `miner_split` bounds checked; `get_public_nodes` limit 1–100.
- **Proof verification gate (D142):** half the CPUs, backoff 1 s … 10 min, refused before work,
  permits released on drop; manifest builds serialised and cached; only recent epochs
  (kept boundaries) are buildable, so the 8-entry cache cannot be cycled.
- **Stem pool vs templates/mempool:** `get_mempool` and `get_block_template` read the mempool
  only, never the stem pool.
- **Wallet:** `http://` only for loopback hosts and never through a proxy; discovered/bootstrap
  entries always `https://` with a fingerprint and IP-literal or `.onion` hosts only; `.onion`
  never resolved locally; a key is remembered only after a completed handshake and
  `check_negotiated`; URL pin mismatch and TOFU change refuse before any request; advertised
  entries never overwrite a remembered key (refused before connecting); records written
  atomically (within one process); keep-alive reuse < 5 s with one retry only when no byte of
  the answer arrived; response size limits per method.
