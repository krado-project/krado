# Post-quantum TLS for the wallet ↔ node RPC — design proposal

**Status:** accepted (owner, 2026-11-13: option 1 of every question in §11) and implemented on
branch `rpc-tls`. Decisions **D158–D163** (proposed as D150–D155; renumbered because D150 is taken
and D151–D157 are reserved for the hardware-wallet work). Owner plan (`docs/state-of-project.md`, "To do before the testnet", 2026-10-23): the RPC
speaks TLS 1.3 with `X25519MLKEM768` only, like P2P, and the wallet authenticates the node by
**both** (a) a key fingerprint given with the node URL and (b) trust on first use (TOFU) with a loud
warning when the key changes. The owner decided that this ships before the testnet.

**Note (2026-11-14, D175):** the Qt GUI (the Feather fork in `gui/`) and the wallet library's C
ABI (`kd_wallet.h`, `ffi.rs`) were removed after this document was written; krado-lite is the only
GUI. Its Qt GUI and C ABI parts are obsolete.

Base: `build/main` at `historical-commit-051`. Related unmerged branches read for this design: `build/public-nodes`
(D136, public-node discovery) and `build/tor-hardening` (D137 per-circuit limits for onion services,
D138 onion endpoints of the aggregator overlay, D139 I2P removal). This document assumes both are
merged before the implementation starts; §8 lists what changes if they are not.

## 0. Summary of the recommendation

1. **When TLS is used (D158).** Every RPC connection that does not come from the node's own host
   uses TLS: every client of a non-loopback `--rpc-bind` except loopback sources, and every client
   of the onion RPC listener `--rpc-onion-bind` (D137). There is no switch to turn it off. A
   loopback-only `--rpc-bind` stays plain HTTP for local tools (kd-stratum, krado-aggregator,
   kd-wallet-rpc, a wallet on the same host, an SSH tunnel).
2. **Port.** The same port as today (default `P2P port + 1`: 18481 / 28481 / 38481). A non-loopback
   listener tells TLS from plain HTTP by the first byte (`0x16` = TLS handshake record); plain HTTP
   is accepted only from a loopback source and otherwise gets a fixed plain-text `403` that says to
   use `https://`. The onion listener is TLS-only.
3. **TLS profile.** The P2P profile: TLS 1.3 only (rustls without `tls12`), key exchange
   `X25519MLKEM768` only, no resumption, no tickets, no 0-RTT, no SNI, no client certificates; ALPN
   `http/1.1`. Cipher suites restricted to the 256-bit ones (`TLS13_AES_256_GCM_SHA384`,
   `TLS13_CHACHA20_POLY1305_SHA256`) (D163).
4. **Node identity (D159).** A long-term **ML-DSA-65** key (FIPS 204, pure mode), stored in the data
   directory and different from the P2P certificate, which stays ephemeral and anonymous. There
   are **two separate keys**, one for the clearnet RPC and one for the onion RPC, so that the key
   never links a node's onion service to its IP address. The node presents a self-signed X.509
   certificate for the key, regenerated at every start. The wallet offers only the signature
   scheme `ML_DSA_65`, so a classical server key fails the handshake. rustls supports this
   natively since 0.23.44 (the pinned 0.23.46 does), with aws-lc-rs 1.18.1 (pinned) and rcgen
   0.14.10 (pinned), so no new crates are needed.
5. **Fingerprint (D160).** `SHA-256(DER SubjectPublicKeyInfo)` of the node's key (the same value as
   curl's `--pinnedpubkey sha256//…` and HPKP), written as a plain bech32m string with HRP `kdn` and
   a 32-byte payload: `kdn1` followed by 58 characters, 62 characters in all. It travels as the URL
   fragment: `https://203.0.113.7:18481#kdn1…`.
6. **Wallet authentication (D161).** A fingerprint in the URL is a strict pin: a mismatch fails, and
   only editing the URL overrides it. Without one, the first key seen is remembered (TOFU). A later
   mismatch blocks the connection before any request is sent and reports the change loudly. To
   accept a new key, the user supplies its fingerprint (in the URL, or by a confirmation in the
   GUI). Remembered keys are stored next to the D136 node list.
7. **Discovery (D162, amends D136).** `RpcEndpoint` and the `PublicNodes` entries carry the 32-byte
   fingerprint, and `get_public_nodes` returns `host:port#kdn1…`. A discovered entry is the triple
   (host, port, fingerprint) and is used only with that fingerprint.
8. **Over Tor: TLS is kept inside Tor and is mandatory.** Tor's handshakes are classical. Without
   TLS, a recording adversary with a future quantum computer could read which transactions an onion
   client broadcast. The ML-DSA key also adds post-quantum authentication on top of the onion
   address's Ed25519.
9. **Client.** A small new crate `kd-tls` (sync, no tokio) holds the shared PQ-only profile and the
   pinning verifier. It is used by kd-p2p (profile only), kd-node (server) and kd-wallet (blocking
   client: rustls `StreamOwned` over the existing `std::net` / SOCKS5 stream, so the C ABI (removed
   since, D175) still needs no async runtime). HTTP keep-alive is added so that a sync does not pay a TLS handshake
   per call. Estimated size impact: **+2.0–2.6 MB** per wallet binary (krado-lite 20.2 MB → about
   22.5 MB).
10. **Compatibility.** Plain HTTP stays for loopback only. The wallet refuses `http://` to anything
    other than a loopback host. No network has launched, so there is no compatibility path for old
    wallets: they get the `403` hint.

**Effort:** about 11–15 agent-days in total (§10), after D136 and D137 are merged.

## 1. What exists today (findings)

- **P2P TLS** (`crates/kd-p2p/src/transport.rs`, 06 §6.1): rustls =0.23.46 without `tls12`,
  aws-lc-rs =1.18.1, `kx_groups = [X25519MLKEM768]`, TLS 1.3 suites only, ALPN `krado/1`. There is a
  post-handshake check of version, group and ALPN, no SNI, no resumption, no tickets and no
  0-RTT. `scripts/check-no-tls12.sh` fails the build if any crate re-enables `rustls/tls12`.
- **P2P has no authentication at all, post-quantum or classical, and this is by design** (06 §6.1).
  Each node generates an **ephemeral ECDSA P-256** self-signed certificate at startup (rcgen), and
  `AnonymousServerVerifier` accepts any certificate. It checks only the `CertificateVerify`
  signature, which proves possession of a key that identifies nothing. An active
  man-in-the-middle is possible on P2P against a classical and a quantum attacker alike, so the
  classical ECDSA there is not a post-quantum weakness. Section 3.7 explains why P2P stays as it
  is.
- **Node RPC** (`crates/kd-node/src/rpc.rs`, `rpc/http.rs`, 06 §6.8, D135): jsonrpsee 0.26.1 over
  hyper, plain HTTP. A loopback bind uses jsonrpsee's accept loop. A public bind
  (`--rpc-allow-public`) uses our own accept loop `http::spawn_public`, with per-client caps and
  deadlines, and calls hyper's `serve_connection` on a wrapped socket. That loop is where a TLS
  acceptor goes. D137 (`tor-hardening`) adds `--rpc-onion-bind`: loopback-only, a mandatory Tor
  PROXY header, and per-circuit limits.
- **Wallet client** (`crates/kd-wallet/src/http.rs`): a hand-written blocking HTTP/1.1 client over
  `std::net` with its own SOCKS5 handshake. It opens **one connection per call** (`Connection:
  close`) and accepts only `http://` URLs. kd-wallet, kd-wallet-cli, kd-wallet-rpc and krado-lite
  (a separate cargo workspace) link no TLS stack. kd-stratum and krado-aggregator use
  `jsonrpsee-http-client` without TLS against a loopback node.
- **D136** (`public-nodes`): P2P protocol version 2 with `RpcEndpoint` (`0x05`) and `PublicNodes`
  (`0x06`), the RPC method `get_public_nodes`, and `kradod --public-rpc <host:port>`. The wallet
  keeps a node list (krado-lite `settings.json`, kd-wallet-cli `<wallet>.nodes.json`) with
  bootstrap and discovered entries, random choice, a tip cross-check and Tor auto-detection.
  Endpoints are `host:port` strings with no key.

### 1.1 Library status (checked 2026-11-13)

| Component | Version | ML-DSA status |
|---|---|---|
| rustls | 0.23.44 (2026-09-07) and later; pinned =0.23.46 (2026-10-14) | Release notes of 0.23.44: *"Support for post-quantum secure ML-DSA certificates is now enabled by default in the aws-lc-rs crypto provider"* (PR "[0.23] Enable ML-DSA by default"). In 0.23.46, `crypto::aws_lc_rs::SUPPORTED_SIG_ALGS` lists `ML_DSA_44/65/87`, and the mapping `SignatureScheme::ML_DSA_65 → webpki_algs::ML_DSA_65` has no feature gate. `sign::any_supported_type` loads ML-DSA PKCS#8 keys (`PqdsaSigningKey`). 0.23.45 fixes GHSA-2mjx-qc3c-rqvc and 0.23.46 fixes four advisories, so the existing pin is the right one. |
| aws-lc-rs | pinned =1.18.1 | `signature::PqdsaKeyPair`, `ML_DSA_65_SIGNING` and `ML_DSA_65` are in the stable `signature` module (pure ML-DSA, empty context; HashML-DSA not supported). |
| rustls-webpki | 0.103.15 (lock file) | ML-DSA verification through the aws-lc-rs backend. `Cert::subject_public_key_info()` returns the full RFC 5280 SPKI DER, which is the fingerprint input. |
| rcgen | pinned =0.14.10 | `PKCS_ML_DSA_44/65/87` exist under the `aws_lc_rs` feature alone, which kd-p2p already enables. In 0.14.5 they still needed `aws_lc_rs_unstable`. |
| RFC 7250 raw public keys | rustls 0.23.x | Supported (`ServerCertVerifier::requires_raw_public_keys`). This design does not use them; §3.7 explains why. |
| OpenSSL | 3.5+ | ML-KEM, ML-DSA and the `X25519MLKEM768` group. This matters only for operators' tools: `openssl s_client` and curl built against it can talk to the node and check the pin. |

**No change to `docs/dependencies.md` pins is needed.** kd-wallet and krado-lite gain `rustls`,
`aws-lc-rs` and `rustls-webpki` at the existing pins. rcgen stays server-only.

## 2. Threat model

**What this protects:**

- **Confidentiality of RPC content against network observers**, now and against a later quantum
  computer (harvest now, decrypt later). This covers the transactions a wallet broadcasts
  (`submit_tx` carries the full transaction, which is linkable to the chain by its `txid`), the
  block ranges and mempool it fetches, its fee queries, and the cross-check and discovery calls.
  The observers in scope are the ISP, the Wi-Fi operator, a Tor exit for a clearnet node reached
  through Tor, and anyone recording the guard or relay links of a Tor circuit (§4).
- **Node impersonation.** An active man-in-the-middle cannot pose as the node when the URL carries
  a fingerprint, or after a first connection without interception (TOFU). This holds for a
  classical attacker and for a quantum attacker who could forge Ed25519 onion-service keys or
  ECDSA, because the node's key is ML-DSA-65.
- **Discovered nodes:** an on-path attacker who is not also the source of the gossip cannot
  intercept a discovered clearnet endpoint, because the advertised fingerprint is checked (§7).

**What this does not protect against:**

- **A malicious or compromised node.** TLS authenticates *which* node the wallet talks to, not its
  honesty. That node sees every request: which transactions the wallet sends and when it syncs.
  It sees the wallet's IP address unless the wallet uses Tor. It can lie within the limits of
  07 §7.1 and §7.10 (headers and bodies are verified; the mempool, the fee floor and withholding
  are not). A stolen node key equals a malicious node.
- **Interception on first use** when no fingerprint is given (inherent to TOFU), and a **user who
  accepts a changed key** without checking it.
- **Traffic analysis.** TLS hides content, not volume or timing. A `submit_tx` upload (~60–300 KB
  with its proof) followed by the transaction appearing in the mempool is visible to an observer
  of the wallet's link to the node. No padding is proposed. Tor hides the wallet's IP from the
  node and from the node's ISP, not the timing.
- **Tor's own classical cryptography** (08 §8.3). A future quantum adversary that recorded the
  wallet's guard link can later learn *that* this IP talked to some onion service, not the content.
- **Plain HTTP on loopback:** anyone with code running on the node's host.
- **Eclipse of discovery:** if every gossip source is adversarial, advertised fingerprints are
  adversarial too (as for D136 endpoints themselves).
- **Denial of service.** TLS adds a server-side ML-DSA signature per handshake, bounded in §3.5.

## 3. Server side

### 3.1 Which connections use TLS (D158)

| Listener | Client | Before | Proposed |
|---|---|---|---|
| `--rpc-bind` on a loopback address (default) | local only | plain HTTP, trusted | **unchanged** (plain HTTP, no key needed) |
| `--rpc-bind` non-loopback + `--rpc-allow-public` | non-loopback source | plain HTTP, public limits | **TLS required** (clearnet key) |
| same | loopback source (local tools, a local reverse proxy) | plain HTTP | plain HTTP **or** TLS (detected) |
| `--rpc-onion-bind` (D137; the target of the RPC onion service) | Tor daemon, PROXY header | plain HTTP, per-circuit limits | PROXY header, then **TLS required** (onion key) |

TLS is not optional on the public and onion listeners. A node operator who terminates TLS elsewhere
can still point a local reverse proxy at a loopback `--rpc-bind`. That is the operator's own
configuration, as today.

**Integration rule with D136.** On the `public-nodes` branch, an onion `--public-rpc` endpoint may
forward to the loopback `--rpc-bind`, whose clients all appear as loopback sources and would get
plain HTTP. After the D137 merge, an onion `--public-rpc` MUST require `--rpc-onion-bind` (TLS-only).
`kradod` refuses to start otherwise.

### 3.2 Port and protocol detection

The same port is kept, with detection. TLS-only connections are not given a separate port.

- After the TCP accept (and, on the onion listener, after the PROXY header), the server peeks one
  byte within the existing 10 s header deadline. `0x16` (the TLS handshake record type) starts TLS.
  Any other byte is plain HTTP, accepted only on `--rpc-bind` from a loopback source. Otherwise the
  server writes one fixed response and closes:
  `HTTP/1.1 403 Forbidden`, `Connection: close`, body
  `This krado node serves its RPC over TLS: use https://host:port#<fingerprint>.`
  Detection is unambiguous, because no HTTP request line starts with `0x16`.
- There is no downgrade: the client decides. A wallet with an `https://` URL always starts TLS,
  and a wallet never sends plain HTTP to a non-loopback host (§6.2).
- Why not a separate TLS port? A non-loopback `0.0.0.0:P` and the loopback `127.0.0.1:P` that local
  tools use cannot both be bound. A separate port would therefore need a new default (for example
  `P2P + 2`) and a second listener on every public node, and the owner's example
  `https://host:38481#…` would not hold. Detection keeps one port and one flag set.

### 3.3 TLS profile

This is the P2P profile through one shared function in `kd-tls` (§6.1):

- TLS 1.3 only. `rustls` is built without `tls12`, and `check-no-tls12.sh` covers the new users,
  including the separate `wallet-lite` workspace.
- Key exchange **`X25519MLKEM768` only**. There is no classical fallback: a client without it
  fails with `handshake_failure`.
- Signature scheme **`ML_DSA_65` only**. The server has only an ML-DSA-65 key, and the wallet's
  verifier offers only that scheme in `signature_algorithms`.
- Cipher suites `TLS13_AES_256_GCM_SHA384` and `TLS13_CHACHA20_POLY1305_SHA256` (D163). AES-128 is
  dropped so that every symmetric key is 256 bits; Grover search then leaves about 128-bit
  security. P2P uses the library's TLS 1.3 defaults today, which include AES-128-GCM. The owner
  decides whether P2P follows (§11). Restricting both sides stays compatible, because every peer
  supports these suites.
- ALPN `http/1.1`. The wallet offers exactly that and checks it after the handshake. The server
  also accepts clients that offer no ALPN (curl and openssl do offer it).
- No session resumption, no tickets, no 0-RTT, no SNI, no client authentication. Resumption would
  link a wallet's connections across Tor circuits, and every handshake is fresh, so there is
  forward secrecy through ML-KEM.
- After the handshake, the version, group and ALPN are checked again on both sides, as P2P's
  `check_negotiated` does.

Handshake size: the client sends about 1.4 KB (a 1 216-byte hybrid key share). The server sends
about 10 KB: ServerHello about 1.2 KB, a certificate of about 5.4 KB (a 1 974-byte SPKI and a
3 309-byte self-signature), and a CertificateVerify of 3 309 B. Over Tor that is about 25 cells
and one extra round trip, made rare by keep-alive (§6.4).

### 3.4 Identity key and certificate (D159)

- **Algorithm: ML-DSA-65** (FIPS 204, NIST category 3), the same level as ML-KEM-768 in the key
  exchange. The public key is 1 952 B and a signature 3 309 B. ML-DSA-44 is smaller (1 312 / 2 420 B)
  but category 2. ML-DSA-87 (category 5) costs 2 592 / 4 627 B and is not needed. Pure ML-DSA is
  used, without a classical hybrid: rustls has no composite (ML-DSA + Ed25519) certificates, and a
  break of the authentication signature allows only live impersonation, never decryption of
  recorded traffic. Confidentiality stays hybrid through `X25519MLKEM768`.
- **Not the P2P key.** P2P certificates stay ephemeral and anonymous (D42, 06 §6.1). A persistent
  P2P key would make a node linkable across restarts and across its clearnet and Tor connections.
- **Two RPC keys per node:** `rpc-key-clearnet.p8` for TLS on `--rpc-bind`, and `rpc-key-onion.p8`
  for `--rpc-onion-bind`. They MUST differ. With one key, the same fingerprint would appear on the
  node's IP endpoint and on its onion endpoint (and in D162 gossip) and would link them. D136
  already takes care never to link the two.
- **Storage:** PKCS#8 as produced by `aws_lc_rs::signature::PqdsaKeyPair::to_pkcs8`, in the data
  directory, mode `0600` on Unix, written atomically. A key file is generated at the first start
  that enables its listener. A malformed key file is a startup error, never silently replaced,
  because replacing it would change the fingerprint.
- **Certificate:** self-signed X.509 v3, generated at every start with rcgen
  (`PKCS_ML_DSA_65`, `KeyPair::from_pkcs8_der_and_sign_algo`). The subject is empty, the SAN is
  the placeholder name that P2P already uses, and validity runs from `19750101000000Z` to
  `99991231235959Z` (RFC 5280's "no expiry"). The wallet never checks names, chains or dates. It
  pins the SPKI, so the certificate may change between starts while the fingerprint stays.
- **Rotation:** `kradod --rotate-rpc-key clearnet|onion` (or deleting the file while the node is
  stopped). Wallets that remember the old key will report a key change, so operators should
  rotate rarely and announce the new fingerprint through the same channel as the old one.
- **Operator UX:** at startup the node logs, for each TLS listener, the fingerprint and the full
  URL of its advertised endpoint (`https://<endpoint>#kdn1…`). `kradod --print-rpc-fingerprint`
  prints the same values plus curl's form (`sha256//<base64>`) and exits. The RPC never reports
  the key: the client already sees it in the handshake, and a `get_info` field would expose both
  keys over one listener.

### 3.5 Handshake bounds (06 §6.8 style, provisional)

A TLS handshake makes the server compute one ML-DSA-65 signature and one ML-KEM decapsulation
(roughly 0.3–0.5 ms of CPU). An attacker can force this cheaply, as in any TLS server, so:

- the handshake must finish within the existing **10 s header deadline**, which now covers the
  PROXY header, the TLS handshake and the request headers;
- every connection already counts against the D135/D137 caps (64 in total, 8 per client address or
  Tor circuit) from its accept;
- **new:** a per-client token bucket on handshakes (client address or circuit as in D135/D137):
  burst 16, 2 per second. A connection over the budget is closed before the handshake. A wallet
  with keep-alive needs far less than this.

The handshake runs inside the per-connection task, as hyper's does today. The global cap of 64
bounds concurrency, so no extra thread pool is needed.

### 3.6 Implementation shape (server)

- `kd-tls::server_config(key, alpn)` builds a rustls `ServerConfig` with the profile of §3.3, a
  single certificate and `NoServerSessionStorage`, 0 tickets and 0 early data.
- `rpc/http.rs::spawn_public` and the D137 onion loop: peek, then `tokio_rustls::TlsAcceptor`
  inside the deadline, `check_negotiated`, then `serve_connection` on the TLS stream wrapped in
  the existing `StallIo`. The loopback-source plain path is unchanged.
- jsonrpsee's own loop for a loopback-only `--rpc-bind` is untouched.

### 3.7 Authentication approaches considered

| Approach | Verdict |
|---|---|
| **ML-DSA-65 X.509 certificate, SPKI pinning** (chosen) | Standard TLS 1.3 authentication, supported by the pinned rustls, aws-lc-rs and rcgen. Works with OpenSSL 3.5+ tools (`curl -k --pinnedpubkey sha256//…`, `openssl s_client`). No custom protocol. |
| RFC 7250 raw public keys with ML-DSA | Supported by rustls and about 3.4 KB smaller per handshake (no certificate self-signature). But curl and most tools cannot use raw public keys, and it is a less exercised rustls path. Keep-alive makes the size difference negligible. Possible later switch, since the fingerprint over the SPKI would be identical. |
| Classical certificate (ECDSA/Ed25519) plus an application-layer ML-DSA signature over the TLS exporter (RFC 8446 §7.5, channel binding) | This was the fallback while rustls lacked ML-DSA. It is now a home-made authentication protocol with an extra round trip, and is not needed. |
| KEMTLS / AuthKEM (draft-celi-wiggers-tls-authkem) | Not standardised and not in rustls; implementing it is home-made cryptography. Rejected. |
| Composite ML-DSA + Ed25519 (draft-ietf-lamps-pq-composite-sigs) | Not supported by rustls or webpki. Revisit when it is. |
| Reuse the P2P certificate | P2P certificates are ephemeral and must stay so (D42 linkability), so there is nothing to pin. |
| Authenticate P2P too | P2P peers are anonymous by design (06 §6.1, as in Bitcoin and Monero): there is no identity a node could expect. Authenticating them would require a persistent identity per node, which links its sessions. **The consistent rule is: authenticate where the user chooses a server (RPC endpoints), and stay anonymous among peers.** The ephemeral ECDSA certificate in P2P authenticates nothing, so its algorithm does not affect security. Switching it to ML-DSA would only add about 8 KB per P2P handshake. No P2P change is proposed. |

## 4. Over Tor

**TLS inside Tor is wanted and is mandatory on the onion RPC listener.**

- Tor's circuit and onion-service handshakes (ntor and hs-ntor: X25519; onion identity: Ed25519)
  are classical (08 §8.3). An adversary that records a wallet's traffic today on its guard link,
  or on the relays of the rendezvous path, can later break those layers with a quantum computer.
  Without inner TLS it would then read the plaintext RPC: which transactions the wallet broadcast,
  and from the guard link, from which IP. For a privacy coin, that recovers the link between an
  IP and a transaction that Dandelion++ and Tor were meant to hide. With TLS on `X25519MLKEM768`
  inside, the adversary learns only that this IP talked to some onion service, and when.
- The onion address authenticates the service today, but with Ed25519. The ML-DSA fingerprint adds
  authentication that survives a quantum forger.
- This is consistent with P2P: "Inside Tor the TLS layer is kept" (06 §6.1).
- Cost: one TLS round trip per new connection (about 0.5–1.5 s over Tor) and about 11 KB. Keep-alive
  (§6.4) makes this a per-session cost rather than a per-call one.
- A clearnet endpoint reached through a Tor exit needs TLS in any case: the exit sees the plaintext.

## 5. Fingerprint and URL (D160)

- **Value:** `fp = SHA-256(spki)`, where `spki` is the DER SubjectPublicKeyInfo of the node's
  certificate, including the outer `SEQUENCE` (1 974 bytes for ML-DSA-65). The algorithm OID is
  inside the hashed SPKI, so the fingerprint also fixes the algorithm. The fingerprint needs
  second-preimage resistance: 256 bits classically, about 128 bits against Grover. SHA-256 comes
  from `aws_lc_rs::digest`, with no new crate. This is the hash used by curl's `--pinnedpubkey` and
  by HPKP, so operators can compute it with standard tools:
  `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary`.
- **Text:** bech32m (BIP-350), HRP **`kdn`** ("krado node"), payload exactly the 32 bytes. That
  gives `kdn1` plus 52 data characters plus a 6-character checksum, **62 characters**. It is
  lowercase on output; on input it is all lowercase or all uppercase, as bech32 requires, and is
  normalised to lowercase.
  - This is a short encoding: the payload is below 48 bytes and it is not an address, so it has no
    payload checksum and no F4Jumble (01 §1.6 applies to addresses). The value is a hash, already
    uniformly random, so partial-match attacks gain nothing from jumbling.
  - It has no network suffix (`kdnt`): a key belongs to a node, not to a network, and the wallet's
    genesis check already rejects a node of the wrong network.
  - Why bech32m: the project already uses it (`bech32` =0.11.1 in kd-crypto), the alphabet is
    URL-safe and needs no escaping, and its checksum separates a **typo** ("invalid fingerprint")
    from a **different key** (possible interception). Hex (64 characters) or base64 (44 characters,
    curl's form) have no checksum.
- **URL:** `https://<host>[:<port>][/<path>]#<fingerprint>`. The fragment is exactly one fingerprint
  or absent. Examples:
  `https://203.0.113.7:18481#kdn1…`, `https://[2001:db8::7]:18481#kdn1…`,
  `https://<56 chars>.onion:18481#kdn1…` (through the SOCKS5 proxy, as today).
  A fragment on an `http://` URL is an error. The port defaults to 443 as in any `https` URL, but
  wallets and `get_public_nodes` always write it explicitly.
- **Display:** the full string, grouped in fours after `kdn1` in the GUI for reading aloud. Never
  shown truncated where a user is asked to compare.

## 6. Client side (D161)

### 6.1 Crates

- **New crate `kd-tls`** (sync, no tokio). It contains `crypto_provider()` (aws-lc-rs,
  `X25519MLKEM768` only, the D163 suites), `check_negotiated`, `client_config(verifier, alpn)`,
  `server_config(cert, key, alpn)`, the `Fingerprint` type with its bech32m codec, and
  `PinningVerifier`. kd-p2p uses its provider and checks (P2P behaviour unchanged unless the
  owner extends D163), kd-node its server config, and kd-wallet the client. This is the single
  place where the PQ-only policy is defined.
- **kd-wallet** gains `kd-tls` and through it `rustls` (`default-features = false`, `std`,
  `aws_lc_rs`), `aws-lc-rs` and `rustls-webpki`. TLS runs over the existing blocking
  `TcpStream`, after the SOCKS5 handshake when a proxy is used, through
  `rustls::StreamOwned<ClientConnection, TcpStream>`. Deadlines keep working through the socket's
  read and write timeouts. No async runtime enters the C ABI (removed since, D175).
- `kd-wallet` has `unsafe_code = "deny"` and `wallet-lite` `forbid`. Both are unaffected, since
  the unsafe code lives in dependencies.

### 6.2 Verification algorithm

`PinningVerifier { expected: Expectation, seen: Mutex<Option<Fingerprint>> }`:

- `supported_verify_schemes()` returns `[ML_DSA_65]`.
- `verify_server_cert(ee, …)` parses `ee` with webpki, takes `subject_public_key_info()`, and
  requires the ML-DSA-65 algorithm identifier (a clear error early, although the scheme list
  already forces it). It computes `fp` and stores it in `seen`, then checks it against the
  expectation. **It returns an error before any application data is sent, so a refused node never
  sees a request.**
- `verify_tls13_signature` calls `rustls::crypto::verify_tls13_signature` with the provider's
  algorithms, on the same certificate. `verify_tls12_signature` always fails.
- After the handshake: the group is `X25519MLKEM768`, the version is TLS 1.3 and the ALPN is
  `http/1.1`.

**Expectation and decision rules.** E is the endpoint (lowercase host and explicit port), F_url the
URL fingerprint if any, R the stored record for E if any, and P the presented key's fingerprint.

| Case | Rule | Result |
|---|---|---|
| F_url given | P = F_url | connect. If R exists with another key, R is replaced (the user's explicit pin wins) and a notice says "this key differs from the one first seen on <date>; it matches the fingerprint you gave". |
| F_url given | P ≠ F_url | **fail**: "the node's key does not match the fingerprint in the URL". No override other than editing the URL. |
| no F_url, R exists | P = R.fp | connect. |
| no F_url, R exists | P ≠ R.fp | **key changed: blocked** (6.5 for the UI). The wallet sends nothing to the node. |
| no F_url, no R | — | **first use**: connect, store R = (P, now, source `tofu`), and show a non-blocking notice with the fingerprint ("verify it with the operator if you can"). |
| discovered entry (§7) with fingerprint F_adv | treated as F_url = F_adv, but R is never overwritten by gossip | if R exists with another key: the entry is **skipped** (counts as one of the D136 failures) and a warning is logged and shown in the node list. No modal, because the wallet has other nodes. |

`http://` is allowed only for a loopback host (`127.0.0.0/8`, `::1`, `localhost`) and never through
a proxy. Any other `http://` URL is refused: "remote nodes are reached over https:// (D158)".

### 6.3 Remembered keys (TOFU store)

- **Content per network:** `endpoint → { fp, first_seen (unix seconds), last_used (unix seconds),
  source: "url" | "tofu" | "advertised" }`. At most 1 024 records per network. When the store is
  full, the least recently used `advertised` record is evicted first, then the least recently used
  of the rest.
- **Location:** in the same file as the D136 node list, under a `node_keys` key. For krado-lite
  that is `settings.json` (per network); for kd-wallet-cli and kd-wallet-rpc it is
  `<wallet>.nodes.json`. The Qt GUI passed a path through the C ABI (both removed, D175). The file is written
  atomically (temporary file and rename), because a lost record silently turns a key change into a
  first use. It is mode `0600` on Unix. The records reveal nothing beyond the node list already
  stored there.
- **Discovered entries:** their records (`advertised`) are dropped together with the entry after
  the D136 failure limit (3), so an operator's legitimate rotation recovers through fresh discovery
  with the new advertised key. Each failed attempt shows a warning first.
- The kd-wallet API is `NodeKeys::load(path)`, `check`/`remember`/`forget`, and `list()`. The front
  ends only choose the path.

### 6.4 Connection reuse

Today every call opens a new connection. With TLS, each call would cost a TCP and a TLS round trip
plus about 11 KB, which over Tor is about 1–3 s per call. Proposed for `kd-wallet::http`:

- Keep one TLS connection per `JsonRpc` (`Connection: keep-alive`) and reuse it while it has been
  idle for less than **5 s**. The server's idle timeout is 10 s on public binds (D135), and Tor adds
  latency. A connection that has been idle longer is closed and a new one opened.
- If a reused connection fails before any byte of the response arrives, the call is retried once
  on a fresh connection. This is safe for every node method, because `submit_*` is idempotent at
  the node (a known transaction is reported as known).
- `MAX_HEAD`, response limits and the call deadline are unchanged.
- This is not TLS resumption: each new connection still makes a full handshake.

### 6.5 Front ends

**kd-wallet-cli and kd-wallet-rpc**

- `--node https://host:port#kdn1…` is accepted. A URL without a fingerprint uses TOFU, which
  prints a notice on first use, to stderr for the CLI and to the log for wallet-rpc.
- On a key change the command fails with exit code 3 and a message on stderr:
  ```
  WARNING: THE NODE'S KEY HAS CHANGED — CONNECTION REFUSED
  node      203.0.113.7:18481
  expected  kdn1… (first seen 2026-11-02)
  presented kdn1…
  Either the operator replaced the key, or someone is intercepting the connection.
  Nothing was sent to the node. If the operator confirms the new key, pass it in the URL:
    --node https://203.0.113.7:18481#kdn1…<new>
  ```
- New subcommands: `node-keys list` and `node-keys forget <endpoint>`.
- kd-wallet-rpc returns a dedicated JSON-RPC error (`-46` "node key changed", next to the existing Monero-style codes −38…−45, carrying both
  fingerprints) to its own clients and accepts the new fingerprint only through its `--node` URL.

**krado-lite**

- Settings: the node URL field accepts the fragment. The status line shows the key state: "key
  verified (from URL)", "key known since <date>", "new key (first use) — kdn1…" or "advertised key"
  for discovered nodes.
- **Key change** (pinned node): a red blocking dialog titled "Node key changed — connection
  blocked". It names the node, shows the remembered key with its first-seen date and the
  presented key, explains the two causes, and states that nothing was sent. Buttons: **Disconnect**
  (default), **Use public nodes** (switches to D136 automatic mode), and **Trust the new key…**.
  The last opens a confirmation in which the user must tick "The operator confirmed this
  fingerprint". The wallet does not reconnect on its own while the dialog is open.
- Discovered nodes: a key mismatch appears as a warning in the node list and in the log. The worker
  continues with another node.
- First use: a non-blocking notice showing the fingerprint.

**Qt GUI (while it exists; implemented in historical-commit-048, removed with the C ABI by D175).** This needs a new C ABI version, the next after the current one:

- `kd_wallet_set_node` accepts URLs with a fragment.
- `kd_wallet_set_node_keys_path(w, path)` is new.
- `kd_wallet_node_status` JSON gains `key: { fp, state }`.
- A new error code `KD_ERR_NODE_KEY_CHANGED` carries a message with both fingerprints.
- The GUI shows the message, and the user accepts the new key by entering the URL with the
  fingerprint.

**Not in scope:** kd-stratum and krado-aggregator use `jsonrpsee-http-client` against a loopback
node and keep plain HTTP. A remote node for them means an SSH tunnel, or a later change to the TLS
client. The wallet RPC server (`kd-wallet-rpc`, token-authenticated) also stays plain, since it is
meant for loopback.

### 6.6 Binary size

Measured on the build server's 2026-11-12 `dist` builds, from `nm` symbol sizes (an approximation,
using symbol-name patterns):

- `kradod` (22.6 MB): aws-lc about **1.83 MB**, of which ML-DSA about 0.13 MB; rustls about
  **0.63 MB** (server and client, tokio-rustls); webpki about 0.02 MB; rcgen about 0.02 MB.
- `krado-lite` (20.2 MB): no TLS code today.

**Estimate for the client only** (no rcgen, no tokio-rustls, no server state machine): **+2.0 to
+2.6 MB** for each of krado-lite (about +11–13 %, to about 22.5 MB), kd-wallet-cli, kd-wallet-rpc
and the `libkd_wallet` used by the Qt GUI (removed, D175), for Linux and Windows alike. The implementation step
measures the actual stripped sizes and records them in `docs/dependencies.md`. The build of
wallet-lite and kd-wallet-cli then needs aws-lc-sys (C compiler and cmake). Those are already
required for kradod, and for Windows by llvm-mingw, so the release machinery needs no new tools.

## 7. Public-node discovery carries the fingerprint (D162, amends D136)

D136 is not merged and no network has launched, so its version-2 messages are amended in place
rather than adding protocol version 3:

- `RpcEndpoint` (`0x05`) = `addr ‖ fp (32 B)`, at most 290 B (was 258 B).
- `PublicNodes` (`0x06`) = `n ‖ n × (addr ‖ fp (32 B) ‖ age: u8)`, `n ≤ 250`, at most 72 503 B (was
  64 503 B).
- `fp` is the raw 32-byte SHA-256 of the SPKI of the key that serves the advertised endpoint: the
  onion key for an onion endpoint, the clearnet key for an IP endpoint. So the D42 rule (onion only
  over Tor, IP only over clearnet) also keeps the keys apart.
- **The endpoint table is keyed by `(endpoint, fp)`.** The same `host:port` with two fingerprints
  takes two entries under the existing bounds (1 024 / 128). A peer that gossips a wrong
  fingerprint therefore adds a dead entry but cannot evict or replace the true one. The other
  rules (24 h expiry, direct reports, the IP endpoint matching the connection's remote address)
  are unchanged.
- `get_public_nodes` returns `"host:port#kdn1…"` strings. The wallet's node list stores the
  triple, and a discovered entry is used only with its fingerprint (§6.2).
- The bootstrap list in each release carries fingerprints too (`host:port#kdn1…`). This is the
  strongest anchor, since the release itself is signed.
- What this buys: for an onion endpoint, a wrong advertised key only makes the entry fail (Tor
  already authenticates the onion, classically). For an IP endpoint, an on-path attacker can
  intercept only if they also control the wallet's gossip sources. Without fingerprints, any
  on-path attacker on the first connection could. The weaknesses that remain are those of D136:
  nodes do not verify endpoints, and an eclipse of discovery controls everything.
- Refimpl (`refimpl/kd_ref/p2p.py`) and the `m9_p2p` vectors are regenerated.

## 8. Compatibility

- **Plain HTTP on loopback: kept.** Local tools, a wallet on the node's host and SSH tunnels need
  no key. It is safe because a loopback client is on the node's own host (06 §6.8 already treats
  loopback as trusted).
- **Plain HTTP to remote nodes: removed** on both sides. The wallet refuses `http://` to
  non-loopback hosts, and public and onion listeners refuse plain HTTP with the `403` hint.
- **Old wallets:** none in the field. The testnet starts with TLS. Development wallets get the
  `403` hint, or a TLS-only onion listener closes on them.
- **Order of work:** after D136 (`public-nodes`) and D137 (`tor-hardening`) are merged. If D136 is
  merged first without D162, D162 changes the version-2 encoding before the testnet (no launched
  network depends on it, as with D139). If D137 is not merged, onion RPC TLS would sit on the
  loopback listener and loopback sources would bypass it, so D137 is a prerequisite.

## 9. Spec changes

- **06 §6.1:** a short paragraph saying that the node RPC beyond loopback uses the same TLS profile
  with an authenticated server key (pointer to the new §6.11). Add the 256-bit suite list if D163
  extends to P2P.
- **06 §6.7:** the `RpcEndpoint` and `PublicNodes` encodings and sizes (D162).
- **06 §6.8 RPC:** TLS on public and onion listeners, detection and the `403`, the loopback
  exception, the handshake bucket (16 / 2 s⁻¹) inside the 10 s header deadline, endpoint table
  keyed by `(endpoint, fp)`, and `get_public_nodes` output format.
- **06 new §6.11 "RPC transport" (non-consensus, D158–D160, D163):** the profile, the ML-DSA-65
  identity, separate clearnet and onion keys, the certificate rules, the fingerprint definition and
  encoding, and the URL form.
- **07 §7.10:** endpoints with fingerprints, and the proxy rule unchanged. **New 07 §7.11 "Node
  authentication" (D161):** the rule table of §6.2, the TOFU store, key-change handling,
  `http://` loopback only, and the trust-model update.
- **01 §1.6:** a note that `kdn` is a short bech32m encoding of a fingerprint and not an address
  (no jumbling, no payload checksum, no testnet suffix).
- **08 §8.3:** a new inventory row, "Wallet ↔ node RPC: TLS 1.3, `X25519MLKEM768`, ML-DSA-65 server
  key: yes (confidentiality and node authentication; P2P stays unauthenticated by design)". Also
  update the P2P row if D163 applies. **08 §8.4:** the light-wallet row (content hidden from the
  path, not from the node).
- **spec/README.md:** decision-log entries D158–D163.
- **docs:** `dependencies.md` (new users of the existing pins, measured sizes), `testnet.md`
  (operator setup: fingerprint publication, `--rpc-onion-bind` for onion RPC), the krado-lite
  README, and `state-of-project.md`.

## 10. Implementation plan and effort

Estimates are in agent-days, including tests, after the D136 and D137 merges.

| # | Work | Effort |
|---|---|---|
| 1 | Spec (06 §6.1/6.7/6.8/6.11, 07 §7.10/7.11, 01 §1.6, 08), decision log D158–D163, dependencies.md | 0.5–1 |
| 2 | `kd-tls` crate: provider, profile, `Fingerprint` (bech32m, vectors), `PinningVerifier`, negotiated checks. kd-p2p switched to it with unchanged behaviour (or D163). Fuzz target for the URL and fingerprint parser | 1.5 |
| 3 | kd-node server: key files (generate, load, atomic, 0600), certificate, peek detection and `403`, TLS in `spawn_public` and the D137 onion loop, handshake bucket, `--print-rpc-fingerprint`, `--rotate-rpc-key`, startup log, `--public-rpc` checks. Tests: PQ-only, ML-DSA-only, classical client refused, plain refused from non-loopback, loopback plain kept, deadline | 2.5–3 |
| 4 | kd-wallet client: `https` URLs with fragment, `http` loopback-only, TLS over direct and SOCKS5 streams, keep-alive with a single retry, `NodeKeys` store, errors. In-process tests against kd-node: pinned, TOFU first use, key change (second server key), wrong pin, classical server, onion through a test SOCKS5 server | 3–3.5 |
| 5 | D162: wire fields, `(endpoint, fp)` table, `get_public_nodes` format, wallet node list triples, bootstrap format; refimpl and `m9_p2p` vectors | 1.5–2 |
| 6 | Front ends: kd-wallet-cli (messages, exit code, `node-keys`), kd-wallet-rpc (`--node`, error −46), krado-lite (settings, status, dialogs, node-list warnings, e2e), C ABI version bump and minimal Qt GUI (both removed since, D175) | 2–3 |
| 7 | Build and CI: `check-no-tls12.sh` over `wallet-lite`, Windows cross-builds of krado-lite and the CLI with aws-lc, size measurement, `docs/testnet.md` operator guide, devnet run over Tor | 1 |
| 8 | Independent review and fixes | 1–1.5 |
| | **Total** | **≈ 11–15** |

Critical path: 2 → 3 → 4 → 6. Item 5 can run in parallel with item 4 once item 2 exists.

## 11. Owner decisions

Each line gives the recommendation first:

1. **D158: same port with first-byte detection** (plain HTTP only from loopback sources), or a
   separate TLS-only port (`P2P + 2`) with a second listener.
2. **D159: ML-DSA-65** (category 3, matching ML-KEM-768), ML-DSA-44 (smaller, category 2), or
   ML-DSA-87. Pure ML-DSA without a classical hybrid, since composite certificates are not
   available.
3. **D159: separate clearnet and onion keys** (unlinkability), or one key per node (simpler, but
   it links the node's onion service to its IP).
4. **D159: X.509 self-signed certificate** (tool interop), or RFC 7250 raw public keys (about
   3.4 KB smaller per handshake, few tools).
5. **D160: bech32m `kdn1…` (62 characters, with a checksum)**, lowercase hex (64 characters), or
   curl's base64 (44 characters). In every case the value is `SHA-256(SPKI)`.
6. **D161 TOFU on key change for a user-pinned node: block, and accept only by explicit
   confirmation or a URL fingerprint** (recommended), or warn and continue.
7. **D161 storage of remembered keys: next to the node list** (plaintext settings file, like the
   list), or inside the encrypted wallet database (hides which nodes were used at rest, but keys
   are per wallet and unavailable before the wallet is opened).
8. **D162: amend D136's version-2 messages in place** (before any launch), or add protocol version 3.
9. **D163: 256-bit suites only on the RPC**, and also on P2P? Recommended: yes for both. This is
   compatible, since every peer supports them.
10. **Handshake bucket** 16 burst / 2 per second per client (provisional reference value), and the
    client keep-alive idle limit of 5 s.
11. **Scope:** kd-stratum and krado-aggregator remote RPC over TLS, now or later. Recommended: later;
    they are loopback tools.

## 12. Sources

- rustls releases (0.23.44 ML-DSA by default; 0.23.45 and 0.23.46 advisories):
  <https://github.com/rustls/rustls/releases>
- rustls 0.23.46 aws-lc-rs provider (`SUPPORTED_SIG_ALGS` with `ML_DSA_44/65/87`, no feature gate):
  <https://docs.rs/rustls/0.23.46/src/rustls/crypto/aws_lc_rs/mod.rs.html>
- rustls 0.23.46 ML-DSA signing keys (`PqdsaSigningKey` in `any_supported_type`):
  <https://docs.rs/rustls/0.23.46/src/rustls/crypto/aws_lc_rs/sign.rs.html>
- `ServerCertVerifier` (raw public keys, verify methods):
  <https://docs.rs/rustls/0.23.46/rustls/client/danger/trait.ServerCertVerifier.html>
- aws-lc-rs 1.18.1 `signature` module (`PqdsaKeyPair`, `ML_DSA_65_SIGNING`, pure mode):
  <https://docs.rs/aws-lc-rs/1.18.1/aws_lc_rs/signature/index.html>
- rcgen 0.14.10 `PKCS_ML_DSA_*` under `aws_lc_rs`:
  <https://docs.rs/crate/rcgen/0.14.10/source/src/sign_algo.rs>
- rustls-webpki 0.103.15 `EndEntityCert` / `subject_public_key_info`:
  <https://docs.rs/rustls-webpki/0.103.15/webpki/struct.EndEntityCert.html>
- RFC 9881 (ML-DSA in X.509): <https://www.rfc-editor.org/rfc/rfc9881.html>
- Phoronix on rustls 0.23.44: <https://phoronix.com/news/Rustls-0.23.44-Released>
