# Dependencies

Every cryptographic or consensus-relevant dependency, pinned, with the reason. Versions are chosen at least ~2 weeks after release where possible.

| Crate | Version | Used for | Why this one |
|---|---|---|---|
| RandomX (C++, vendored in `crates/kd-pow/randomx/`) | master after v2.0.1, commit `a901d5bff16517ecf5c98c92c233e8480e259fc4` (2026-10-19) | Proof of work (`kd-pow`, 05 §5.5): RandomX **v2** (`RANDOMX_FLAG_V2` on every VM) and the v2 commitment `randomx_calculate_commitment` as the proof-of-work value | Official reference implementation (tevador/RandomX, BSD-3-Clause), audited default parameters; release v2.0.1 plus every later master fix (x86 JIT v2 code-size fix #340, use-after-free in `randomx_vm_set_cache` #348, JIT page-protection errors reported #359, portable `smulh` UB #362, ARM64/x86 execute-only JIT templates, RISC-V and PPC64 fixes; list in `randomx/VERSION`). Only change: `RANDOMX_ARGON_SALT = "kradoRX\x01"` (D39, D133, `crates/kd-pow/randomx-config.patch`). Built statically by `build.rs` via the `cmake` crate `=0.1.58`; own minimal FFI instead of a binding crate so the patched sources are used. The `kd-pow` tests cross-check the commitment with RustCrypto `blake2` `=0.11.0` (dev-dependency; already in the tree through `argon2`). |
| `sha3` | =0.12.0 (2026-05-15) | SHA3-256: labelled hashes, Merkle roots (`kd-crypto::kdf`, `merkle`) | RustCrypto, `forbid(unsafe_code)`, the maintained SHA-3 implementation of the ecosystem; 0.12 is the current line (SHAKE moved to the `shake` crate) |
| `shake` | =0.1.0 (2026-05-15) | SHAKE256 for `KDF` / `KDF_F` (`kd-crypto::kdf`) | RustCrypto split-out of the SHAKE XOFs from `sha3` 0.12; same maintainers and Keccak core |
| `libcrux-kem` | =0.0.10 (2026-10-07) | X-Wing KEM (`Algorithm::XWingKemDraft06`) in `kd-crypto::kem` | Built on the formally verified libcrux ML-KEM (`libcrux-ml-kem` =0.0.11, pinned transitively) and HACL* X25519, as 01 §1.4 recommends. Implements `draft-connolly-cfrg-xwing-kem-06`; drafts -07…-11 (latest, 2026-09-23) only make editorial changes (SHAKE output length written in bits, text, ASN.1/X.509 appendices) and carry identical test vectors, which the wrapper passes (`tests/xwing_draft_vectors.rs`). 0.0.10 fixes panics on malformed hybrid encodings. Preferred over RustCrypto `x-wing` 0.1.1 (also draft-06, not formally verified). FIPS 203 encapsulation-key check via `PublicKey::decode`. Note: returns an error when the X25519 shared secret is all-zero (low-order point), where the draft would output a secret. `default-features = false` (no `std`/RNG needed: derandomised API only) |
| `bech32` | =0.11.1 (2025-12-02) | bech32m address/key encoding (`kd-crypto::address`) | rust-bitcoin implementation; same major line as Zcash's `zcash_address`. A custom `Checksum` (`Bech32mZip316`: bech32m constants, code length 4 194 368, exactly as Zcash unified addresses) lifts the 90-character limit |
| `f4jumble` | =0.1.1 (2024-12-13) | F4Jumble (ZIP 316) of address payloads > 48 bytes | The Zcash reference crate, used by `zcash_address`; 0.1.2 (2026-10-06) only extends valid lengths to 38–47 bytes, which we never jumble |
| `unicode-normalization` | =0.1.25 (2025-10-30) | NFKD normalisation of the seed passphrase (02 §2.1, as in BIP-39) | The standard Rust implementation (used by `bip39`). The Unicode version of NFKD tables is fixed by this pin; passphrases with characters unassigned in that version may normalise differently in other implementations |
| `thiserror` | =2.0.21 (2026-09-23) | Typed error enums | De-facto standard derive; no runtime code |
| `p3-koala-bear`, `p3-field`, `p3-symmetric`, `p3-poseidon1` (Plonky3; `p3-mds`, `p3-monty-31` through them) | =0.9.0-rc.2 (pre-release, D47; was =0.8.0) | KoalaBear field arithmetic and the generic Poseidon1 round layers that evaluate `π` (`kd-crypto::poseidon`: `Fe`, `H`, `H2`, `Sponge12`), spec 01 §1.2, D191 | The proof framework chosen in D19, so the native hash is bit-identical to the in-circuit one. `π` is the **Poseidon authors' reference instance** (D191): parameters from their script `generate_params_poseidon.sage` (`extgit.iaik.tugraz.at/krypto/hadeshash`, commit `053a1390`), reproduced byte for byte by `refimpl/poseidon_params/`. Evaluation: `p3_poseidon1::Poseidon1ExternalLayerGeneric` with the Cauchy matrix as its `Mds` (dense product `p3_mds::util::mds_multiply`) and `Poseidon1InternalLayerGeneric` (sparse partial rounds, constants from `p3_poseidon1::utils::compute_optimized_constants` / `forward_constant_substitution`), composed by `kd_crypto::poseidon::Permutation24` because Plonky3's `Poseidon1` type accepts only circulant matrices. The round constants are `KOALABEAR_POSEIDON1_RC_24` (identical to the script's). Plonky3's own KoalaBear width-24 matrix is not used: it is not MDS over KoalaBear (`docs/reviews/poseidon1-mds-provenance.md`). The 0.9.0-rc.2 release is Plonky3 commit `fe5e46d755b8a7d9069778361e21b33e5978b377`; the files used are byte-identical on `main` `0d803737b681774186cd283b1fd2d8e493655c82` (2026-10-26); the crates.io packages are pinned by `Cargo.lock` (sha256 `p3-poseidon1` `1146fdd5…6f1a`, `p3-mds` `fcbcdea7…b11d`); `p3-koala-bear` (`2d298600…88a6`) and `p3-monty-31` (`aa494ffa…a450`) are vendored (`vendor/plonky3/`, patches 0010 and 0012: the degree-16 extension of the Q128 proof system, code added only) and pinned by these sha256 in `vendor/verify.sh`. Before D191: `p3-poseidon2`, `default_koalabear_poseidon2_24` |
| BIP-39 English wordlist | embedded (`kd-crypto/src/bip39_english.rs`) | Seed words | Copied verbatim from `bitcoin/bips` `bip-0039/english.txt`; a unit test checks the published SHA-256 `2f5eed53…24dbda` |

Dev-dependencies of `kd-crypto` (tests and vector generation only): `hex` =0.4.3, `serde_json` =1.0.152, `sha2` =0.11.0 (wordlist hash check). `kd-core` uses `hex` and `serde_json` (same pins) for its M1b vectors.
| _to be filled during M1/M2_ | | | |

## `kd-circuit` proof system (M3)

| Crate | Version | Used for | Why this one |
|---|---|---|---|
| `p3-uni-stark`, `p3-fri`, `p3-commit`, `p3-merkle-tree`, `p3-challenger`, `p3-air`, `p3-matrix`, `p3-dft`, `p3-util`, `p3-maybe-rayon` (feature `parallel`), `p3-security` (Plonky3) | =0.9.0-rc.2 (pre-release, D47) | The transaction STARK (04 §4.1): uni-STARK prover/verifier, hiding FRI PCS (`HidingFriPcs`), salted Merkle MMCS with 13-element digests of `π` (`MerkleTreeHidingMmcs` over the project's `RateSqueezeSponge`, D45, D191, D350, D370), rate-11 duplex challenger on `π` (capacity 13), degree-16 challenge field (`q128.rs`), AIR builders and constraint checker, Plonky3's proven-soundness report (parameter tool only) | D19, D47. Same release as the `p3-*` crates of `kd-crypto`, so the in-circuit permutation is the native one. 0.9.0-rc.2 is the version the vendored Plonky3-recursion of the epoch circuit builds on (no stable 0.9.0 yet); the transaction circuit compiled against it unchanged and the permutation test vectors are identical to 0.8.0. Plonky3 was audited by Least Authority in 2024; neither 0.8.0 nor 0.9.0-rc.2 is audited (`docs/benchmarks/plonky3.md` §2). The per-call symbolic AIR analysis is cached by a wrapper AIR (`kd-circuit/src/stark.rs`) through the public API. **`p3-commit`, `p3-fri`, `p3-uni-stark` are vendored and patched** (`vendor/plonky3/`, root `Cargo.toml` `[patch.crates-io]`; series `vendor/patches/plonky3/`: 0001 test dev-dependencies, 0002 randomizer in the quotient commitment, 0003 missing randomization LDEs are an error, 0004 periodic LDE table by period (prover speed only), 0005–0008 backports of upstream verifier/prover hardening made after 0.9.0-rc.2 — #2447 out-of-domain point in `verify_constraints`, #2579 unsamplable FRI grinding is an error, #2580 hiding quotient chunk count / out-of-domain grinding bound / verifier-key width, #2574 a matrix opened at no point is refused; none reachable with the consensus parameters, no transcript, proof or key change; review `docs/reviews/plonky3-post-rc2-review.md`; 0010–0012 the degree-16 extension `X^16 − 3` of `p3-koala-bear`, FRI opening batching for extension degrees above 8, and its fast kernels, D350; `docs/benchmarks/q128.md` §4, §7). **`p3-poseidon1-air` is vendored and patched as well** (D191 step 2, `vendor/patches/plonky3/0009`): its full rounds multiply by the dense matrix instead of assuming a circulant, required by the Cauchy matrix of `π` in the epoch circuits' width-24 Poseidon1 table: the zero-knowledge randomizer shares the quotient commitment (D44, D49; `docs/benchmarks/single-commitment.md`, review `docs/reviews/plonky3-single-commitment.md`). Consensus-critical and maintained by the project (D47 policy); a Plonky3 upgrade must re-port 0002 (0005–0008 are upstream commits and drop out). Upstream #2471 (capped Merkle commitments, `p3-merkle-tree`) and #2438 (hiding-MMCS marker) are not backported; every consensus commitment has cap height 0 and the transaction PCS is built from salted trees only (guards `crates/kd-circuit/tests/p3_fixes.rs`, `crates/kd-epoch/tests/merkle_cap.rs`). |
| `rand` | =0.10.3 | `StdRng` (ChaCha12) seeded from the OS (`SysRng`) for the hiding randomness of each proof (salts, trace masks, random codewords) | The RNG crate Plonky3 0.8 is written against (`rand` 0.10, feature `std_rng`); a seeding failure is a typed prover error, not a panic |
| `serde` | =1.0.228 | The proof encoding (`kd-circuit::codec`, spec 04 §4.1 **Proof encoding (transaction)**, D199): Plonky3's proof types are `serde` types; the project's own data format `codec::wire` (a `Serializer` / `Deserializer`) writes and reads them; `Serialize` bound for proof-size breakdowns | Workspace pin |
| `bincode` (dev-dependency only) | =1.3.3 | Test oracle of the proof codec (`kd-circuit/tests/codec_differential.rs`; also the fuzz workspace's `codec_proof_diff` / `codec_wire_diff`, and the size comparison of `examples/circuit.rs`). Until D199 it was the proof encoder: the format is the one it wrote with little-endian, varint integers, trailing bytes rejected and a 4 MiB limit | Unmaintained (RUSTSEC-2025-0141), so no shipped program links it since D199; as the encoder that defined the format it is the reference the codec is compared with |

Dev-dependencies of `kd-circuit` besides: `proptest` (workspace pin), `hex` (workspace pin) and `sha2` =0.11.0 (the pinned SHA-256 of the proof vectors `tests/vectors/`; the version `kd-crypto`'s tests use).

## `kd-p2p` transport (M6)

| Crate | Version | Used for | Why this one |
|---|---|---|---|
| `rustls` | =0.23.46 | TLS 1.3 for every peer connection (06 §6.1) and the node RPC beyond loopback (06 §6.11: `kd-tls`, the server in `kd-node`, the blocking client in `kd-wallet` over `std::net`, so also kd-wallet-cli, kd-wallet-rpc and krado-lite) | Spec-mandated library. ML-DSA certificates and signatures (`ML_DSA_65`) are enabled by default with the aws-lc-rs provider since 0.23.44, so the RPC's ML-DSA-65 server keys need no extra feature. Built **without** the `tls12` feature, so TLS 1.2 is not compiled in. 0.23.46 (2026-10-14) is younger than two weeks, but it fixes security advisories (GHSA-w44r-93j7-qv28, a ServerHello poisoning the client's key-exchange hints down to classical X25519; GHSA-vp88-798v-h67f; GHSA-c8m5-c952-6cm4; GHSA-h2v8-394m-p7vv) and hardening found since 0.23.45; a security fix outweighs the age rule. |
| `aws-lc-rs` | =1.18.1 | `rustls` crypto provider (`X25519MLKEM768`, AES-256-GCM/ChaCha20 (D163), ECDSA, ML-DSA-65), `rcgen` key generation, the node's ML-DSA-65 RPC keys (`signature::PqdsaKeyPair`, stable API; PKCS#8 seed form) and the SHA-256 of key fingerprints (`digest`, 06 §6.11) | The rustls provider that ships the hybrid `X25519MLKEM768` group (ML-KEM-768 from AWS-LC, FIPS-validated code base). Pinned as a direct dependency so it cannot drift. Builds `aws-lc-sys` =0.45.0 (C, cmake). |
| `rustls-webpki` | 0.103.16 (lockfile) | Parsing the peer's end-entity certificate to check the TLS 1.3 `CertificateVerify` signature; the RPC client takes the certificate's `SubjectPublicKeyInfo` from it (through `rustls::server::ParsedCertificate`) for the fingerprint | Transitive (no direct dependency: the ML-DSA-65 verification algorithm is the provider's own entry, narrowed by `kd-tls`). 0.103.16 adds a distrust list for web-PKI intermediates, which does not matter here (no chain validation). |
| `rcgen` | =0.14.10 | Ephemeral self-signed P2P certificate (ECDSA P-256) generated at startup; the node's self-signed ML-DSA-65 RPC certificate (`PKCS_ML_DSA_65`, `kd-tls` feature `server`, D159) | Standard rustls-ecosystem certificate generator, on the same aws-lc-rs backend. The P2P certificate only proves possession of the handshake key (peers are anonymous by design). rcgen 0.14.10 can generate but not load an ML-DSA key from PKCS#8 (`KeyPair::from_pkcs8_der_and_sign_algo` panics on ML-DSA), so `kd-tls` signs the RPC certificate through rcgen's `SigningKey` trait with the aws-lc-rs `PqdsaKeyPair` loaded from the key file: rcgen only encodes, aws-lc-rs signs. Server-only: wallets do not link rcgen. |
| `tokio-rustls` | =0.26.6 | Async adapter of `rustls` for `tokio` (P2P, and the node's RPC listeners, 06 §6.11) | The maintained official adapter; `default-features = false` so it does not turn `tls12` back on. |
| `tokio` | =1.53.3 | Async runtime, TCP, timers | Workspace runtime (architecture.md). 1.53.3 fixes RUSTSEC-2026-0386 (`AsyncFd` safe constructors violate I/O safety; `AsyncFd` is not used here, but the advisory makes `cargo audit` fail); node audit 2026-11-15 F3. |
| `tokio-socks` | =0.5.3 | SOCKS5 client for Tor (remote DNS for `.onion`, username/password for stream isolation) | Small, maintained; sends host names as `DOMAINNAME` and never resolves them locally. |

## `kd-node` networking and daemon (M6)

No new crates. `kd-node` now depends on `kd-p2p` (path), uses the workspace `getrandom` pin (=0.4.2) for Dandelion++ salts, compact-block short-id nonces, `Ping` nonces and miner extra-nonces, and enables the `signal` feature of the workspace `tokio` pin for SIGINT/SIGTERM handling in `kradod`.

### Public node RPC (D135)

| Crate | Version | Used for | Why this one |
|---|---|---|---|
| `hyper` | =1.12.0, `default-features = false`, features `server`, `http1` | The node RPC's own HTTP/1.1 connections on a public bind (`kd_node::rpc::http`): header read deadline, which jsonrpsee's accept loop does not set | Already in the lock file through `jsonrpsee-server` with these features; no extra code is compiled |
| `hyper-util` | =0.1.21, `default-features = false`, feature `tokio` | `TokioIo` / `TokioTimer` adapters for those connections | Already in the lock file through `jsonrpsee-server` with this feature; no extra code is compiled |

### Post-quantum TLS on the node RPC (06 §6.11, D158–D163)

No new crate. The workspace crate `kd-tls` (synchronous, no tokio) holds the PQ-only profile shared by P2P and the RPC, the `kdn1…` fingerprint codec and the pinning verifier; it uses the existing pins of `rustls`, `aws-lc-rs` and `bech32` (the `kdn` text form, plain bech32m), and `rcgen` behind its `server` feature. New users of existing pins: `kd-node` (`kd-tls` with `server`, `tokio-rustls`, `base64` for curl's `sha256//…` form of a fingerprint), `kd-wallet` (`kd-tls`, `rustls` with `default-features = false` and `std`, `aws_lc_rs`: no `tls12`; each repository runs its own `scripts/check-no-tls12.sh`). The wallets now build `aws-lc-sys` (C compiler and cmake), as `kradod` already did. Binary size: the design estimated +2.0–2.6 MB per wallet binary (aws-lc ≈ 1.8 MB, rustls client ≈ 0.4 MB); the stripped sizes are to be measured with the next `scripts/release.sh` build.

The offline archive inspector directly uses the already pinned AWS-LC SHA-256 streaming
API, on the same file handle as the checked redb database (D291).

## Wallet (M7)

| Crate | Version | Used for | Why this one |
|---|---|---|---|
| `redb` | =4.3.0 (now a `[workspace.dependencies]` pin; `kd-storage` keeps the same exact pin) | Wallet database (`kd-wallet::db`): notes, tag index, channels, counter reservations, contact list / `eseed`s, sent transactions, undo journal for reorgs | Same embedded ACID store as the node (architecture.md "Persistence"); pure Rust, no `unsafe` in our code |
| `getrandom` | =0.4.2 (workspace pin) | OS CSPRNG for seed entropy, dummy inputs (04 §4.3), input/output order (07 §7.2); first-contact `r` is drawn inside `kd-core` | The standard minimal OS-randomness crate; no userspace PRNG involved |
| `jsonrpsee` | =0.26.1, features `server`, `client-core` | `kd-wallet-rpc` server (and the node's RPC) | Already used by the node. The `http-client` feature was dropped from the workspace pin because it enables `jsonrpsee-http-client`'s default `tls` feature, which pulled `hyper-rustls` and turned on `rustls/tls12` for the whole workspace (contradicting the PQ-only, TLS-1.3-only transport of `kd-p2p`) |
| `jsonrpsee-http-client` | =0.26.1, `default-features = false` (dev-dependency only) | Plain-HTTP JSON-RPC client in tests of `kd-node` and `kd-wallet-rpc` | No TLS stack. The wallet library itself uses a ~150-line blocking HTTP/1.1 client over `std::net` (`kd-wallet::http`), so the wallet library needs no async runtime |

## Secret handling and wallet encryption at rest (07 §7.6)

| Crate | Version | Used for | Why this one |
|---|---|---|---|
| `zeroize` | =1.9.1 (2026-10-06), feature `derive` | Wiping secrets on drop: `Seed`, `MasterSecret`, `XWingSecretKey`, `XWingDecapsKey`, `SharedSecret` (`kd-crypto`); `SpendingKey`, `Ivk`, `Fvk`, `DepositAddress`, `ChannelKey`, `FirstContact`, `SpendInput` (`kd-core`); key material, records with channel secrets / `eseed`s and passwords (`kd-wallet*`) | RustCrypto, the standard volatile-write zeroisation crate; already in the lock file through `libcrux`/`rustls` dependencies. 1.9.1 (15 days old) is the version already locked; its `Zeroizing` has a redacted `Debug` |
| `subtle` | =2.6.1 (2024-06-24) | Constant-time equality (`ConstantTimeEq`) of every secret type, replacing derived `PartialEq`; constant-time check of the wallet-rpc `Authorization` header | dalek/RustCrypto standard; already transitive |
| `argon2` | =0.6.0 (2026-08-27), `default-features = false`, features `alloc`, `zeroize` | Argon2id (RFC 9106, v0x13) password → 32-byte file key; parameters m = 64 MiB, t = 3, p = 1 and a 16-byte random salt in the plaintext file header (`kd-wallet::crypt`) | RustCrypto `password-hashes`, pure Rust, `forbid(unsafe_code)` outside optional SIMD; first stable release of the 0.6 line (0.5.3 is from 2024 and predates the current `blake2` 0.11). Pulls `blake2` =0.11.0, `base64ct` =1.8.3 |
| `chacha20poly1305` | =0.11.0 (2026-06-28), `default-features = false`, features `alloc`, `zeroize` | XChaCha20-Poly1305 for every wallet record holding key material or note secrets (random 24-byte nonce per record; AAD binds table and key) | RustCrypto AEADs (an earlier release was audited by NCC Group); the key is zeroised on drop with the `zeroize` feature. Pulls `chacha20` =0.10.2, `poly1305` =0.9.1, `aead` =0.6.1 |
| `libcrux-traits` | =0.0.9 | `arrayref::Kem` trait of `libcrux_kem::XWing`: expanded X-Wing decapsulation keys (`kd-crypto::kem::XWingDecapsKey`), so wallets do not re-run ML-KEM key generation per trial decapsulation | The trait crate of the already used `libcrux-kem` =0.0.10 (same version it depends on); same formally verified ML-KEM / HACL* X25519 code paths, checked against the draft vectors and the seed-form API in tests |
| `kd-pow` (workspace) | — | RandomX v2 light-mode verification (hash + commitment) of every header the wallet ingests (`kd-wallet::pow`, review item D), with the ASERT target recomputed by `kd-consensus` | The node's own RandomX build (vendored, patched salt); ~256 MiB per cached seed key; can be switched off (`WalletConfig::verify_pow`, `--no-verify-pow`, `kd_wallet_set_verify_pow`) |
| `rpassword` | =7.5.4 (2026-05-31) | Password / seed-phrase prompts without echo in `kd-wallet-cli` and `kd-wallet-rpc` | The common no-echo terminal reader (used by many CLIs); small, depends only on `libc` / `rtoolbox` =0.0.6 |
| `tower` | =0.5.3, `default-features = false` | `ServiceBuilder` / `Layer` for the wallet-rpc HTTP middleware (authentication, host filter) | Already in the lock file through `jsonrpsee-server`; no extra code is compiled |
| `base64` | =0.22.1 | Encoding of the HTTP Basic credentials of `kd-wallet-rpc --rpc-login` | Already in the lock file; standard implementation |

## Stratum bridge (`kd-stratum`)

No new crates. `kd-stratum` uses the workspace pins of `tokio` (+ `signal`), `jsonrpsee`, `serde_json`, `hex`, `clap`, `tracing`, `tracing-subscriber`, `getrandom` and `ruint`, and `kd-pow` / `kd-core` (path). `jsonrpsee-http-client` =0.26.1 (`default-features = false`, no TLS) is a regular dependency here (the daemon RPC client), not only a dev-dependency; plain HTTP to a loopback daemon. `socket2` =0.6.5 (already in the tree through `tokio`, same version) makes IPv6 Stratum listeners IPv6-only (`IPV6_V6ONLY`), so that `[::]` and `0.0.0.0` bind on one port on every platform (D184, as P2Pool).

## Epoch aggregation (`kd-epoch`, `kd-aggregator`, M8)

| Crate | Version | Used for | Why this one |
|---|---|---|---|
| Plonky3-recursion (`p3-circuit`, `p3-circuit-prover`, `p3-recursion` and their path dependencies `p3-poseidon1-circuit-air`, `p3-poseidon2-circuit-air`, `p3-poseidon-circuit-cols`) | vendored, commit `3a69ba6` + `vendor/patches/` | Recursive verification of transaction and node proofs, batch-STARK node proofs, verifier-key and proof artifacts; the epoch circuits use the width-24 **Poseidon1** table (`p3-poseidon1-circuit-air`, `π` with its Cauchy matrix, D191; `kd-epoch` also uses the crate in its tests); `p3-poseidon2-circuit-air` is compiled as a dependency of the prover but no krado circuit uses it | The only recursion stack for Plonky3 0.9 (D47, `docs/benchmarks/epoch-aggregation.md`); vendored and frozen because the verifier keys are consensus constants (`vendor/README.md`). Unaudited, upstream marks it not for production — listed for the audit scope |
| `p3-batch-stark`, `p3-lookup` | =0.9.0-rc.2 | Batch-STARK common data and LogUp gadget used by the recursion API; the batch prover's and verifier's proof of work before the LogUp challenges (D192, `NodeParams::lookup_pow_bits`) | Same Plonky3 release as the rest of the proof stack (D47) |
| `rayon` | =1.12.0 | Global prover thread pool (`epoch-tool`, aggregator `--threads`), parallel node jobs, and the wallet's first-contact trial decapsulations (`kd-wallet`, `WalletConfig::scan_threads`) | Already in the lock file through Plonky3 |


## Fuzzing (`fuzz/`, development only)

The cargo-fuzz project `fuzz/` is its own workspace (not a member of the main one) and is never
built by `scripts/check.sh` or shipped; it only links the workspace crates against libFuzzer
(`docs/testing.md`, "Fuzzing"). Its `Cargo.lock` started as a copy of the root lock file, so it
resolves the same versions; it repeats the root `[patch.crates-io]` so the vendored Plonky3 is
the one under test.

| Crate / tool | Version | Used for | Why this one |
|---|---|---|---|
| `libfuzzer-sys` | =0.4.13 (2026-06-04) | libFuzzer runtime and the `fuzz_target!` macro of every fuzz target | The rust-fuzz project's binding, the one cargo-fuzz generates; bundles LLVM libFuzzer sources |
| `cargo-fuzz` | 0.13.2 (2026-06-09), installed with `cargo +1.96.1 install cargo-fuzz --version 0.13.2 --locked` | Builds the targets with coverage instrumentation (`scripts/fuzz.sh build`) | The standard driver of `libfuzzer-sys`; a build tool, not linked into anything |
| Rust nightly | `nightly-2026-10-01` (`FUZZ_TOOLCHAIN`) | Required by cargo-fuzz (`-Z` sanitizer-coverage flags) | Pinned by date for reproducible fuzz builds; the product itself builds with stable 1.96.1 |

## Aggregator overlay (`kd-agg-net`, 06 §6.10)

No new crates. `kd-agg-net` uses the pins already recorded: `sha3` =0.12.0 (as `kd-crypto`, for
`manifest_id` / `proof_id` and the mock backend), the workspace `tokio`, `thiserror`, `hex`,
`serde_json`, `getrandom`, `tracing`, and `kd-p2p` / `kd-core` (path); `proptest` for tests.
`kd-p2p` gained a configurable ALPN (`TransportConfig::alpn`) and the `AGGREGATOR` service bit;
its TLS stack and pins are unchanged.

## Desktop light wallet `krado-lite` (separate repository, crate `kd-wallet-gui`, `docs/gui-lite/README.md`)

The separate krado-lite repository is a Cargo workspace with its own `Cargo.lock` (the crates below are
not in the root lock file); its versions of the shared crates are kept equal to the root pins.

User-interface crates only: no cryptographic dependency is added (the wallet's cryptography is
`kd-wallet`'s). Nothing here is consensus-relevant.

| Crate | Version | Used for | Why this one |
|---|---|---|---|
| `eframe` / `egui` (with `epaint`, `emath`, `ecolor`, `egui-winit`, `egui_glow`) | =0.36.2 (2026-09-08) | The window, the immediate-mode UI, the OpenGL renderer; `default-features = false`, features `glow`, `x11`, `wayland`, `default_fonts` (no `wgpu`, no `accesskit`, no `persistence`) | The framework chosen by the user; pure Rust, MIT OR Apache-2.0. 0.37.0 (2026-10-15) is younger than two weeks. Bundles the fonts Hack (MIT), Ubuntu Light (Ubuntu Font Licence 1.0) and Noto Emoji (OFL-1.1) |
| `winit` | =0.30.13 | Not used directly: enables `wayland-dlopen` and `wayland-csd-adwaita`, which eframe's feature set leaves off (Wayland libraries loaded at run time, client-side window decorations on GNOME) | The version eframe 0.36.2 requires; Apache-2.0 |
| `qrcode` | =0.14.1 (2024-07-05), `default-features = false` | QR codes of addresses (drawn as rectangles; no image backend) | Pure Rust, small, MIT OR Apache-2.0; no newer release |

Transitive crates of the GUI stack on Linux (128 crates not used by the root workspace;
`cargo tree -e normal` in the separate krado-lite checkout): `glutin` / `glutin-winit` / `glow` (OpenGL through
GLX or EGL), `x11-dl`, `x11rb`, `xkbcommon-dl`, `wayland-client` / `wayland-sys` (dlopen),
`smithay-client-toolkit`, `sctk-adwaita` with `tiny-skia` (BSD-3-Clause) and `ab_glyph`
(window decorations), `arboard` / `smithay-clipboard` (clipboard; `arboard` pulls `image` with
`png` / `tiff` / `jpeg` decoders for clipboard images, unused here), `ahash` (hash maps, not used
for security). Licences: MIT, Apache-2.0, MIT OR Apache-2.0, Zlib alternatives, BSD-2/3-Clause,
`self_cell` (Apache-2.0 OR GPL-2.0-only, used under Apache-2.0), `byteorder-lite` / `memchr`
(Unlicense OR MIT). No system library is linked at build time; X11, Wayland, xkbcommon and
OpenGL are loaded at run time.

## Windows x86_64 cross-build (`scripts/release.sh --windows`, docs/testnet.md §1.2)

No new crates: the Windows-only crates (`windows-sys`, `windows-targets`, `windows_x86_64_gnullvm`,
`clipboard-win`, `winapi`, …) were already in both lock files, which list every platform's
dependencies; nothing is resolved anew. The build tools:

| Tool | Version | Used for | Why this one |
|---|---|---|---|
| Rust target `x86_64-pc-windows-gnullvm` | std of toolchain 1.96.1 (`rustup target add`) | The Windows executables | Tier-2 target with host tools; pairs with llvm-mingw (lld, libc++, libunwind, UCRT) instead of GCC's libgcc/libstdc++ |
| llvm-mingw | release `20261006` (2026-10-07, LLVM/clang 23.1.3), `llvm-mingw-20261006-ucrt-ubuntu-22.04-x86_64.tar.xz`, sha256 `5f9c6ed95b2d4bdb2869a488c5fd5857fbdabcf288a0aa3eb1da43f6a08d8ab4` | C/C++ cross compiler (RandomX, aws-lc), linker, archiver; libc++ and libunwind are linked statically into the executables | Portable tarball (no system packages), the standard clang-based mingw-w64 toolchain (mstorsjo/llvm-mingw); runtime libraries under Apache-2.0 WITH LLVM-exception (no attribution required for binaries) and the mingw-w64 CRT code (mostly public domain, some files ZPL-2.1 or BSD/MIT-style, `COPYING.MinGW-w64-runtime`) |
| wine | the build machine's (`wine-10.0` on the build server) | Smoke test of the zip (`--help`, `kradod.exe --rx-selftest`) | Optional; skipped when not installed |

## Linux ARM64 cross-build and Windows icons (`scripts/release.sh --arm64`, D188)

No new crates: `crates/kd-buildinfo` (the version string with the git commit and the Windows
icon resource) is a workspace crate without dependencies, used only as a build-dependency. The
build tools:

| Tool | Version | Used for | Why this one |
|---|---|---|---|
| Rust target `aarch64-unknown-linux-gnu` | std of toolchain 1.96.1 (`rustup target add`) | The Linux ARM64 executables; since the static builds (below) only krado-lite | Tier-1 target |
| Bootlin `aarch64--glibc--stable-2024.05-1` | `aarch64--glibc--stable-2024.05-1.tar.xz` from toolchains.bootlin.com, sha256 `b0fad860eb94b503a56d66ca8b9ba06d2d4826943e37ebd1d7217423f6ea5bb2` (GCC 13.3, binutils 2.41, glibc 2.39) | Was the C/C++ cross compiler, linker and sysroot; **replaced** by the static builds below | — |
| qemu-user | Debian 13 `qemu-user` 10.0.13 (extracted from the `.deb`, not installed) | Smoke test of the ARM64 tarballs (`--help`, `--version`, `--rx-selftest` with the RandomX ARM64 JIT) | Optional; skipped when `qemu-aarch64` is not found |
| `x86_64-w64-mingw32-windres` | of llvm-mingw `20261006` (above) | Compiles the icon and version resource of the Windows executables (`kd-buildinfo`); its COFF output has no timestamp (reproducible) | Part of the toolchain already used; no resource crate (`winres`, `embed-resource`) needed |

## Static Linux builds (D188 amended, owner decision 2026-11-16 on R13)

The Linux programs are static `*-unknown-linux-musl` executables; krado-lite stays dynamic
towards glibc (it loads the system's graphics libraries) and is built against glibc 2.31
(docs/testnet.md §1.1, §1.4). The toolchains are portable tarballs, nothing is installed; their
sha256 values were checked against the `.sha256` files Bootlin publishes next to them.

| Tool / crate | Version | Used for | Why this one |
|---|---|---|---|
| Rust targets `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` | std of toolchain 1.96.1 (`rustup target add`) | The static Linux programs (`-C target-feature=+crt-static`; static PIE: x86-64 by the target's default, aarch64 through `scripts/static-pie-cc`, as the target's default there is a static non-PIE executable) | Tier-2 targets with host tools. Their self-contained objects are linked in: musl 1.2.5's `libc.a` (the same 1 937 symbols as Bootlin's musl 1.2.5), the C runtime start files (`rcrt1.o`, `crtbeginS.o`, `crtendS.o` for static PIE) and LLVM's libunwind |
| Bootlin `x86-64--musl--stable-2024.05-1` | `x86-64--musl--stable-2024.05-1.tar.xz`, sha256 `f3cf417d28e7df95bdab632ff837de66ac03145bd0e1dd78cc89aadfa6e31526` (GCC 13.3, binutils 2.41, musl 1.2.5) | C/C++ compiler for RandomX and aws-lc, `libstdc++.a`, linker driver (`X86_64_MUSL_CROSS=<dir>/bin/x86_64-buildroot-linux-musl-`) | The standard prebuilt Buildroot cross toolchains with C++ (the `musl-gcc` wrapper of Debian's `musl-tools` has no C++ library). Its musl is the version Rust bundles (1.2.5), so headers and `libc.a` match. Bootlin's 2026.08 toolchains (GCC 15.3, musl 1.2.6) would not match Rust's `libc.a` |
| Bootlin `aarch64--musl--stable-2024.05-1` | `aarch64--musl--stable-2024.05-1.tar.xz`, sha256 `f847da1195325525f3f07eef045ef40c6b48464a37e0f7fea77360dfe0bc1aa1` (GCC 13.3, binutils 2.41, musl 1.2.5) | The same for aarch64 (`AARCH64_MUSL_CROSS=<dir>/bin/aarch64-buildroot-linux-musl-`) | As above |
| Debian 11 "bullseye" sysroot (`scripts/glibc-sysroot.sh amd64` or `arm64 DIR`) | `libc6`, `libc6-dev` 2.31-13+deb11u11, `libgcc-s1`, `libgcc-10-dev`, `libstdc++6`, `libstdc++-10-dev` 10.2.1-6, `linux-libc-dev` 5.10.223-1, `libcrypt1`, `libcrypt-dev` 4.4.18-4 of the final point release 11.11, pinned by SHA256 in the script | krado-lite: glibc 2.31 headers and libraries to link against, GCC 10's `libstdc++.a` (linked statically) and C runtime objects | glibc 2.31 runs on Debian 11, Ubuntu 20.04 and newer. The pins come from the archive's signed metadata (bullseye `InRelease` with good signatures by the Debian archive keys, then `Packages.xz`). Bootlin's toolchains of that era were tried first and rejected: their GCC 9.3.0 has the memcmp miscompilation GCC PR 95189, which aws-lc-sys refuses to build with, and Bootlin's only x86-64 toolchain with glibc ≤ 2.31 targets `-march=corei7` (its prebuilt libraries are not x86-64-baseline). Debian's packages are built for the baseline |
| clang (the build machine's) | Debian 13 clang 19.1.7 (`clang --target=<triple> --sysroot=…`, wrappers written by `scripts/glibc-sysroot.sh`); `llvm-ar`; rust-lld (Rust's `gcc-ld/ld.lld`) as the linker | krado-lite: C/C++ compiler for RandomX and aws-lc, linker driver | A cross compiler for both architectures without a separate toolchain; the host's GNU `ld` cannot link aarch64, rust-lld can |
| `mimalloc` / `libmimalloc-sys` (crates) | =0.1.52 (2026-05-22) / 0.1.49 (bundles mimalloc 3.3.2, C, built by `cc`) | `crates/kd-alloc`: the global allocator of the shipped programs and the benchmark programs on musl targets only (`[target.'cfg(target_env = "musl")'.dependencies]`; nothing on glibc, Windows, macOS) | musl's malloc made the multithreaded provers much slower than glibc's (`docs/benchmarks/musl.md`); mimalloc (Microsoft, MIT, the Rust crate MIT) was the preferred replacement. Default features: the `secure` feature (`MI_SECURE=4`: guard pages, randomised and encoded free lists, double-free detection) was measured on 2026-11-17 and not enabled by the owner's rule (≤ ~10 % on every proving and verification metric): +12–13 % on the epoch leaf and chain-node provers and node-proof verification, and the node's chain-proof verification about 420× slower (`docs/benchmarks/musl.md`) |

musl libc is under the MIT licence; its copyright file (`contrib/licences/musl-COPYRIGHT`, musl
1.2.5's `COPYRIGHT` verbatim) is shipped as `LICENSE-musl` in every Linux tarball. libstdc++ and
libgcc are GPL-3.0 with the GCC Runtime Library Exception (any licence for programs compiled
with them), LLVM's libunwind Apache-2.0 WITH LLVM-exception (no attribution needed for
binaries).

## Licences (D187)

krado is under the BSD-3-Clause licence (`LICENSE`, copyright "The krado developers"). Code in
the repository under other licences:

| Path | Licence | In the release binaries |
|---|---|---|
| `crates/kd-pow/randomx/` (RandomX, tevador and the Monero Project) | BSD-3-Clause (`randomx/LICENSE`, shipped as `LICENSE-RandomX`) | yes |
| `vendor/plonky3/` (Plonky3 `p3-commit`, `p3-fri`, `p3-uni-stark`, `p3-poseidon1-air`, `p3-monty-31`, `p3-koala-bear`, patched) | MIT OR Apache-2.0 (`vendor/plonky3/LICENSE-MIT`, `LICENSE-APACHE`) | yes |
| `vendor/plonky3-recursion/` (Plonky3-recursion, patched) | MIT OR Apache-2.0 (its `LICENSE-MIT`, `LICENSE-APACHE`) | yes (epoch proofs) |
| `contrib/xmrig/` (patches to XMRig) | GPL-3.0-or-later (`contrib/xmrig/LICENSE-NOTE.md`) | **no**: never compiled into, linked into or shipped with a krado program |

The crates of the shipped programs (`cargo tree -e normal,build --target all` of kradod,
kd-wallet-cli, kd-wallet-rpc, kd-stratum, krado-aggregator, krado-p2pool and krado-lite; 523
crates, 2026-11-16) are all under permissive licences compatible with BSD-3-Clause: MIT,
Apache-2.0 or both (most), BSD-2/3-Clause, ISC, Zlib, BSL-1.0 (`clipboard-win`, `error-code`;
Windows krado-lite only), Unicode-3.0 (`icu_*`, `zerovec`, … through `url`/`idna`), CC0-1.0 or
MIT-0 alternatives, Unlicense OR MIT, and the fonts bundled by egui (OFL-1.1, Ubuntu Font
Licence 1.0). Copyleft only as an alternative, never as the only choice:

| Crate | Licence expression | Used under |
|---|---|---|
| `self_cell` 1.3.0 (krado-lite) | Apache-2.0 OR GPL-2.0-only | Apache-2.0 |
| `r-efi` 5.3.0, 6.0.0 (through `getrandom`, UEFI targets only, not compiled for ours) | MIT OR Apache-2.0 OR LGPL-2.1-or-later | MIT |

`fastrlp` (MPL-2.0) and `ring` appear in `cargo metadata` through features that only
dev-dependencies enable; they are not built into any shipped program. The C/C++ runtime on
Linux: musl libc (MIT, `LICENSE-musl`), libstdc++ and libgcc (GPL-3.0 with the GCC Runtime
Library Exception) and LLVM's libunwind (Apache-2.0 WITH LLVM-exception), all linked
statically; krado-lite uses the system's glibc (LGPL-2.1+, dynamic) with a static libstdc++.
On Windows libc++ / libunwind (Apache-2.0 WITH LLVM-exception) and the mingw-w64 CRT. mimalloc
(MIT, through `libmimalloc-sys`) is compiled into the static Linux programs.
aws-lc (through `aws-lc-sys`) is ISC, Apache-2.0, MIT, BSD-3-Clause and OpenSSL-derived
code under the same terms. The MIT, BSD and ISC licences ask that their copyright notices go
with binary copies: every release archive carries `THIRD-PARTY-NOTICES`
(`scripts/third-party-notices.py`): each crate compiled into its programs for its target, with
its licence expression and the licence texts of its package (for the few packages without a
licence file, the standard Apache-2.0 text or the MIT text with the package's authors).

## Owner-only token file of `kd-wallet-rpc` on Windows (owner decision 2026-11-15)

| Crate | Version | Used for | Why this one |
|---|---|---|---|
| `windows-sys` | =0.61.2, Windows targets only; features `Win32_Foundation`, `Win32_Security`, `Win32_Storage_FileSystem`, `Win32_System_SystemServices`, `Win32_System_Threading` | `kd-wallet-rpc::private_file`: the bearer token file is created with `CreateFileW` and a security descriptor whose protected DACL has one ACE granting the process token's owner SID full access, so nothing is inherited from the folder (as Monero's `tools::private_file::create`, which takes `TokenOwner`; owner decision 2026-11-16 — in an elevated process the owner may be the Administrators group, as for Monero's file) | Already in both lock files (through `tokio`, `jsonrpsee`, `eframe`, …): no new crate. Microsoft's raw bindings, MIT OR Apache-2.0; the `unsafe` calls are confined to that module (the crate's lints: `unsafe_code = "deny"` with one `allow`, `undocumented_unsafe_blocks = "deny"`) |

No cryptography; nothing consensus-relevant.

## Advisory refresh (node audit 2026-11-15, F3)

No new crates; lock-file updates only (`Cargo.lock`, `wallet-lite/Cargo.lock`, `fuzz/Cargo.lock`):

| Crate | Was | Now | Why |
|---|---|---|---|
| `tokio` | 1.53.2 | 1.53.3 (pin `=1.53.3`) | RUSTSEC-2026-0386 (`AsyncFd` I/O safety; not used here) |
| `ctutils` | 0.4.3 | 0.4.8 | RUSTSEC-2026-0385 (`Choice` mask generation and u128 comparisons could compile to branches). Transitive through `digest` 0.11 (`sha3`, `blake2` → `argon2`): the wallet's password hashing is the relevant user |
| `rustix` | 1.1.5 | 1.1.6 | RUSTSEC-2026-0486 (xattr functions with a zero-length buffer; not used here). Transitive |

## Dependency audit (`deny.toml`, `scripts/deny.sh`)

`scripts/deny.sh` runs cargo-deny (reviewed version 0.22.0) with the root `deny.toml` over
`Cargo.lock` and `fuzz/Cargo.lock`; run the standalone wallet's script in its own checkout
as well. RustSec advisories and the licence allowlist apply to all three lockfiles. Core
uses registry/path dependencies. Lite additionally allows only the canonical core Git URL,
with exact manifest/lock commit validation; no other Git source is approved. Duplicate
versions remain warnings. Historical combined-tree lock updates below retain their scope.
The release targets are the graph targets. Not part of
`scripts/check.sh`, because the advisory database is fetched from GitHub (`docs/testing.md`
"Dependency audit").

First run, 2026-11-20 (advisory database of that day): no vulnerability, no licence outside the
list, no foreign source. Accepted in `deny.toml`, each with its reason:

| Finding | Crate, workspaces | Disposition |
|---|---|---|
| RUSTSEC-2025-0141, unmaintained | `bincode` 1.3.3: root (dev-dependency of `kd-circuit`) and fuzz (`kd-fuzz`) only; no longer in krado-lite | Since D199 only the test and fuzzing oracle of the proof codec (table "`kd-circuit` proof system" above); no shipped program links it (`cargo tree -e normal` of the root and krado-lite workspaces). Until D199 it was the proof encoding (T11, closed) |
| RUSTSEC-2024-0436, unmaintained | `paste` 1.0.15: all three, through `p3-field` | A proc-macro, no run-time code; Plonky3-recursion's own `deny.toml` ignores it too |
| RUSTSEC-2026-0192, unmaintained | `ttf-parser` 0.25.1: krado-lite only (`winit` → `sctk-adwaita` → `ab_glyph`) | Window decorations on Wayland; parses only the fonts shipped with the program. No safe upgrade exists |
| licence NCSA | `libfuzzer-sys` 0.4.13 (`(MIT OR Apache-2.0) AND NCSA`, the bundled libFuzzer): fuzz only | Development only, never in a shipped program; a per-crate exception |

Duplicate versions of cryptographic crates (warnings; none of them in krado's own cryptography,
which uses `sha3` 0.12 / `digest` 0.11 and `getrandom` 0.4; removing them needs upstream
releases, so no version was changed):

| Crate | Versions | Where the older ones come from |
|---|---|---|
| `digest`, `block-buffer`, `crypto-common`, `cpufeatures` | 0.10.7 / 0.11.3, 0.10.4 / 0.12.1, 0.1.7 / 0.2.2, 0.2.17 / 0.3.1 | `sha1` 0.10.7 ← `soketto` 0.8.1 ← `jsonrpsee-server` 0.26.1 (the RPC server's WebSocket handshake; the node's RPC refuses WebSocket upgrades, `kd-node/tests/rpc_access.rs`) |
| `rand`, `rand_core`, `rand_chacha` | 0.8.8 / 0.9.5 / 0.10.3, 0.6.4 / 0.9.5 / 0.10.1, 0.3.1 / 0.9.0 | 0.8: `soketto`; 0.9: `jsonrpsee-core` and `proptest` (tests); 0.10: krado and `chacha20` |
| `getrandom` | 0.2.17 / 0.3.4 / 0.4.2 | 0.2 and 0.3 through `rand_core` 0.6 / 0.9 (above), 0.3 also `ahash` in krado-lite; 0.4 krado's own |

Other duplicates (not cryptographic): root and fuzz `spin`, `syn`, `thiserror`; krado-lite the
GUI stack (`bitflags`, `block2`, `calloop`, `objc2*`, `rustix`, `linux-raw-sys`,
`smithay-client-toolkit`, `miniz_oxide`, `windows-sys`, `syn`, `thiserror`).

## Release-signature tool backends

These are trusted external tools for D195/D202 release checks, not new dependencies of the
node, wallet or consensus proof system. Compatible installed verification tools are accepted;
the reference versions exercised by the integrated fixtures are recorded below. Build inputs
remain pinned separately by the builder recipe's snapshot/checksums. No private signing key
is part of that image or sent to the build server.

| Tool | Reference version / required interface | Purpose and provenance |
|---|---|---|
| OpenSSL CLI | 3.5.9 (library 3.5.9); verifier requires at least 3.5 and the exact SLH-DSA-SHAKE-256s implementation | Maintained SLH-DSA verification with context `krado-release`, AND with the Ed25519 signature. The implementation and context parameter are documented by [OpenSSL](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/); no project cryptographic primitive is introduced. |
| OpenSSH `ssh-keygen` | 10.5p1 reference; requires SSHSIG Ed25519 sign/verify and namespaces | Ed25519 checksum signatures in namespace `krado-release`, and SSH-signed Git objects in namespace `git`. Principal, key, namespace and current roster policy are checked by the verifier; [the OpenSSH manual](https://man.openbsd.org/ssh-keygen.1) defines the backend's SSHSIG interface. |

The 38 local release fixtures used only disposable test keys. This verifies the integration
with those backends, not real signer identities, physical builder independence or the actual
container image. Source preparation and runtime metadata/tool pins are documented in
`docs/release-verification.md`; the private runtime plan is not part of this export
(`docs/release-builder-boundary.md`).
