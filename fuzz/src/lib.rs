//! Shared fixtures of the fuzz targets (`fuzz_targets/`) and the corpus generator
//! (`src/bin/gen_seeds.rs`). Everything here is deterministic, so a target and the generator
//! build exactly the same chain, statements and keys.

use std::sync::OnceLock;

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::state::{
    ChainState, ConsensusCrypto as _, ProofVerifier, TX_SYSTEM_ID, genesis_block,
};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::{
    BlockBody, Header, Output, Proof, Shape, Tx, Witness, decode_witnesses, encode_witnesses,
};
use kd_core::wire::Reader;

/// Panics with both encodings if a successful decode does not re-encode to its input
/// (consensus encodings are canonical: exactly one byte string per value).
pub fn assert_roundtrip(what: &str, input: &[u8], reencoded: &[u8]) {
    assert!(
        input == reencoded,
        "{what}: decode -> encode is not the identity\n input: {}\noutput: {}",
        hex::encode(input),
        hex::encode(reencoded)
    );
}

/// Replaces libFuzzer's abort-on-panic hook by one that only reports the panic (first 20, with
/// the marker `FUZZ-CAUGHT-PANIC`). For targets whose code under test deliberately contains
/// panics of third-party code with `catch_unwind` (the STARK verifiers): a caught panic is then
/// an `Err`, an uncaught one still aborts (libfuzzer-sys aborts when a panic leaves the target).
pub fn allow_caught_panics() {
    use std::sync::atomic::{AtomicU32, Ordering};
    static ONCE: std::sync::Once = std::sync::Once::new();
    static SEEN: AtomicU32 = AtomicU32::new(0);
    ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            if SEEN.fetch_add(1, Ordering::Relaxed) < 20 {
                eprintln!("FUZZ-CAUGHT-PANIC: {info}");
            }
        }));
    });
}

/// The proof verifier of the consensus fixtures: a transaction proof is valid iff its bytes are
/// the Poseidon statement hash, an epoch proof iff they are the encoded chain statement (the
/// devnet mock of `kd-node`).
#[derive(Debug, Clone, Copy, Default)]
pub struct MockVerifier;

impl ProofVerifier for MockVerifier {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
        proof.system_id == TX_SYSTEM_ID && proof.bytes == PoseidonCrypto.statement_hash(s).to_vec()
    }

    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        proof.bytes == s.encode()
    }
}

/// A block: header, permanent body, witnesses.
pub type Block = (Header, BlockBody, Vec<Witness>);

/// A small devnet chain (genesis plus [`Chain::BLOCKS`] empty blocks, real Poseidon hashing)
/// and valid candidate blocks on top of its tip.
#[derive(Debug)]
pub struct Chain {
    /// State after the last block.
    pub state: ChainState,
    /// A valid empty next block.
    pub empty: Block,
    /// A valid next block with one 2→2 transaction (mock-proven).
    pub with_tx: Block,
}

impl Chain {
    /// Blocks mined on top of genesis (past the devnet slow start of 10).
    pub const BLOCKS: u64 = 12;
    /// Block spacing of the fixture.
    pub const SPACING: u64 = 120;
    /// Miner payout destination (a canonical digest).
    pub const MINER: [u8; 32] = [7; 32];

    /// Payout destination of the genesis block.
    pub const GENESIS_PD: [u8; 32] = [9; 32];

    /// Consensus parameters of the fixture (devnet).
    pub fn params() -> Params {
        Params {
            genesis_time: 1_800_000_000,
            ..Params::devnet()
        }
    }

    fn build() -> Self {
        let params = Self::params();
        let c = PoseidonCrypto;
        let (h, b) = genesis_block(&params, &c, Self::GENESIS_PD);
        let mut time = h.timestamp;
        let mut state = ChainState::from_genesis(params, &c, &h, &b).expect("genesis");
        for _ in 0..Self::BLOCKS {
            time += Self::SPACING;
            let (h, b, w) = state
                .assemble_block(&c, &[], vec![], Self::MINER, vec![], time)
                .expect("assemble");
            apply(&mut state, &(h, b, w)).expect("valid empty block");
        }
        time += Self::SPACING;
        let empty = state
            .assemble_block(&c, &[], vec![], Self::MINER, vec![1, 2, 3], time)
            .expect("assemble");
        let tx = fixture_tx(&state);
        let h = state.tip().height + 1;
        let (st, _) = state.tx_statement(h, &tx).expect("statement");
        let w = Witness {
            proofs: vec![Proof {
                system_id: TX_SYSTEM_ID,
                bytes: c.statement_hash(&st).to_vec(),
            }],
        };
        let with_tx = state
            .assemble_block(&c, &[(tx, w)], vec![], Self::MINER, vec![], time)
            .expect("assemble");
        for blk in [&empty, &with_tx] {
            let mut s = state.clone();
            apply(&mut s, blk).expect("fixture block is valid");
        }
        Self {
            state,
            empty,
            with_tx,
        }
    }

    /// The shared fixture (built once per process).
    pub fn get() -> &'static Self {
        static C: OnceLock<Chain> = OnceLock::new();
        C.get_or_init(Self::build)
    }
}

/// Applies a block with [`MockVerifier`] and a PoW hash of zero (meets every target).
pub fn apply(
    state: &mut ChainState,
    (h, b, w): &Block,
) -> Result<(), kd_consensus::state::BlockError> {
    state
        .apply_block(
            &PoseidonCrypto,
            &MockVerifier,
            kd_consensus::state::BlockInput {
                header: h,
                body: b,
                witnesses: w,
                pow_hash: &[0; 32],
            },
        )
        .map(|_| ())
}

fn fixture_tx(state: &ChainState) -> Tx {
    let out = |b: u8| Output {
        cm: [b; 40],
        tag: [b; 8],
        enc_v: [b ^ 0x5a; 8],
        kem_ct: None,
    };
    Tx {
        shape: Shape::TwoToTwo,
        fee_tier: 0,
        anchor: u8::try_from(state.tip().height % 256).unwrap_or(0),
        nullifiers: vec![[1; 32], [2; 32]],
        outputs: [out(3), out(4)],
    }
}

/// Fuzz-input layout of a block: `header ‖ u32le(len(body)) ‖ body ‖ witness body`.
pub fn encode_block_input((h, b, w): &Block) -> Vec<u8> {
    let body = b.encode();
    let mut out = h.encode();
    out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&encode_witnesses(w));
    out
}

/// Parses [`encode_block_input`]; `None` if any part does not decode.
pub fn decode_block_input(data: &[u8]) -> Option<Block> {
    let mut r = Reader::new(data);
    let header = Header::read(&mut r).ok()?;
    let n = usize::try_from(u32::from_le_bytes(r.array().ok()?)).ok()?;
    let body = BlockBody::decode(r.bytes(n).ok()?).ok()?;
    let rest = r.bytes(r.remaining()).ok()?;
    let witnesses = decode_witnesses(rest, body.txs.len()).ok()?;
    Some((header, body, witnesses))
}

/// The fixed transaction statements of the proof targets: honest 2→2 and 8→2 transactions of
/// the circuit test kit (seed 1).
pub fn tx_statements() -> &'static [TxStatement; 2] {
    static S: OnceLock<[TxStatement; 2]> = OnceLock::new();
    S.get_or_init(|| {
        [
            kd_circuit::testkit::honest(2, 1).statement,
            kd_circuit::testkit::honest(8, 1).statement,
        ]
    })
}

/// Aggregator payout destination of the real epoch-proof seed (`gen_seeds --epoch`; a
/// canonical positional `pd`).
pub const PD_AGG: [u8; 32] = [1; 32];

/// The fixed chain statements of the epoch-proof target (05 §5.10): epoch 0 (verified under
/// the pinned base relation `B`) and epoch 1 (the chain relation `C`), both with `vk = VK_C`
/// (so that verification reaches the proof decoder), `n = 1` and canonical all-zero `R`, `A`
/// and `Y`, which no chain proof exports.
pub fn chain_statements() -> &'static [ChainStatement; 2] {
    static S: OnceLock<[ChainStatement; 2]> = OnceLock::new();
    S.get_or_init(|| {
        [0, 1].map(|epoch| ChainStatement {
            epoch,
            state_root: [0; 48],
            accumulator: [0; 48],
            vk: kd_consensus::params::VK_C,
            payees: [0; 48],
            n_leaves: 1,
        })
    })
}

/// A node that is never reachable (wallet targets): every call fails at once.
#[derive(Debug, Clone, Copy, Default)]
pub struct OfflineNode;

fn offline<T>() -> kd_wallet::Result<T> {
    Err(kd_wallet::WalletError::Node("offline (fuzzing)".into()))
}

impl kd_wallet::NodeClient for OfflineNode {
    fn tip(&self) -> kd_wallet::Result<(u64, [u8; 32])> {
        offline()
    }
    fn blocks(&self, _from: u64, _count: u64) -> kd_wallet::Result<Vec<kd_wallet::ChainBlock>> {
        offline()
    }
    fn f_min(&self, _height: u64) -> kd_wallet::Result<u128> {
        offline()
    }
    fn send_raw_transaction(&self, _tx: &Tx, _witness: &Witness) -> kd_wallet::Result<[u8; 32]> {
        offline()
    }
    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        offline()
    }
}

/// Devnet wallet configuration of the wallet targets (no PoW checks: no RandomX in fuzzing).
pub fn wallet_config() -> kd_wallet::WalletConfig {
    let (mut cfg, _) = kd_wallet::WalletConfig::preset("devnet").expect("devnet preset");
    cfg.verify_pow = false;
    cfg
}

/// The fixed seed phrase of the wallet fixtures (BIP-39 test words are not valid here: the
/// phrase is generated once from a fixed entropy).
pub fn wallet_phrase() -> String {
    kd_crypto::seed::Seed::new([0x42; 30], 0, 0)
        .expect("seed")
        .to_phrase()
}

/// Password of the wallet-file fixture.
pub const WALLET_PASSWORD: &str = "fuzz-password";

/// Differential fuzzing of the transaction proof codec (`kd_circuit::codec`, D199) against
/// bincode 1.3.3, the encoder that defined the format, as the oracle: with the codec's former
/// options and its former "decode, re-encode, compare" canonicality rule. The fuzz targets
/// `codec_proof_diff` (`TxProof`) and `codec_wire_diff` ([`codec_diff::Sample`]) panic on any
/// disagreement: accepted by one only, different values, or different error classes.
pub mod codec_diff {
    use bincode::Options;
    use kd_circuit::codec::{self, CodecError, MAX_PROOF_BYTES, TxProof, wire};
    use kd_circuit::poseidon::F;
    use serde::de::DeserializeOwned;
    use serde::{Deserialize, Serialize};

    /// Outcome classes of a decode.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Class {
        /// Malformed bytes.
        Malformed,
        /// Decodes, but not the canonical encoding.
        NonCanonical,
    }

    fn options() -> impl Options {
        bincode::DefaultOptions::new()
            .with_little_endian()
            .with_varint_encoding()
            .reject_trailing_bytes()
            .with_limit(MAX_PROOF_BYTES)
    }

    /// The oracle: bincode, then re-encode and compare with the input.
    pub fn oracle<T: Serialize + DeserializeOwned>(b: &[u8]) -> Result<T, Class> {
        if b.len() as u64 > MAX_PROOF_BYTES {
            return Err(Class::Malformed);
        }
        let v: T = options().deserialize(b).map_err(|_| Class::Malformed)?;
        match options().serialize(&v) {
            Ok(e) if e == b => Ok(v),
            Ok(_) => Err(Class::NonCanonical),
            Err(_) => Err(Class::Malformed),
        }
    }

    /// The project's wire format under the codec's rules, for any type.
    pub fn ours<T: Serialize + DeserializeOwned>(b: &[u8]) -> Result<T, Class> {
        if b.len() as u64 > MAX_PROOF_BYTES {
            return Err(Class::Malformed);
        }
        let d = wire::from_bytes::<T>(b).map_err(|_| Class::Malformed)?;
        if !d.canonical {
            return Err(Class::NonCanonical);
        }
        match wire::to_bytes(&d.value) {
            Ok(e) if e == b => Ok(d.value),
            Ok(_) => Err(Class::NonCanonical),
            Err(_) => Err(Class::Malformed),
        }
    }

    /// Panics unless `codec::decode` and the oracle agree on `b`.
    pub fn check_proof(b: &[u8]) {
        let new = codec::decode(b);
        let old = oracle::<TxProof>(b);
        match (&new, &old) {
            (Ok(p), Ok(q)) => {
                let e = codec::encode(p).expect("encode");
                assert_eq!(e, b, "accepted proof does not re-encode to its input");
                assert_eq!(
                    e,
                    options().serialize(q).expect("bincode encode"),
                    "different values"
                );
            }
            (Err(e), Err(c)) => {
                let mine = match e {
                    CodecError::Malformed(_) => Class::Malformed,
                    CodecError::NonCanonical => Class::NonCanonical,
                };
                assert_eq!(mine, *c, "different error classes");
            }
            _ => panic!(
                "codec and oracle disagree: codec {:?}, oracle {:?}",
                new.as_ref().map(|_| ()),
                old.as_ref().map(|_| ())
            ),
        }
    }

    /// An enum with every variant kind.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub enum Variant {
        /// Unit variant.
        A,
        /// Newtype variant.
        B(u32),
        /// Tuple variant.
        C(u8, i16),
        /// Struct variant.
        D {
            /// A signed integer.
            x: i64,
            /// An option.
            y: Option<u16>,
        },
    }

    /// Every part of the serde data model the wire format supports, and KoalaBear elements.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct Sample {
        pub a: u8,
        pub b: u16,
        pub c: u32,
        pub d: u64,
        pub e: usize,
        pub f: i8,
        pub g: i16,
        pub h: i32,
        pub i: i64,
        pub j: bool,
        pub k: Option<u32>,
        pub l: Vec<Vec<u64>>,
        pub m: [u32; 3],
        pub n: (u8, u64),
        pub o: Vec<Variant>,
        pub p: String,
        pub q: Vec<Option<bool>>,
        pub r: std::collections::BTreeMap<u16, i32>,
        pub s: Vec<F>,
        pub t: Option<(usize, Vec<u8>)>,
    }

    /// Seeds of `codec_wire_diff`: a few samples over every varint width.
    pub fn samples() -> Vec<Sample> {
        use p3_field::PrimeCharacteristicRing;
        let wide = [
            0u64,
            250,
            251,
            65_535,
            65_536,
            u64::from(u32::MAX),
            1 << 32,
            u64::MAX,
        ];
        wide.iter()
            .enumerate()
            .map(|(k, &w)| Sample {
                a: 7,
                b: u16::try_from(w % 65_536).expect("u16"),
                c: u32::try_from(w % (1 << 32)).expect("u32"),
                d: w,
                e: usize::try_from(w).unwrap_or(usize::MAX),
                f: -3,
                g: -300,
                h: i32::MIN,
                i: i64::MAX,
                j: k % 2 == 1,
                k: (k % 3 != 0).then_some(u32::try_from(w % (1 << 32)).expect("u32")),
                l: vec![vec![w; k % 3]; k % 4],
                m: [1, 251, 65_536],
                n: (255, w),
                o: vec![
                    Variant::A,
                    Variant::B(70_000),
                    Variant::C(1, -2),
                    Variant::D {
                        x: -1,
                        y: Some(300),
                    },
                ],
                p: "krado ✓".into(),
                q: vec![None, Some(true), Some(false)],
                r: [(1u16, -1i32), (300, 1 << 20)].into_iter().collect(),
                s: vec![F::from_u32(5), F::NEG_ONE, F::ZERO],
                t: Some((k, vec![0, 255])),
            })
            .collect()
    }

    /// Panics unless the wire format and the oracle agree on `b` for several types.
    pub fn check_wire(b: &[u8]) {
        fn same<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(b: &[u8]) {
            assert_eq!(ours::<T>(b), oracle::<T>(b));
        }
        same::<Sample>(b);
        same::<(u8, Option<u16>, Vec<u32>, bool, i32, Variant)>(b);
        same::<Vec<Variant>>(b);
        same::<(u64, String)>(b);
        same::<Vec<F>>(b);
        same::<Vec<(i16, u64, usize)>>(b);
    }
}

/// The signing keys and honest signatures of the `crypto_authsig` target (and its
/// `gen_seeds` seeds): keys of heights 0 and 2 from fixed seeds, every leaf signing
/// [`AUTHSIG_TXID`].
pub struct AuthSigFixture {
    /// Per key: its auth root and its honest signature of every leaf (index `q`).
    pub keys: Vec<(kd_crypto::authsig::D8, Vec<kd_crypto::authsig::Signature>)>,
}

/// The `txid` the [`AuthSigFixture`] keys sign.
pub const AUTHSIG_TXID: [u8; 32] = [0x5a; 32];

impl AuthSigFixture {
    /// The fixture (built once: a few thousand permutations).
    pub fn get() -> &'static Self {
        static F: OnceLock<AuthSigFixture> = OnceLock::new();
        F.get_or_init(|| {
            use kd_crypto::authsig::SigningKey;
            use kd_crypto::poseidon::Fe;
            let keys = [(0usize, 7u32), (2, 11)]
                .into_iter()
                .map(|(h, s)| {
                    let seed = core::array::from_fn(|k| Fe::reduce_u32(s * 100 + k as u32));
                    let mut key = SigningKey::generate(seed, h).expect("fixture key");
                    let sigs = (0..1u32 << h)
                        .map(|_| key.sign(&AUTHSIG_TXID).expect("fixture signature"))
                        .collect();
                    (key.auth_root(), sigs)
                })
                .collect();
            AuthSigFixture { keys }
        })
    }
}
