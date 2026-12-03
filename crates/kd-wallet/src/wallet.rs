//! The [`Wallet`]: creation, restore, view-only wallets, addresses, balances and history.
//! Scanning lives in [`crate::scan`], spending in [`crate::build`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::{DEVNET_MIN_INITIAL_DIFFICULTY, Params, target_for_difficulty};
use kd_consensus::state::ProofVerifier;
use kd_consensus::state::genesis_block;
use kd_core::channel::{self, ChannelKey};
use kd_core::crypto::{digest_bytes, digest_fe};
use kd_core::keys::{Fvk, Ivk, SpendingKey};
use kd_core::types::Digest;
use kd_core::witness::TxProver;
use kd_crypto::address::Network;
use kd_crypto::kdf::sha3_256;
use kd_crypto::poseidon::P;
use kd_crypto::seed::{BIRTHDAY_MONTH_SECONDS, MasterSecret, Seed};
use zeroize::Zeroizing;

use crate::db::{Db, Get, T, WTx};
use crate::error::{Result, WalletError};
use crate::headers::HeaderState;
use crate::keystore::{KeyMaterial, Keystore};
use crate::node::NodeClient;
use crate::pow::PowHasher;
use crate::records::{
    BlockRec, ChanKind, ChannelRec, Dest, NoteRec, SentRec, SentStatus, Source, decode_tag_list,
    decode_u32, decode_u64, encode_tag_list, encode_u32,
};
use crate::scan::VerifiedScan;
use crate::signer::{Signer, SignerStatus, SoftwareSigner};
use crate::{CHANNEL_WINDOW, DEPOSIT_GAP, MINING_LOOKAHEAD, SELF_CHANNEL_WINDOW, SUBADDRESS_GAP};

/// Meta key of the chain-data format version.
const CHAIN_FORMAT_KEY: &[u8] = b"chain_format";
/// Version of the chain-derived tables: 2 = block records with header facts (D65 header checks);
/// 3 = with the registry records of scanned blocks and the boundary state roots (07 §7.9);
/// 4 = header facts carry the compact economic state (`kd_consensus::econ::EconTip`);
/// 5 = without the registry records and boundary state roots (registry removed, D132).
const CHAIN_FORMAT: u8 = 5;

/// Default fee cap: 1 coin (10^12 atomic units). The fee rate comes from the node, so a cap
/// keeps a lying node from draining the wallet through fees.
pub const DEFAULT_MAX_FEE: u64 = 1_000_000_000_000;

/// Fee tier value meaning "automatic" (07 §7.2): `max(WalletConfig::default_tier, the node's
/// min_accept_tier)`.
pub const TIER_AUTO: u8 = 255;

/// Network parameters the wallet needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletConfig {
    /// Consensus parameters (fees, anchor window, genesis time, `WITNESS_MAX`).
    pub params: Params,
    /// Address network.
    pub network: Network,
    /// Hash of the Bitcoin block committed in the genesis coinbase (05 §5.11). With `params` it
    /// determines the genesis block, which the wallet requires at height 0
    /// ([`WalletConfig::genesis_id`]).
    pub genesis_bitcoin_hash: [u8; 32],
    /// Verify the RandomX proof of work of every ingested header (light mode, ~256 MiB). The
    /// ASERT target is always recomputed; turning this off trusts the node's headers.
    pub verify_pow: bool,
    /// Refuse to build a transaction whose implied fee exceeds this (`None`: no cap).
    pub max_fee: Option<u64>,
    /// Fee tier used for [`TIER_AUTO`] while the node's mempool has room (0..=3; default 0).
    pub default_tier: u8,
    /// Prove with the INSECURE mock prover instead of the STARK prover (needs the
    /// `mock-prover` feature; for tests and mock-proof devnets only). Off in every preset.
    pub allow_insecure_prover: bool,
}

impl WalletConfig {
    /// A configuration with the default policy: PoW verification on, fee cap
    /// [`DEFAULT_MAX_FEE`], no insecure prover. `genesis_bitcoin_hash` is the network's
    /// announced genesis parameter (05 §5.11).
    pub fn new(params: Params, network: Network, genesis_bitcoin_hash: [u8; 32]) -> Self {
        Self {
            params,
            network,
            genesis_bitcoin_hash,
            verify_pow: true,
            max_fee: Some(DEFAULT_MAX_FEE),
            default_tier: 0,
            allow_insecure_prover: false,
        }
    }

    /// True if the mock prover may be used with these parameters: devnet-like ones, whose
    /// initial proof-of-work target is at least as easy as [`Params::devnet`]'s (the devnet
    /// preset and the test harnesses; mainnet and testnet never qualify). A library-level
    /// guard in addition to `allow_insecure_prover` (the devnet preset uses testnet
    /// addresses, so the address network cannot tell).
    pub fn mock_prover_allowed(&self) -> bool {
        self.allow_insecure_prover && self.params.initial_target >= Params::devnet().initial_target
    }

    /// The genesis block id (05 §5.11), computed from `params` and `genesis_bitcoin_hash`:
    /// the only block the wallet accepts at height 0.
    pub fn genesis_id(&self) -> [u8; 32] {
        let (header, _) = genesis_block(&self.params, &PoseidonCrypto, self.genesis_bitcoin_hash);
        kd_core::ids::block_id(&header)
    }

    /// Presets matching the daemon's networks (`kd-node` config): `mainnet`, `testnet`,
    /// `devnet`, with the daemon's genesis parameters (the Bitcoin block hashes are the
    /// daemon's placeholders until launch). Returns the configuration and the default node RPC
    /// URL.
    pub fn preset(name: &str) -> Option<(Self, String)> {
        let (params, network, btc, port) = match name {
            "mainnet" => (Params::mainnet(), Network::Mainnet, 1, 18_481),
            "testnet" => (
                Params {
                    genesis_time: 1_800_000_000,
                    ..Params::testnet()
                },
                Network::Testnet,
                2,
                28_481,
            ),
            "devnet" => (
                Params {
                    genesis_time: 1_700_000_000,
                    ..Params::devnet()
                },
                Network::Testnet,
                3,
                38_481,
            ),
            _ => return None,
        };
        let mut hash = [0u8; 32];
        hash[0] = btc;
        Some((
            Self::new(params, network, hash),
            format!("http://127.0.0.1:{port}"),
        ))
    }

    /// Applies the genesis overrides of a private devnet (`--genesis-time`,
    /// `--genesis-btc-hash`, matching the daemon's flags): refused for any other network
    /// than `devnet`. `btc_hash` is the hex string of 32 bytes, kept in the order given.
    pub fn override_genesis(
        &mut self,
        network: &str,
        time: Option<i64>,
        btc_hash: Option<&str>,
    ) -> std::result::Result<(), String> {
        if time.is_none() && btc_hash.is_none() {
            return Ok(());
        }
        if network != "devnet" {
            return Err(
                "--genesis-time and --genesis-btc-hash are only allowed with --network devnet"
                    .into(),
            );
        }
        if let Some(t) = time {
            if t < 0 {
                return Err("--genesis-time must not be negative".into());
            }
            self.params.genesis_time = t;
        }
        if let Some(h) = btc_hash {
            let b =
                hex::decode(h.trim()).map_err(|_| "--genesis-btc-hash is not hex".to_owned())?;
            self.genesis_bitcoin_hash = <[u8; 32]>::try_from(b.as_slice())
                .map_err(|_| "--genesis-btc-hash must be 32 bytes (64 hex digits)".to_owned())?;
        }
        Ok(())
    }

    /// Applies the initial difficulty of a private devnet (`--initial-difficulty`, matching
    /// the daemon's flag, D129): the ASERT anchor target becomes `MAX_TARGET / difficulty`.
    /// Refused for any other network than `devnet` and below the devnet minimum
    /// ([`DEVNET_MIN_INITIAL_DIFFICULTY`]). The genesis id does not depend on it: a value
    /// that differs from the daemon's makes the wallet reject the chain's proof of work.
    /// [`WalletConfig::mock_prover_allowed`] is false with a raised difficulty.
    pub fn override_initial_difficulty(
        &mut self,
        network: &str,
        difficulty: Option<u64>,
    ) -> std::result::Result<(), String> {
        let Some(d) = difficulty else {
            return Ok(());
        };
        if network != "devnet" {
            return Err("--initial-difficulty is only allowed with --network devnet".into());
        }
        if d < DEVNET_MIN_INITIAL_DIFFICULTY {
            return Err(format!(
                "--initial-difficulty must be at least {DEVNET_MIN_INITIAL_DIFFICULTY} (the devnet \
                 minimum difficulty)"
            ));
        }
        self.params.initial_target =
            target_for_difficulty(d).ok_or_else(|| "--initial-difficulty is zero".to_owned())?;
        Ok(())
    }
}

#[cfg(test)]
mod genesis_override_tests {
    use super::*;

    #[test]
    fn genesis_overrides_only_on_devnet() {
        let h = "5a".repeat(32);
        let (mut c, _) = WalletConfig::preset("devnet").expect("devnet");
        let before = c.genesis_id();
        c.override_genesis("devnet", Some(1_760_000_000), Some(&h))
            .expect("devnet");
        assert_eq!(c.params.genesis_time, 1_760_000_000);
        assert_eq!(c.genesis_bitcoin_hash, [0x5a; 32]);
        assert_ne!(c.genesis_id(), before);
        // The daemon computes the same genesis from the same flags (kd-node daemon test).
        let (header, _) = genesis_block(&c.params, &PoseidonCrypto, [0x5a; 32]);
        assert_eq!(c.genesis_id(), kd_core::ids::block_id(&header));
        for net in ["testnet", "mainnet"] {
            let (mut c, _) = WalletConfig::preset(net).expect("preset");
            let id = c.genesis_id();
            assert!(c.override_genesis(net, Some(1), None).is_err());
            assert!(c.override_genesis(net, None, Some(&h)).is_err());
            assert_eq!(c.genesis_id(), id, "unchanged");
            assert_eq!(c.override_genesis(net, None, None), Ok(()));
        }
        let (mut c, _) = WalletConfig::preset("devnet").expect("devnet");
        assert!(c.override_genesis("devnet", Some(-1), None).is_err());
        assert!(c.override_genesis("devnet", None, Some("00")).is_err());
        assert!(c.override_genesis("devnet", None, Some("zz")).is_err());
    }

    /// D146/D147: the wallet's testnet preset has the daemon's compiled-in difficulty (the
    /// wallet checks the headers' targets itself).
    #[test]
    fn testnet_preset_has_the_testnet_difficulty() {
        use kd_consensus::params::MAX_TARGET;
        let (c, _) = WalletConfig::preset("testnet").expect("testnet");
        assert_eq!(
            c.params,
            Params {
                genesis_time: 1_800_000_000,
                ..Params::testnet()
            }
        );
        assert_eq!(c.params.initial_target, MAX_TARGET >> 22);
        assert_eq!(c.params.pow_limit, MAX_TARGET >> 18);
        let (m, _) = WalletConfig::preset("mainnet").expect("mainnet");
        assert_eq!(m.params.pow_limit, MAX_TARGET);
    }

    #[test]
    fn initial_difficulty_only_on_devnet() {
        let (mut c, _) = WalletConfig::preset("devnet").expect("devnet");
        let id = c.genesis_id();
        c.override_initial_difficulty("devnet", None).expect("none");
        assert_eq!(c.params.initial_target, Params::devnet().initial_target);
        c.override_initial_difficulty("devnet", Some(1 << 16))
            .expect("devnet");
        assert_eq!(
            c.params.initial_target,
            kd_consensus::params::MAX_TARGET >> 16
        );
        assert_eq!(c.params.validate(), Ok(()));
        assert_eq!(c.genesis_id(), id, "not part of the genesis");
        c.allow_insecure_prover = true;
        assert!(!c.mock_prover_allowed());
        for low in [0, 1, 511] {
            let (mut c, _) = WalletConfig::preset("devnet").expect("devnet");
            assert!(c.override_initial_difficulty("devnet", Some(low)).is_err());
            assert_eq!(c.params.initial_target, Params::devnet().initial_target);
        }
        for net in ["testnet", "mainnet"] {
            let (mut c, _) = WalletConfig::preset(net).expect("preset");
            let t = c.params.initial_target;
            assert!(c.override_initial_difficulty(net, Some(1 << 16)).is_err());
            assert_eq!(c.params.initial_target, t);
        }
    }
}

/// Balance summary (atomic units).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balance {
    /// All unspent credited notes (as far as this key level can tell).
    pub total: u128,
    /// Spendable now: unspent, in the tree at the anchor, not locked by a pending transaction.
    pub spendable: u128,
    /// Coinbase outputs not yet matured.
    pub immature: u128,
    /// Notes locked by pending (unmined) transactions of this wallet.
    pub locked: u128,
}

/// Direction of a history entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Received from others (coinbase outputs, payments of transactions that spend none of
    /// this wallet's notes).
    In,
    /// Sent.
    Out,
}

/// One history entry. `Debug` redacts a deposit-address `detail`.
#[derive(Clone, PartialEq, Eq)]
pub struct Transfer {
    /// Direction.
    pub direction: Direction,
    /// Inclusion height (`None`: pending).
    pub height: Option<u64>,
    /// Transaction id (`None` for coinbase).
    pub txid: Option<[u8; 32]>,
    /// Amount: received value (in) or `inputs − own outputs` (out, includes the fee).
    pub amount: u128,
    /// Implied fee (known for transactions this wallet built).
    pub fee: Option<u64>,
    /// Destination kind (in) or recipient (out, if known).
    pub detail: String,
    /// Receiving subaddress or deposit address (in).
    pub dest: Option<Dest>,
    /// Header timestamp of the including block (`None`: pending).
    pub timestamp: Option<u64>,
    /// Outgoing entry whose every output pays this wallet (consolidation, a payment to an own
    /// address): `amount` is the fee.
    pub self_transfer: bool,
}

impl std::fmt::Debug for Transfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transfer")
            .field("direction", &self.direction)
            .field("height", &self.height)
            .field("txid", &self.txid.map(hex::encode))
            .field("amount", &self.amount)
            .field("fee", &self.fee)
            .field("detail", &crate::records::redact_address(&self.detail))
            .field("self_transfer", &self.self_transfer)
            .finish()
    }
}

/// A transfer request. `Debug` redacts a deposit-address destination.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TransferRequest {
    /// Recipient: full (`kdf…`) or deposit (`kdd…`) address.
    pub destination: String,
    /// Amount in atomic units.
    pub amount: u64,
    /// Fee tier (0..=3), or [`TIER_AUTO`]: the higher of [`WalletConfig::default_tier`] and the
    /// node's current minimum (`min_accept_tier`, 06 §6.3). An explicit tier below the node's
    /// minimum fails with [`crate::WalletError::TierTooLow`] before anything is built.
    pub tier: u8,
    /// Coin control: spend exactly these notes (by `rho`).
    pub inputs: Option<Vec<Digest>>,
}

impl std::fmt::Debug for TransferRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferRequest")
            .field(
                "destination",
                &crate::records::redact_address(&self.destination),
            )
            .field("amount", &self.amount)
            .field("tier", &self.tier)
            .field("inputs", &self.inputs.as_ref().map(Vec::len))
            .finish()
    }
}

/// The wallet.
pub struct Wallet {
    pub(crate) db: Db,
    pub(crate) keys: Keystore,
    pub(crate) cfg: WalletConfig,
    pub(crate) node: Box<dyn NodeClient + Send>,
    pub(crate) prover: Box<dyn TxProver + Send>,
    pub(crate) verifier: Option<Box<dyn ProofVerifier + Send>>,
    /// The prover is the INSECURE mock (refused unless `cfg.allow_insecure_prover`).
    pub(crate) insecure_prover: bool,
    /// RandomX hasher for header checks (`None` when `cfg.verify_pow` is off).
    pub(crate) pow: Option<Box<dyn PowHasher + Send>>,
    /// `cfg.genesis_id()`, the pinned genesis block id.
    pub(crate) genesis_id: [u8; 32],
    /// Local clock (seconds since the Unix epoch) for the FTL rule (05 §5.6).
    pub(crate) clock: fn() -> u64,
    /// Header-chain state at the stored tip, if loaded ([`crate::headers`]); it is valid only
    /// while its tip is the database's.
    pub(crate) headers: Option<HeaderState>,
    /// Deposit history bound to exact checked tips, with separate observed-use watermarks.
    pub(crate) deposit_checked: HashMap<[u8; 32], crate::build::DepositHistory>,
    pub(crate) birthday: u16,
    /// The signer of an authorized account: the in-process software signer (created when it
    /// is first needed: key generation takes a while) or one set with [`Wallet::set_signer`].
    pub(crate) signer: Option<Box<dyn Signer>>,
    /// The software signer's state file ([`signer_state_path`]; `None` in memory).
    pub(crate) signer_state: Option<PathBuf>,
}

/// Meta key of the wallet's own copy of the software signer's high-water mark (written after
/// every signature; the signer starts from the higher of it and its state file).
const SIGNER_NEXT_KEY: &str = "signer_next";
/// Meta key of the wallet's copy of the signer's self-counter mark (D173: it signs once per
/// self counter), written after every signature like [`SIGNER_NEXT_KEY`].
const SIGNER_SELF_KEY: &str = "signer_next_self";
/// Durable authorization state for the signer (07 §7.13, D204 and D211).
const SIGNER_RESTORE_KEY: &[u8] = b"signer_restore";
const SIGNER_LEGACY_READY: u8 = 0;
const SIGNER_RESTORE_PENDING: u8 = 1;
const SIGNER_READY: u8 = 2;

fn signer_restore_pending(r: &impl Get) -> Result<bool> {
    match r.get(T::Meta, SIGNER_RESTORE_KEY)?.as_deref() {
        Some([SIGNER_READY]) => Ok(false),
        // Neither absence nor the old ready tag proves a completed recovery.
        None | Some([SIGNER_LEGACY_READY]) | Some([SIGNER_RESTORE_PENDING]) => Ok(true),
        Some(_) => Err(WalletError::Corrupt("signer restore state")),
    }
}

#[derive(Clone, Copy)]
struct SignerMarks {
    leaf: u32,
    self_counter: u32,
}

impl SignerMarks {
    fn from_signer(signer: &dyn Signer) -> Self {
        Self {
            leaf: signer.status().next_leaf,
            self_counter: signer.next_self_counter().unwrap_or(0),
        }
    }

    fn from_db(rows: &impl Get) -> Result<Self> {
        Ok(Self {
            leaf: meta_u32(rows, SIGNER_NEXT_KEY, 0)?,
            self_counter: meta_u32(rows, SIGNER_SELF_KEY, 0)?,
        })
    }

    fn max(self, other: Self) -> Self {
        Self {
            leaf: self.leaf.max(other.leaf),
            self_counter: self.self_counter.max(other.self_counter),
        }
    }

    fn require(self, minimum: Self) -> Result<()> {
        if self.leaf < minimum.leaf || self.self_counter < minimum.self_counter {
            return Err(WalletError::Invalid(
                "signer is behind the known leaf or self-counter mark".into(),
            ));
        }
        Ok(())
    }

    fn mirror(self, w: &mut WTx) -> Result<()> {
        let marks = self.max(Self::from_db(w)?);
        w.put_raw(T::Meta, SIGNER_NEXT_KEY.as_bytes(), &encode_u32(marks.leaf))?;
        w.put_raw(
            T::Meta,
            SIGNER_SELF_KEY.as_bytes(),
            &encode_u32(marks.self_counter),
        )
    }
}

/// The state file of the software signer of the wallet file `wallet`: `<wallet>.signer`
/// (07 §7.13: the leaf high-water mark and, since D173, the self-counter mark, 4 bytes
/// little-endian each). Keep it with the wallet file; a wallet whose state file is lost starts
/// from its own copy of the marks.
pub fn signer_state_path(wallet: &Path) -> PathBuf {
    let mut s = wallet.as_os_str().to_owned();
    s.push(".signer");
    PathBuf::from(s)
}

impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wallet")
            .field("level", &self.keys.material.level())
            .field("network", &self.cfg.network)
            .finish_non_exhaustive()
    }
}

/// Channel id: `SHA3-256([direction] ‖ K)` (0 = incoming/self, 1 = outgoing).
pub(crate) fn chan_id(dir: u8, k: &ChannelKey) -> [u8; 32] {
    let mut b = Zeroizing::new([0u8; 33]);
    b[0] = dir;
    b[1..].copy_from_slice(k.as_bytes());
    sha3_256(&b[..])
}

pub(crate) fn meta_u32(r: &impl Get, key: &str, default: u32) -> Result<u32> {
    match r.get(T::Meta, key.as_bytes())? {
        Some(b) => Ok(decode_u32(&b)?),
        None => Ok(default),
    }
}

/// Add `(cid, n)` under `tag` in a tag table (journaled or raw).
pub(crate) fn add_tag(
    w: &mut WTx,
    table: T,
    tag: &[u8; 8],
    cid: &[u8; 32],
    n: u32,
    journaled: bool,
) -> Result<()> {
    let mut list = match w.get(table, tag)? {
        Some(b) => decode_tag_list(&b)?,
        None => Vec::new(),
    };
    if list.iter().any(|(c, m)| c == cid && *m == n) {
        return Ok(());
    }
    list.push((*cid, n));
    let v = encode_tag_list(&list);
    if journaled {
        w.put(table, tag, &v)
    } else {
        w.put_raw(table, tag, &v)
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Birthday month of time `t` (02 §2.1).
pub fn birthday_of(params: &Params, t: u64) -> u16 {
    let g = u64::try_from(params.genesis_time).unwrap_or(0);
    let m = t.saturating_sub(g) / BIRTHDAY_MONTH_SECONDS;
    u16::try_from(m.min(u64::from(kd_crypto::seed::MAX_BIRTHDAY))).unwrap_or(0)
}

fn create_db(path: Option<&Path>, password: &str) -> Result<Db> {
    match path {
        Some(p) => {
            if password.is_empty() {
                return Err(WalletError::Invalid(
                    "a wallet file needs a non-empty password (07 §7.6)".into(),
                ));
            }
            Db::create(p, password)
        }
        None => Db::in_memory(),
    }
}

/// `(prover, verifier, prover is the insecure mock)`: the STARK backend unless the
/// configuration explicitly asks for the mock (and it is compiled in).
fn default_backend(
    cfg: &WalletConfig,
) -> (
    Box<dyn TxProver + Send>,
    Option<Box<dyn ProofVerifier + Send>>,
    bool,
) {
    #[cfg(feature = "mock-prover")]
    if cfg.mock_prover_allowed() {
        return (
            Box::new(crate::prover::MockProver),
            Some(Box::new(crate::prover::MockVerifier)),
            true,
        );
    }
    #[cfg(not(feature = "mock-prover"))]
    let _ = cfg;
    (
        Box::new(kd_circuit::StarkProver::new()),
        Some(Box::new(kd_circuit::StarkVerifier::new())),
        false,
    )
}

fn default_pow(cfg: &WalletConfig) -> Option<Box<dyn PowHasher + Send>> {
    cfg.verify_pow
        .then(|| Box::new(crate::pow::RandomxPow::new()) as Box<dyn PowHasher + Send>)
}

fn encode_keys(m: &KeyMaterial, master: Option<&MasterSecret>) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    match m {
        KeyMaterial::Spending { key, phrase } => {
            let master = master.ok_or(WalletError::Corrupt("master missing"))?;
            out.push(0);
            out.extend_from_slice(&key.account().to_le_bytes());
            out.extend_from_slice(master.as_bytes());
            out.extend_from_slice(phrase.as_ref().map_or("", |p| p.as_str()).as_bytes());
        }
        KeyMaterial::Full(f) => {
            out.push(1);
            out.extend_from_slice(&f.to_bytes());
        }
        KeyMaterial::Authorized {
            account,
            fvk,
            height,
            master,
            phrase,
            ..
        } => {
            // `[3] ‖ account ‖ h ‖ A ‖ master ‖ phrase`: `nsk` and the FVK are re-derived from
            // `master`; `A` is cached so that opening does not regenerate the signing key.
            let a = fvk.auth_root().ok_or(WalletError::Corrupt("auth root"))?;
            out.push(3);
            out.extend_from_slice(&account.to_le_bytes());
            out.push(*height);
            out.extend_from_slice(&digest_bytes(a));
            out.extend_from_slice(master.as_bytes());
            out.extend_from_slice(phrase.as_ref().map_or("", |p| p.as_str()).as_bytes());
        }
        KeyMaterial::Incoming(i) => {
            out.push(2);
            out.extend_from_slice(&i.to_bytes());
        }
    }
    Ok(out)
}

fn decode_keys(b: &[u8]) -> Result<KeyMaterial> {
    let bad = WalletError::Corrupt("keys");
    let (&kind, rest) = b.split_first().ok_or(WalletError::Corrupt("keys"))?;
    match kind {
        0 => {
            if rest.len() < 68 {
                return Err(bad);
            }
            let account = u32::from_le_bytes(
                rest[..4]
                    .try_into()
                    .map_err(|_| WalletError::Corrupt("keys"))?,
            );
            let master = MasterSecret::from_bytes(
                rest[4..68]
                    .try_into()
                    .map_err(|_| WalletError::Corrupt("keys"))?,
            );
            let phrase = Zeroizing::new(
                String::from_utf8(rest[68..].to_vec()).map_err(|_| WalletError::Corrupt("keys"))?,
            );
            Ok(KeyMaterial::Spending {
                key: SpendingKey::from_master(master.as_bytes(), account)?,
                phrase: (!phrase.is_empty()).then_some(phrase),
            })
        }
        1 => Ok(KeyMaterial::Full(Fvk::from_bytes(rest)?)),
        2 => Ok(KeyMaterial::Incoming(Ivk::from_bytes(rest)?)),
        3 => {
            let corrupt = || WalletError::Corrupt("keys");
            if rest.len() < 101 {
                return Err(bad);
            }
            let account = u32::from_le_bytes(rest[..4].try_into().map_err(|_| corrupt())?);
            let height = rest[4];
            let a: Digest = rest[5..37].try_into().map_err(|_| corrupt())?;
            let master = MasterSecret::from_bytes(rest[37..101].try_into().map_err(|_| corrupt())?);
            let phrase =
                Zeroizing::new(String::from_utf8(rest[101..].to_vec()).map_err(|_| corrupt())?);
            KeyMaterial::authorized(
                master,
                account,
                height,
                digest_fe(&a)?,
                (!phrase.is_empty()).then_some(phrase),
            )
        }
        _ => Err(bad),
    }
}

impl Wallet {
    #[allow(clippy::too_many_arguments)]
    fn init(
        path: Option<&Path>,
        password: &str,
        cfg: WalletConfig,
        node: Box<dyn NodeClient + Send>,
        material: KeyMaterial,
        master: Option<&MasterSecret>,
        birthday: u16,
        restore_signer: bool,
    ) -> Result<Self> {
        let db = create_db(path, password)?;
        if db.read()?.get(T::Meta, b"keys")?.is_some() {
            return Err(WalletError::Invalid(
                "a wallet already exists at this path".into(),
            ));
        }
        let mut keys = Keystore::new(material, cfg.network, 1 + SUBADDRESS_GAP)?;
        keys.watch_mining(MINING_LOOKAHEAD)?;
        let (prover, verifier, insecure_prover) = default_backend(&cfg);
        let pow = default_pow(&cfg);
        let genesis_id = cfg.genesis_id();
        let mut wallet = Self {
            db,
            keys,
            cfg,
            node,
            prover,
            verifier,
            insecure_prover,
            pow,
            genesis_id,
            clock: now_secs,
            headers: None,
            deposit_checked: HashMap::new(),
            birthday,
            signer: None,
            signer_state: path.map(signer_state_path),
        };
        let mut w = wallet.db.write()?;
        w.put_raw(
            T::Meta,
            b"keys",
            &encode_keys(&wallet.keys.material, master)?,
        )?;
        if matches!(&wallet.keys.material, KeyMaterial::Authorized { .. }) {
            let state = if restore_signer {
                SIGNER_RESTORE_PENDING
            } else {
                SIGNER_READY
            };
            w.put_raw(T::Meta, SIGNER_RESTORE_KEY, &[state])?;
        }
        w.put_raw(T::Meta, b"birthday", &birthday.to_le_bytes())?;
        w.put_raw(
            T::Meta,
            b"network",
            &[match wallet.cfg.network {
                Network::Mainnet => 0,
                Network::Testnet => 1,
            }],
        )?;
        w.put_raw(T::Meta, b"subs_issued", &encode_u32(1))?;
        w.put_raw(T::Meta, b"subs_used", &encode_u32(1))?;
        w.put_raw(T::Meta, b"deps_issued", &encode_u32(0))?;
        w.put_raw(T::Meta, b"deps_used", &encode_u32(0))?;
        w.put_raw(T::Meta, CHAIN_FORMAT_KEY, &[CHAIN_FORMAT])?;
        wallet.ensure_static_channels(&mut w)?;
        w.commit()?;
        Ok(wallet)
    }

    /// Create a new wallet with a fresh seed; returns the wallet and its 24-word phrase.
    /// `birthday` defaults to the current month.
    ///
    /// `path`: the wallet file (`None`: in memory, encrypted under a random key). `password`
    /// encrypts the file at rest (07 §7.6; must not be empty for a file, ignored in memory).
    /// `passphrase` is the optional seed extension of 02 §2.1 (an input of `master`).
    pub fn create(
        path: Option<&Path>,
        password: &str,
        cfg: WalletConfig,
        node: Box<dyn NodeClient + Send>,
        passphrase: &str,
        birthday: Option<u16>,
    ) -> Result<(Self, String)> {
        let bd = birthday.unwrap_or_else(|| birthday_of(&cfg.params, now_secs()));
        let seed = KeyMaterial::generate_seed(bd)?;
        let phrase = Zeroizing::new(seed.to_phrase());
        let w = Self::restore(path, password, cfg, node, &phrase, passphrase)?;
        Ok((w, phrase.to_string()))
    }

    /// Restore account 0 from a 24-word phrase (07 §7.4). See [`Wallet::create`] for the
    /// arguments.
    pub fn restore(
        path: Option<&Path>,
        password: &str,
        cfg: WalletConfig,
        node: Box<dyn NodeClient + Send>,
        phrase: &str,
        passphrase: &str,
    ) -> Result<Self> {
        Self::restore_account(path, password, cfg, node, phrase, passphrase, 0)
    }

    /// Restore account `account` from a 24-word phrase.
    pub fn restore_account(
        path: Option<&Path>,
        password: &str,
        cfg: WalletConfig,
        node: Box<dyn NodeClient + Send>,
        phrase: &str,
        passphrase: &str,
        account: u32,
    ) -> Result<Self> {
        let (material, seed, master) = KeyMaterial::from_phrase(phrase, passphrase, account)?;
        Self::init(
            path,
            password,
            cfg,
            node,
            material,
            Some(&master),
            seed.birthday(),
            false,
        )
    }

    /// Create a wallet of a new authorized account (owner type 1, 02 §2.8) with a fresh seed;
    /// returns the wallet and its 24-word phrase. The account's signer is the in-process
    /// software signer ([`SoftwareSigner`]) with a key of height `height`
    /// ([`crate::signer::DEFAULT_HEIGHT`] by default; 1 to 20): key generation runs here
    /// (`2^height` leaves on all cores). Its high-water mark is kept in
    /// [`signer_state_path`] next to the wallet file. Other arguments as [`Wallet::create`].
    #[allow(clippy::too_many_arguments)]
    pub fn create_authorized(
        path: Option<&Path>,
        password: &str,
        cfg: WalletConfig,
        node: Box<dyn NodeClient + Send>,
        passphrase: &str,
        birthday: Option<u16>,
        account: u32,
        height: usize,
    ) -> Result<(Self, String)> {
        let bd = birthday.unwrap_or_else(|| birthday_of(&cfg.params, now_secs()));
        let seed = KeyMaterial::generate_seed(bd)?;
        let phrase = Zeroizing::new(seed.to_phrase());
        let w = Self::authorized_from_phrase(
            path, password, cfg, node, &phrase, passphrase, account, height, false,
        )?;
        Ok((w, phrase.to_string()))
    }

    /// Restore authorized account `account` from a 24-word phrase (07 §7.4). Before the
    /// restored signer signs for the first time, its high-water mark is raised to the restore
    /// floor computed from the wallet's scan (07 §7.13): the old signer of the account MUST NOT
    /// be used any more.
    #[allow(clippy::too_many_arguments)]
    pub fn restore_authorized(
        path: Option<&Path>,
        password: &str,
        cfg: WalletConfig,
        node: Box<dyn NodeClient + Send>,
        phrase: &str,
        passphrase: &str,
        account: u32,
        height: usize,
    ) -> Result<Self> {
        Self::authorized_from_phrase(
            path, password, cfg, node, phrase, passphrase, account, height, true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn authorized_from_phrase(
        path: Option<&Path>,
        password: &str,
        cfg: WalletConfig,
        node: Box<dyn NodeClient + Send>,
        phrase: &str,
        passphrase: &str,
        account: u32,
        height: usize,
        restored: bool,
    ) -> Result<Self> {
        let h = u8::try_from(height)
            .ok()
            .filter(|h| (1..=kd_crypto::authsig::H_MAX).contains(&usize::from(*h)))
            .ok_or_else(|| WalletError::Invalid("signing key height: 1 to 20".into()))?;
        if path.is_some_and(Path::exists) {
            return Err(WalletError::Invalid(
                "a wallet already exists at this path".into(),
            ));
        }
        let seed = Seed::from_phrase(phrase)?;
        let master = seed.master(passphrase)?;
        let state = path.map(signer_state_path);
        let signer = SoftwareSigner::new(
            master.as_bytes(),
            account,
            height,
            state.as_deref(),
            &cfg.params,
        )?;
        let material = KeyMaterial::authorized(
            master,
            account,
            h,
            signer.auth_root(),
            Some(Zeroizing::new(seed.to_phrase())),
        )?;
        let mut w = Self::init(
            path,
            password,
            cfg,
            node,
            material,
            None,
            seed.birthday(),
            restored,
        )?;
        w.signer = Some(Box::new(signer));
        Ok(w)
    }

    /// Create a view-only wallet from an exported viewing key (`kdv…` incoming or `kdx…` full).
    pub fn from_viewing_key(
        path: Option<&Path>,
        password: &str,
        cfg: WalletConfig,
        node: Box<dyn NodeClient + Send>,
        key: &str,
        birthday: u16,
    ) -> Result<Self> {
        let material = KeyMaterial::from_viewing_key(cfg.network, key)?;
        Self::init(path, password, cfg, node, material, None, birthday, false)
    }

    /// Open an existing wallet file with its password ([`WalletError::WrongPassword`] if it is
    /// wrong).
    pub fn open(
        path: &Path,
        password: &str,
        cfg: WalletConfig,
        node: Box<dyn NodeClient + Send>,
    ) -> Result<Self> {
        let db = Db::open(path, password)?;
        let r = db.read()?;
        let material = decode_keys(&Zeroizing::new(
            r.get(T::Meta, b"keys")?
                .ok_or_else(|| WalletError::NotFound("no wallet at this path".into()))?,
        ))?;
        let net = r.get(T::Meta, b"network")?.unwrap_or_default();
        let stored = match net.first() {
            Some(0) => Network::Mainnet,
            _ => Network::Testnet,
        };
        if stored != cfg.network {
            return Err(WalletError::Invalid(
                "wallet belongs to another network".into(),
            ));
        }
        let birthday = r
            .get(T::Meta, b"birthday")?
            .and_then(|b| b.try_into().ok().map(u16::from_le_bytes))
            .unwrap_or(0);
        let subs_used = meta_u32(&r, "subs_used", 1)?;
        let deps_used = meta_u32(&r, "deps_used", 0)?;
        let mining_watch = meta_u32(&r, "mining_used", 0)?.saturating_add(meta_u32(
            &r,
            "mining_lookahead",
            MINING_LOOKAHEAD,
        )?);
        let chain_format = r.get(T::Meta, CHAIN_FORMAT_KEY)?;
        drop(r);
        let mut keys = Keystore::new(
            material,
            cfg.network,
            subs_used.saturating_add(SUBADDRESS_GAP),
        )?;
        keys.deposits_watched = deps_used.saturating_add(DEPOSIT_GAP);
        keys.watch_mining(mining_watch)?;
        let (prover, verifier, insecure_prover) = default_backend(&cfg);
        let pow = default_pow(&cfg);
        let genesis_id = cfg.genesis_id();
        let mut wallet = Self {
            db,
            keys,
            cfg,
            node,
            prover,
            verifier,
            insecure_prover,
            pow,
            genesis_id,
            clock: now_secs,
            headers: None,
            deposit_checked: HashMap::new(),
            birthday,
            signer: None,
            signer_state: Some(signer_state_path(path)),
        };
        // Chain data of an older format (block records without the header facts): rescan.
        if chain_format.as_deref() != Some(&[CHAIN_FORMAT][..]) {
            wallet.full_rescan_reset()?;
            let mut w = wallet.db.write()?;
            w.put_raw(T::Meta, CHAIN_FORMAT_KEY, &[CHAIN_FORMAT])?;
            w.commit()?;
        }
        Self::recover_unproved_sends(&wallet.db)?;
        Ok(wallet)
    }

    /// Whether transactions are proved with the INSECURE mock prover.
    pub fn uses_insecure_prover(&self) -> bool {
        self.insecure_prover
    }

    /// Replace the transaction prover (e.g. the `kd-circuit` STARK prover).
    pub fn set_prover(&mut self, prover: Box<dyn TxProver + Send>) {
        self.prover = prover;
        self.insecure_prover = false;
    }

    /// Replace the RandomX hasher used for header checks (`None`: do not verify PoW).
    pub fn set_pow_hasher(&mut self, pow: Option<Box<dyn PowHasher + Send>>) {
        self.cfg.verify_pow = pow.is_some();
        self.pow = pow;
    }

    /// Number of X-Wing decapsulation-key expansions so far (one per watched subaddress;
    /// scanning reuses the expanded keys).
    #[doc(hidden)]
    pub fn kem_key_expansions(&self) -> u64 {
        self.keys.kem_expansions
    }

    /// Replace the local clock used for the future-time limit of headers (05 §5.6; tests and
    /// simulated networks).
    pub fn set_clock(&mut self, clock: fn() -> u64) {
        self.clock = clock;
    }

    /// Replace the local proof verifier used before broadcasting.
    pub fn set_verifier(&mut self, verifier: Box<dyn ProofVerifier + Send>) {
        self.verifier = Some(verifier);
    }

    /// Whether `password` is the wallet file's password (07 §7.6). Read-only; costs one
    /// Argon2id derivation (64 MiB). In-memory wallets have none ([`WalletError::Invalid`]).
    pub fn check_password(&self, password: &str) -> Result<bool> {
        self.db.check_password(password)
    }

    /// Re-encrypt the wallet file under `new` after checking `old`; atomic (see
    /// [`Db::change_password`]).
    pub fn change_password(&mut self, old: &str, new: &str) -> Result<()> {
        self.db.change_password(old, new)
    }

    /// What the node reports about itself (peers, chain-data state; untrusted, informational).
    pub fn node_status(&self) -> Result<crate::node::NodeStatus> {
        self.node.status()
    }

    /// Replace the node connection.
    pub fn set_node(&mut self, node: Box<dyn NodeClient + Send>) {
        self.node = node;
    }

    /// The node connection.
    pub fn node(&self) -> &dyn NodeClient {
        self.node.as_ref()
    }

    /// Configuration.
    pub fn config(&self) -> &WalletConfig {
        &self.cfg
    }

    /// Key capability: `"spending"`, `"full-view"` or `"incoming-view"`.
    pub fn level(&self) -> &'static str {
        self.keys.material.level()
    }

    /// The seed phrase (spending wallets created from a seed).
    pub fn mnemonic(&self) -> Option<Zeroizing<String>> {
        self.keys.material.phrase().cloned()
    }

    /// The owner type of the account (0 key, 1 authorized; 02 §2.2), if known: an
    /// incoming-view wallet cannot tell.
    pub fn owner_type(&self) -> Option<u8> {
        self.keys.material.owner_type()
    }

    /// Attach the signer of this authorized account (for example an external device behind
    /// the [`Signer`] interface) in place of the in-process software signer. Its auth root
    /// must be the account's and neither mark may be behind a mark already known to the wallet.
    pub fn set_signer(&mut self, signer: Box<dyn Signer>) -> Result<()> {
        let KeyMaterial::Authorized { fvk, .. } = &self.keys.material else {
            return Err(WalletError::Invalid(
                "only an authorized account has a signer".into(),
            ));
        };
        if fvk.auth_root() != Some(&signer.auth_root()) {
            return Err(WalletError::Invalid(
                "the signer's key is not this account's".into(),
            ));
        }
        let marks = SignerMarks::from_signer(signer.as_ref());
        marks.require(self.signer_marks()?)?;
        let mut w = self.db.write()?;
        marks.mirror(&mut w)?;
        w.commit()?;
        self.signer = Some(signer);
        Ok(())
    }

    /// The signer of an authorized account (`None` for other wallets): key height,
    /// high-water mark, leaves left ([`SignerStatus::low`]: fewer than 64, sweep the account's
    /// notes to a new account, 07 §7.13). The mark is the highest known to the wallet or
    /// signer, without generating the key. A pending restore floor is applied at the first
    /// spend after a complete scan.
    pub fn signer_status(&self) -> Result<Option<SignerStatus>> {
        let KeyMaterial::Authorized { height, .. } = &self.keys.material else {
            return Ok(None);
        };
        Ok(Some(SignerStatus::new(
            usize::from(*height),
            self.signer_marks()?.leaf,
        )))
    }

    /// Estimate the signing capacity at the current scan, including a pending restore floor
    /// (07 §7.13). Unlike the actual signer mark, this projection can change with the scan.
    /// It does not generate a key, persist the floor or sign. Sync before relying on it for
    /// a spend; the builder checks the capacity again on its freshly synced state.
    pub fn signer_spend_status(&self) -> Result<Option<SignerStatus>> {
        let Some(status) = self.signer_status()? else {
            return Ok(None);
        };
        let r = self.db.read()?;
        if !signer_restore_pending(&r)? {
            return Ok(Some(status));
        }
        let fvk = self
            .keys
            .material
            .fvk()
            .ok_or(WalletError::Corrupt("signer without FVK"))?;
        let cid = chan_id(0, &fvk.self_secret()?);
        let channel = ChannelRec::decode(
            &r.get(T::Channels, &cid)?
                .ok_or(WalletError::Corrupt("self channel"))?,
        )?;
        let floor = SoftwareSigner::restore_floor(channel.max_seen.unwrap_or(0));
        Ok(Some(SignerStatus::new(
            status.height,
            status.next_leaf.max(floor),
        )))
    }

    fn recorded_signer_marks(&self) -> Result<SignerMarks> {
        let mut marks = SignerMarks::from_db(&self.db.read()?)?;
        if let Some(p) = &self.signer_state
            && let Some((leaf, self_counter)) = crate::signer::read_marks(p)?
        {
            marks = marks.max(SignerMarks { leaf, self_counter });
        }
        Ok(marks)
    }

    fn signer_marks(&self) -> Result<SignerMarks> {
        let marks = self.recorded_signer_marks()?;
        Ok(self
            .signer
            .as_deref()
            .map_or(marks, |s| marks.max(SignerMarks::from_signer(s))))
    }

    /// The highest known self-counter mark, without loading a dormant software key.
    pub(crate) fn signer_self_mark(&self) -> Result<u32> {
        Ok(self.signer_marks()?.self_counter)
    }

    /// Reject a spend on an incomplete recovery scan before preparing or reserving it.
    pub(crate) fn check_signer_recovery(&self, complete: Option<&VerifiedScan>) -> Result<bool> {
        if !matches!(&self.keys.material, KeyMaterial::Authorized { .. }) {
            return Ok(false);
        }
        let rows = self.db.read()?;
        let pending = signer_restore_pending(&rows)?;
        if pending && !complete.map_or(Ok(false), |scan| scan.matches(&rows))? {
            return Err(WalletError::SignerRestoreIncomplete);
        }
        Ok(pending)
    }

    /// Publish ready only after the signer persisted both marks from a complete scan.
    pub(crate) fn prepare_signer(
        &mut self,
        complete: Option<&VerifiedScan>,
        highest_confirmed: Option<u32>,
    ) -> Result<()> {
        let pending = self.check_signer_recovery(complete)?;
        let known = self.signer_marks()?;
        let signer = self.load_signer()?;
        SignerMarks::from_signer(signer.as_ref()).require(known)?;
        if pending {
            let required = known.max(SignerMarks {
                leaf: SoftwareSigner::restore_floor(highest_confirmed.unwrap_or(0)),
                self_counter: highest_confirmed.map_or(0, |n| n.saturating_add(1)),
            });
            signer.restore(highest_confirmed)?;
            let marks = SignerMarks::from_signer(signer.as_ref());
            marks.require(required)?;
            let mut w = self.db.write()?;
            marks.mirror(&mut w)?;
            w.put_raw(T::Meta, SIGNER_RESTORE_KEY, &[SIGNER_READY])?;
            w.commit()?;
        }
        Ok(())
    }

    /// Keep the wallet's copy monotonic on both success and refusal.
    pub(crate) fn mirror_signer_marks(&self) -> Result<()> {
        if let Some(signer) = self.signer.as_deref() {
            let mut w = self.db.write()?;
            SignerMarks::from_signer(signer).mirror(&mut w)?;
            w.commit()?;
        }
        Ok(())
    }

    /// Signing must not get ahead of a committed restore, even for an in-memory signer.
    pub(crate) fn signer(&mut self) -> Result<&mut Box<dyn Signer>> {
        if signer_restore_pending(&self.db.read()?)? {
            return Err(WalletError::Invalid(
                "the signer restore floor has not been committed".into(),
            ));
        }
        let required = self.recorded_signer_marks()?;
        let signer = self
            .signer
            .as_mut()
            .ok_or(WalletError::ViewOnly("signing"))?;
        SignerMarks::from_signer(signer.as_ref()).require(required)?;
        Ok(signer)
    }

    /// Load the software signer on first use, using the higher of its state file and the
    /// wallet's copy of the marks. Loading alone does not authorize signing.
    fn load_signer(&mut self) -> Result<&mut Box<dyn Signer>> {
        if self.signer.is_none() {
            let KeyMaterial::Authorized {
                account,
                fvk,
                height,
                master,
                ..
            } = &self.keys.material
            else {
                return Err(WalletError::ViewOnly("signing"));
            };
            let mut s = SoftwareSigner::new(
                master.as_bytes(),
                *account,
                usize::from(*height),
                self.signer_state.as_deref(),
                &self.cfg.params,
            )?;
            if fvk.auth_root() != Some(&s.auth_root()) {
                return Err(WalletError::Corrupt(
                    "the signing key does not match the account's auth root",
                ));
            }
            let marks = SignerMarks::from_db(&self.db.read()?)?;
            s.raise_floor(marks.leaf)?;
            s.raise_self_floor(marks.self_counter)?;
            self.signer = Some(Box::new(s));
        }
        self.signer.as_mut().ok_or(WalletError::ViewOnly("signing"))
    }

    /// Birthday month.
    pub fn birthday(&self) -> u16 {
        self.birthday
    }

    /// Export the viewing key: full (`kdx…`) or incoming (`kdv…`).
    pub fn export_viewkey(&self, full: bool) -> Result<String> {
        if full {
            let f = self
                .keys
                .material
                .fvk()
                .ok_or(WalletError::NoFullViewingKey("export of the FVK"))?;
            Ok(f.encode(self.cfg.network)?)
        } else {
            Ok(self.keys.material.ivk().encode(self.cfg.network)?)
        }
    }

    /// Ensure the self channel and the watched deposit channels exist in the tag index
    /// (deterministic, therefore unjournaled).
    pub(crate) fn ensure_static_channels(&mut self, w: &mut WTx) -> Result<()> {
        if let Some(fvk) = self.keys.material.fvk() {
            let k = fvk.self_secret()?;
            let pd = digest_bytes(&fvk.internal_pd()?);
            create_static_channel(w, ChanKind::SelfChannel, k, pd, Dest::Internal)?;
        }
        let used = meta_u32(w, "deps_used", 0)?;
        let target = used.saturating_add(DEPOSIT_GAP);
        for j in 0..target {
            let dep = self.keys.deposit(j)?;
            create_static_channel(
                w,
                ChanKind::Deposit(j),
                dep.key(),
                digest_bytes(&dep.pd),
                Dest::Deposit(j),
            )?;
        }
        self.keys.deposits_watched = self.keys.deposits_watched.max(target);
        Ok(())
    }

    /// Mark subaddress `i` / deposit `j` as used and extend the watched sets (07 §7.4).
    pub(crate) fn mark_used(&mut self, w: &mut WTx, dest: Dest) -> Result<()> {
        match dest {
            Dest::Sub(i) => {
                let used = meta_u32(w, "subs_used", 1)?;
                if i >= used {
                    let nu = i.saturating_add(1);
                    w.put_raw(T::Meta, b"subs_used", &encode_u32(nu))?;
                    self.keys
                        .watch_subaddresses(nu.saturating_add(SUBADDRESS_GAP))?;
                }
            }
            Dest::Deposit(j) => {
                let used = meta_u32(w, "deps_used", 0)?;
                if j >= used {
                    w.put_raw(T::Meta, b"deps_used", &encode_u32(j.saturating_add(1)))?;
                    self.ensure_static_channels(w)?;
                }
            }
            Dest::Mining(j) => {
                let used = meta_u32(w, "mining_used", 0)?;
                if j >= used {
                    let nu = j.saturating_add(1);
                    w.put_raw(T::Meta, b"mining_used", &encode_u32(nu))?;
                    let ahead = meta_u32(w, "mining_lookahead", MINING_LOOKAHEAD)?;
                    self.keys.watch_mining(nu.saturating_add(ahead))?;
                }
            }
            Dest::Internal => {}
        }
        Ok(())
    }

    /// The mining key of the wallet's account (`kdm…` / `kdmt…`, 02 §2.7): give it to a
    /// P2Pool node; it derives only the mining destinations.
    pub fn mining_key(&self) -> Result<String> {
        Ok(self.keys.mining.encode(self.cfg.network)?)
    }

    /// The mining lookahead in force (see [`Wallet::set_mining_lookahead`]).
    pub fn mining_lookahead(&self) -> Result<u32> {
        let r = self.db.read()?;
        meta_u32(&r, "mining_lookahead", MINING_LOOKAHEAD)
    }

    /// Mining destinations watched beyond the highest one paid (07 §7.12; default
    /// [`MINING_LOOKAHEAD`], at least 1, at most 1 000 000).
    pub fn set_mining_lookahead(&mut self, lookahead: u32) -> Result<()> {
        if lookahead == 0 || lookahead > 1_000_000 {
            return Err(WalletError::Invalid("lookahead must be 1..=1000000".into()));
        }
        let mut w = self.db.write()?;
        w.put_raw(T::Meta, b"mining_lookahead", &encode_u32(lookahead))?;
        let used = meta_u32(&w, "mining_used", 0)?;
        w.commit()?;
        self.keys.watch_mining(used.saturating_add(lookahead))
    }

    /// Full address of subaddress `i` (`kdf…`).
    pub fn address(&self, i: u32) -> Result<String> {
        Ok(self
            .keys
            .material
            .ivk()
            .full_address(i)?
            .encode(self.cfg.network, P)?)
    }

    /// Payment destination `pd` of subaddress `i` (e.g. for coinbase outputs of a miner).
    pub fn subaddress_pd(&self, i: u32) -> Result<Digest> {
        Ok(digest_bytes(&self.keys.material.ivk().subaddress_pd(i)?))
    }

    /// Deposit address `j` (`kdd…`). It is a channel secret: give it to a single payer.
    pub fn deposit_address(&self, j: u32) -> Result<String> {
        Ok(self.keys.deposit(j)?.encode(self.cfg.network)?)
    }

    /// Issue the next unused subaddress; returns `(index, address)`.
    pub fn new_address(&mut self) -> Result<(u32, String)> {
        let mut w = self.db.write()?;
        let i = meta_u32(&w, "subs_issued", 1)?.max(meta_u32(&w, "subs_used", 1)?);
        let next = i
            .checked_add(1)
            .ok_or_else(|| WalletError::Invalid("subaddress index exhausted".into()))?;
        let address = self.address(i)?;
        w.put_raw(T::Meta, b"subs_issued", &encode_u32(next))?;
        self.mark_used(&mut w, Dest::Sub(i))?;
        w.commit()?;
        Ok((i, address))
    }

    /// Issue a deposit address beyond the issued and scanned indexes (07 §7.4, D209).
    pub fn new_deposit_address(&mut self) -> Result<(u32, String)> {
        let mut w = self.db.write()?;
        let j = meta_u32(&w, "deps_issued", 0)?.max(meta_u32(&w, "deps_used", 0)?);
        let next = j
            .checked_add(1)
            .ok_or_else(|| WalletError::Invalid("deposit address index exhausted".into()))?;
        let address = self.deposit_address(j)?;
        w.put_raw(T::Meta, b"deps_issued", &encode_u32(next))?;
        self.mark_used(&mut w, Dest::Deposit(j))?;
        crate::userdata::record_deposit_issuance(&mut w, j)?;
        w.commit()?;
        Ok((j, address))
    }

    /// Number of watched subaddresses.
    pub fn watched_subaddresses(&self) -> u32 {
        u32::try_from(self.keys.subs.len()).unwrap_or(u32::MAX)
    }

    /// Height of the last processed block.
    pub fn synced_height(&self) -> Result<Option<u64>> {
        Ok(chain_tip(&self.db.read()?)?.map(|(h, _)| h))
    }

    /// Id of the processed block at `height` (`None`: not processed by this wallet).
    pub fn block_id(&self, height: u64) -> Result<Option<[u8; 32]>> {
        Ok(block_rec(&self.db.read()?, height)?.map(|b| b.id))
    }

    /// All credited notes.
    pub fn notes(&self) -> Result<Vec<NoteRec>> {
        let r = self.db.read()?;
        r.all(T::Notes)?
            .iter()
            .map(|(_, v)| Ok(NoteRec::decode(v)?))
            .collect()
    }

    /// Notes flagged by the duplicate-`rho` check (07 §7.6); never credited.
    pub fn flagged_notes(&self) -> Result<Vec<NoteRec>> {
        let r = self.db.read()?;
        r.all(T::Flagged)?
            .iter()
            .map(|(_, v)| Ok(NoteRec::decode(v)?))
            .collect()
    }

    /// Notes locked by this wallet's pending transactions.
    /// Whether a sent transaction can still be mined on the current chain: built or
    /// broadcast, not mined, its anchor still on this chain and inside the anchor window.
    pub(crate) fn sent_live(
        &self,
        r: &impl Get,
        txid: &[u8],
        s: &SentRec,
        tip: u64,
    ) -> Result<bool> {
        if !matches!(s.status, SentStatus::Built | SentStatus::Broadcast)
            || r.get(T::TxHeights, txid)?.is_some()
            || s.anchor.saturating_add(self.cfg.params.anchor_window) < tip.saturating_add(1)
        {
            return Ok(false);
        }
        Ok(block_rec(r, s.anchor)?.is_some_and(|b| b.note_root == s.anchor_root))
    }

    /// Notes locked by this wallet's pending transactions.
    pub(crate) fn locked_rhos(&self, r: &impl Get, tip: u64) -> Result<Vec<Digest>> {
        let mut out = Vec::new();
        for (k, v) in r.all(T::Sent)? {
            let s = SentRec::decode(&v)?;
            if self.sent_live(r, &k, &s, tip)? {
                out.extend(s.inputs);
            }
        }
        Ok(out)
    }

    /// Balance.
    pub fn balance(&self) -> Result<Balance> {
        let r = self.db.read()?;
        let tip = chain_tip(&r)?.map_or(0, |(h, _)| h);
        let anchor_size = tip
            .checked_sub(crate::ANCHOR_CONFIRMATIONS - 1)
            .map(|a| block_rec(&r, a))
            .transpose()?
            .flatten()
            .map_or(0, |b| b.size);
        let locked = self.locked_rhos(&r, tip)?;
        let can_spend = self.keys.material.can_spend();
        let mut b = Balance::default();
        for (_, v) in r.all(T::Notes)? {
            let n = NoteRec::decode(&v)?;
            if n.spent.is_some() {
                continue;
            }
            let v = u128::from(n.value);
            b.total += v;
            if n.position.is_none() {
                b.immature += v;
            } else if locked.contains(&n.rho) {
                b.locked += v;
            } else if can_spend && n.position.is_some_and(|p| p < anchor_size) {
                b.spendable += v;
            }
        }
        Ok(b)
    }

    /// History: one entry per transaction. Incoming entries are coinbase outputs and the
    /// outputs of transactions that spend none of this wallet's notes; a transaction this
    /// wallet built (or that spends its notes) is one outgoing entry whose `amount` is
    /// `inputs − own outputs` (just the fee for a payment to itself), and outputs it pays to this
    /// wallet are not listed separately. [`Transfer::self_transfer`] marks one whose every
    /// output goes to this wallet (consolidation, a payment to an own address).
    pub fn transfers(&self) -> Result<Vec<Transfer>> {
        let r = self.db.read()?;
        let notes: Vec<NoteRec> = r
            .all(T::Notes)?
            .iter()
            .map(|(_, v)| NoteRec::decode(v))
            .collect::<core::result::Result<_, _>>()?;
        let mut out = Vec::new();
        // Mined transactions spending this wallet's notes: (height, value spent).
        let mut spends: BTreeMap<[u8; 32], (u64, u128)> = BTreeMap::new();
        for n in &notes {
            if let Some((h, txid)) = n.spent {
                let e = spends.entry(txid).or_insert((h, 0));
                e.1 += u128::from(n.value);
            }
        }
        // Outputs paying this wallet, per transaction: (value, output indices).
        let mut own_out: BTreeMap<[u8; 32], (u128, HashSet<u8>)> = BTreeMap::new();
        for n in &notes {
            let txid = match n.source {
                Source::Output { txid, index, .. } => {
                    let e = own_out.entry(txid).or_default();
                    e.0 += u128::from(n.value);
                    e.1.insert(index);
                    Some(txid)
                }
                Source::Coinbase { .. } => None,
            };
            // Outputs of this wallet's own transactions belong to their outgoing entry.
            let own_tx = txid.is_some_and(|t| spends.contains_key(&t));
            if !n.is_change() && !own_tx {
                out.push(Transfer {
                    direction: Direction::In,
                    height: Some(n.height),
                    txid,
                    amount: u128::from(n.value),
                    fee: None,
                    detail: match (n.dest, n.source) {
                        (_, Source::Coinbase { .. }) => "coinbase".into(),
                        (Dest::Sub(i), _) => format!("subaddress {i}"),
                        (Dest::Deposit(j), _) => format!("deposit {j}"),
                        (Dest::Internal, _) => "self".into(),
                        (Dest::Mining(j), _) => format!("mining {j}"),
                    },
                    dest: (n.dest != Dest::Internal).then_some(n.dest),
                    timestamp: block_rec(&r, n.height)?.map(|b| b.timestamp),
                    self_transfer: false,
                });
            }
        }
        let sent: BTreeMap<[u8; 32], SentRec> = r
            .all(T::Sent)?
            .into_iter()
            .filter_map(|(k, v)| Some((k.try_into().ok()?, SentRec::decode(&v).ok()?)))
            .collect();
        let recipient = |s: Option<&SentRec>, self_transfer: bool| -> String {
            let label = s
                .and_then(|s| {
                    s.outputs
                        .iter()
                        .find(|o| o.role == crate::records::OutRole::Payment)
                        .map(|o| o.recipient.clone())
                })
                .unwrap_or_default();
            if label.is_empty() && self_transfer {
                "self".into()
            } else {
                label
            }
        };
        for (txid, (h, spent)) in &spends {
            let (own, indices) = own_out.get(txid).cloned().unwrap_or_default();
            let s = sent.get(txid);
            // Every transaction has exactly two outputs.
            let self_transfer = indices.len() >= 2;
            out.push(Transfer {
                direction: Direction::Out,
                height: Some(*h),
                txid: Some(*txid),
                amount: spent.saturating_sub(own),
                fee: s.map(|s| s.fee),
                detail: recipient(s, self_transfer),
                dest: None,
                timestamp: block_rec(&r, *h)?.map(|b| b.timestamp),
                self_transfer,
            });
        }
        let tip = chain_tip(&r)?.map_or(0, |(h, _)| h);
        for (txid, s) in &sent {
            if s.incomplete_build()
                || spends.contains_key(txid)
                || !self.sent_live(&r, txid, s, tip)?
            {
                continue;
            }
            // Not mined yet: the outputs paying others are those not on the self channel and
            // not to an address of this wallet.
            let mut external = 0u128;
            let mut all_own = true;
            for o in &s.outputs {
                if o.role == crate::records::OutRole::Payment && !self.pays_self(&r, &o.channel)? {
                    external += u128::from(o.value);
                    all_own = false;
                }
            }
            out.push(Transfer {
                direction: Direction::Out,
                height: None,
                txid: Some(*txid),
                amount: external + u128::from(s.fee),
                fee: Some(s.fee),
                detail: recipient(Some(s), all_own),
                dest: None,
                timestamp: None,
                self_transfer: all_own,
            });
        }
        out.sort_by_key(|t| t.height.unwrap_or(u64::MAX));
        Ok(out)
    }

    /// The outgoing channel `cid` pays this wallet: a contact channel to one of its watched
    /// subaddresses, or a deposit channel of one of its deposit addresses.
    fn pays_self(&self, r: &impl Get, cid: &[u8; 32]) -> Result<bool> {
        let Some(b) = r.get(T::OutChannels, cid)? else {
            return Ok(false);
        };
        let rec = crate::records::OutChannelRec::decode(&b)?;
        Ok(match rec.kind {
            crate::records::OutKind::Contact => self.keys.sub_map.contains_key(&rec.pd),
            crate::records::OutKind::Deposit => {
                r.get(T::Channels, &chan_id(0, &rec.key))?.is_some()
            }
        })
    }

    /// The contact list: outgoing contact and deposit channels with their stored first-contact
    /// `eseed`s (07 §7.4: include in encrypted backups; not recoverable from the seed).
    pub fn contacts(&self) -> Result<Vec<crate::records::OutChannelRec>> {
        let r = self.db.read()?;
        r.all(T::OutChannels)?
            .iter()
            .map(|(_, v)| Ok(crate::records::OutChannelRec::decode(v)?))
            .collect()
    }

    /// Sent transaction record.
    pub fn sent(&self, txid: &[u8; 32]) -> Result<Option<SentRec>> {
        let r = self.db.read()?;
        r.get(T::Sent, txid)?
            .map(|b| SentRec::decode(&b).map_err(Into::into))
            .transpose()
    }
}

/// Look-ahead window of an incoming channel: `W_self` for the self channel, `W` otherwise.
pub(crate) fn window_of(kind: ChanKind) -> u32 {
    match kind {
        ChanKind::SelfChannel => SELF_CHANNEL_WINDOW,
        ChanKind::Deposit(_) | ChanKind::Contact { .. } => CHANNEL_WINDOW,
    }
}

fn create_static_channel(
    w: &mut WTx,
    kind: ChanKind,
    k: ChannelKey,
    pd: Digest,
    dest: Dest,
) -> Result<()> {
    let cid = chan_id(0, &k);
    if w.get(T::Channels, &cid)?.is_some() {
        return Ok(());
    }
    let window = window_of(kind);
    for n in 0..window {
        add_tag(w, T::Tags, &channel::tag(&k, n)?, &cid, n, false)?;
    }
    let rec = ChannelRec {
        kind,
        key: k,
        pd,
        dest,
        range_end: window,
        max_seen: None,
    };
    w.put_raw(T::Channels, &cid, &rec.encode())?;
    Ok(())
}

/// `(height, id)` of the last processed block.
pub(crate) fn chain_tip(r: &impl Get) -> Result<Option<(u64, [u8; 32])>> {
    match r.get(T::Chain, b"tip")? {
        Some(b) if b.len() == 40 => Ok(Some((
            decode_u64(&b[..8])?,
            b[8..].try_into().map_err(|_| WalletError::Corrupt("tip"))?,
        ))),
        Some(_) => Err(WalletError::Corrupt("tip")),
        None => Ok(None),
    }
}

/// Block record at a height.
pub(crate) fn block_rec(r: &impl Get, h: u64) -> Result<Option<BlockRec>> {
    r.get(T::Blocks, &h.to_be_bytes())?
        .map(|b| BlockRec::decode(&b).map_err(Into::into))
        .transpose()
}
