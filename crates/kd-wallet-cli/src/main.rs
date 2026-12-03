//! `kd-wallet-cli` — command-line wallet over `kd-wallet` (docs/m7-brief.md).
//!
//! Amounts are in atomic units (10^-12 coin). The node is reached over its JSON-RPC: a remote
//! node over post-quantum TLS (`https://host:port#kdn1…`, 06 §6.11), a node on this computer
//! also over plain `http://127.0.0.1:port`; `--proxy socks5://127.0.0.1:9050` reaches a remote
//! node, e.g. an onion service, through Tor (with TLS inside).
//!
//! Node keys (07 §7.11, D161): a fingerprint in the URL (`#kdn1…`) pins the node's key; without
//! one the first key seen is remembered in `<wallet>.nodes.json` (`--nodes-file`, under
//! `node_keys`) and announced on stderr. A different key later is refused before anything is
//! sent, with exit code 3 and both fingerprints on stderr; give the new fingerprint in the URL
//! once the operator confirmed it. `node-keys list` and `node-keys forget <host:port>` manage
//! the remembered keys.
//!
//! Node selection (`--node`, 07 §7.10, D136): a URL pins that node (the default on a devnet:
//! the local node); `auto` (the default on mainnet and testnet) uses public nodes: the
//! compiled-in bootstrap list and the nodes learned from them, stored in
//! `<wallet>.nodes.json` (`--nodes-file`), chosen at random with fallback, and the tip compared
//! with two more nodes before syncing (warnings go to stderr). Onion nodes need a SOCKS5 proxy:
//! without `--proxy`, a local Tor at 127.0.0.1:9050 or 9150 is used if one answers; there is
//! never a direct connection to an onion node.
//!
//! Secrets never need to be command-line arguments (which other local users can read):
//! * the wallet **file password** (07 §7.6) comes from `--password`, else `KD_WALLET_PASSWORD`,
//!   else an interactive prompt without echo;
//! * the optional **seed passphrase** (02 §2.1) comes from `KD_WALLET_PASSPHRASE`;
//! * the **seed phrase** for `restore` comes from `KD_WALLET_MNEMONIC`, else stdin (a prompt
//!   without echo on a terminal).
//!
//! Fee tiers (`--tier`): `0..=3` or `auto` (the default): the lowest tier the node's mempool
//! accepts now (06 §6.3, 07 §7.2). An explicit tier below it fails before anything is built.
//!
//! Authorized accounts (owner type 1, 02 §2.8): `create --authorized` / `restore
//! --authorized` make a wallet whose spends are signed by the in-process software signer
//! (`--account`, `--signer-height`, default 16: key generation takes a while); its high-water
//! mark is kept in `<wallet>.signer` next to the wallet file (07 §7.13). `signer` shows the
//! signing key's state (leaves left). After a restore the old signer of the account MUST NOT be
//! used any more.
//!
//! Send confirmation (07 §7.14): `send` and `consolidate` first show on stderr what the signer
//! will show for every transaction — the payment (address, amount), the change, the fee tier
//! and the implied fee — and, on a terminal, ask before anything is built or signed (`--yes`
//! skips the question; without a terminal the command itself is the confirmation). The
//! transactions are then built only if they have exactly the confirmed summary (else nothing
//! is sent: the chain or the fee changed; run the command again). `--dry-run` prints the
//! summary as JSON (`{"summary": …}`) and stops; the JSON answer of a send carries the
//! summary of the transactions sent.

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use kd_wallet::build::summary_json;
use kd_wallet::discovery::{Discovery, NodeList};
use kd_wallet::node::NodeClient;
use kd_wallet::nodekeys::{NodeKeyError, NodeKeyStore, format_day, update_json_file};
use kd_wallet::proofs::PaymentProof;
use kd_wallet::scan::SyncReport;
use kd_wallet::signer::Breakdown;
use kd_wallet::wallet::Direction;
use kd_wallet::{RpcNode, TIER_AUTO, TransferRequest, Wallet, WalletConfig, WalletError};
use serde_json::json;
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(name = "kd-wallet-cli", version = env!("KRADO_VERSION"), about = "krado wallet")]
struct Cli {
    /// Wallet file. Default: `wallet.db` in the network's directory of the per-user data
    /// directory (`~/.krado/<network>/`, on Windows `%LOCALAPPDATA%\krado\<network>\`;
    /// 07 §7.15, D180).
    #[arg(long = "wallet", short = 'w', value_name = "WALLET")]
    wallet_arg: Option<PathBuf>,
    /// The wallet file in effect (`--wallet` or the default).
    #[arg(skip)]
    wallet: PathBuf,
    /// Network: `mainnet` (the default, as Monero's wallets), `testnet` or `devnet`; `--testnet`
    /// and `--devnet` are short for the other two. Refused on the mainnet until it launches
    /// (D189).
    #[arg(
        long,
        default_value = "mainnet",
        default_value_ifs = [("testnet", "true", Some("testnet")), ("devnet", "true", Some("devnet"))]
    )]
    network: String,
    /// Use the testnet (as `monero-wallet-cli --testnet`): the same as `--network testnet`.
    #[arg(long, conflicts_with_all = ["network", "devnet"])]
    testnet: bool,
    /// Use a devnet: the same as `--network devnet`.
    #[arg(long, conflicts_with = "network")]
    devnet: bool,
    /// Node: a JSON-RPC URL (`https://host:port#kdn1…` with the node's key fingerprint, or
    /// `http://127.0.0.1:port` for a node on this computer), or `auto` for public nodes (07
    /// §7.10). Default: `auto` on mainnet and testnet, the local node on a devnet.
    #[arg(long)]
    node: Option<String>,
    /// File of the public-node list in `auto` mode and of the remembered node keys (default:
    /// `<wallet>.nodes.json`).
    #[arg(long)]
    nodes_file: Option<PathBuf>,
    /// DEVNET ONLY: genesis time (Unix seconds) of a private devnet; must match the daemon's
    /// `--genesis-time`.
    #[arg(long)]
    genesis_time: Option<i64>,
    /// DEVNET ONLY: genesis Bitcoin block hash (64 hex digits) of a private devnet; must match
    /// the daemon's `--genesis-btc-hash`.
    #[arg(long)]
    genesis_btc_hash: Option<String>,
    /// DEVNET ONLY: initial difficulty (expected hashes per block) of a private devnet; must
    /// match the daemon's `--initial-difficulty`.
    #[arg(long)]
    initial_difficulty: Option<u64>,
    /// SOCKS5 proxy for the node connection (`socks5://host:port`, e.g. Tor).
    #[arg(long)]
    proxy: Option<String>,
    /// Wallet file password (prefer `KD_WALLET_PASSWORD` or the prompt: arguments are visible
    /// to other local users).
    #[arg(long)]
    password: Option<String>,
    /// Do not verify the RandomX proof of work of block headers (saves ~256 MiB; trusts the
    /// node's headers).
    #[arg(long)]
    no_verify_pow: bool,
    /// DEVNET ONLY, INSECURE: prove with the mock prover (pairs with the daemon's
    /// `--insecure-mock-proofs`; needs a build with the `mock-prover` feature).
    #[arg(long)]
    insecure_mock_proofs: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Create a new wallet and print its 24-word seed.
    Create {
        /// Birthday month (default: now).
        #[arg(long)]
        birthday: Option<u16>,
        #[command(flatten)]
        auth: AuthArgs,
    },
    /// Restore a wallet from its 24 words, read from `KD_WALLET_MNEMONIC` or stdin.
    Restore {
        #[command(flatten)]
        auth: AuthArgs,
    },
    /// Create a view-only wallet from an exported viewing key (argument, or stdin if absent).
    ImportViewkey {
        /// `kdv…` (incoming) or `kdx…` (full) viewing key.
        key: Option<String>,
        /// Birthday month.
        #[arg(long, default_value_t = 0)]
        birthday: u16,
    },
    /// Show an address (default: the primary address).
    Address {
        /// Subaddress index.
        #[arg(long, conflicts_with = "deposit")]
        sub: Option<u32>,
        /// Deposit address index (single payer only: it reveals incoming payments).
        #[arg(long)]
        deposit: Option<u32>,
        /// Issue a new subaddress instead of showing an existing one.
        #[arg(long, conflicts_with_all = ["sub", "deposit"])]
        new: bool,
        /// Issue a new deposit address.
        #[arg(long, conflicts_with_all = ["sub", "deposit", "new"])]
        new_deposit: bool,
    },
    /// Show the payment destination `pd` (hex) of a subaddress: the value `kradod
    /// --miner-pd` takes to pay mining rewards to this wallet.
    MinerPd {
        /// Subaddress index.
        #[arg(long, default_value_t = 0)]
        sub: u32,
    },
    /// Show the balance.
    Balance,
    /// Synchronise with the node.
    Sync,
    /// Send a payment. An amount that needs more inputs than one transaction takes (8) is sent
    /// as several transactions to the same recipient, as many as needed (linkable by their
    /// timing); the summary shows how many and their total fee before anything is built.
    Send {
        /// Full or deposit address.
        address: String,
        /// Amount in atomic units, or `all`: every spendable note (as Monero's `sweep_all`).
        #[arg(value_parser = parse_send_amount)]
        amount: u64,
        /// Fee tier: 0..=3 or `auto` (the node's current minimum).
        #[arg(long, default_value = "auto", value_parser = parse_tier)]
        tier: u8,
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Merge small notes: self-payments that each spend up to 8 of the smallest spendable
    /// notes into one note of this wallet.
    Consolidate {
        /// Fee tier: 0..=3 or `auto` (the node's current minimum).
        #[arg(long, default_value = "auto", value_parser = parse_tier)]
        tier: u8,
        /// Maximum number of transactions.
        #[arg(long, default_value_t = kd_wallet::build::CONSOLIDATE_DEFAULT_TXS,
              conflicts_with = "all")]
        max_txs: usize,
        /// Merge everything: as many transactions as the notes need (as Monero's `sweep_all`
        /// to one's own address).
        #[arg(long)]
        all: bool,
        /// Only notes worth less than this many atomic units (as Monero's `sweep_below`).
        #[arg(long, value_name = "AMOUNT")]
        below: Option<u64>,
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Broadcast a built transaction (e.g. one whose broadcast was interrupted).
    Broadcast {
        /// Transaction id (hex).
        txid: String,
    },
    /// Create a payment proof for a mined transaction of this wallet.
    ProvePayment {
        /// Transaction id (hex).
        txid: String,
    },
    /// Verify a payment proof against the recipient's address.
    VerifyPayment {
        /// The recipient's full or deposit address.
        address: String,
        /// The proof (hex).
        proof: String,
    },
    /// Export the viewing key (full by default).
    ExportViewkey {
        /// Export the incoming viewing key instead.
        #[arg(long)]
        incoming: bool,
    },
    /// Print the mining key (`kdm…`) for a P2Pool node (`krado-p2pool --mining-key`); it
    /// derives only the mining destinations, whose payouts this wallet detects (07 §7.12).
    MiningKey,
    /// Show the transaction history.
    Transfers,
    /// Deep scan (07 §7.1, D190; a recovery path): search the chain for payments on every
    /// counter below 2^20 of one channel — far beyond the look-ahead window the normal scan
    /// covers (a payer's compromised PC may have chosen one) — and credit those found by a
    /// rescan. Takes a few seconds per channel plus one download of the chain.
    #[command(group(clap::ArgGroup::new("channel").required(true)))]
    DeepScan {
        /// The channel of deposit address `J`.
        #[arg(long, value_name = "J", group = "channel")]
        deposit: Option<u32>,
        /// The account's self (change) channel.
        #[arg(long, group = "channel")]
        self_channel: bool,
        /// Every contact channel received on subaddress `I`.
        #[arg(long, value_name = "I", group = "channel")]
        sub: Option<u32>,
    },
    /// Show the account's owner type and, for an authorized account, its signer: key height,
    /// high-water mark, leaves left (07 §7.13).
    Signer,
    /// The remembered keys of nodes (07 §7.11; no wallet password needed).
    NodeKeys {
        #[command(subcommand)]
        action: NodeKeysCmd,
    },
}

#[derive(Subcommand, Debug)]
enum NodeKeysCmd {
    /// List the remembered keys (endpoint, fingerprint, source, first and last use).
    List,
    /// Forget the key of a node (`host:port`): the next connection is a first use again.
    Forget {
        /// `host:port` as `list` shows it.
        endpoint: String,
    },
}

/// The send confirmation (07 §7.14).
#[derive(clap::Args, Debug)]
struct ConfirmArgs {
    /// Print the summary (payments, change, fee tier, implied fee of every transaction: what
    /// the signer will show) as JSON and stop; nothing is built.
    #[arg(long)]
    dry_run: bool,
    /// Do not ask for confirmation on a terminal.
    #[arg(long, short = 'y')]
    yes: bool,
}

/// The summary as text: the number of transactions and the total fee first (as Monero's
/// "Your transaction needs to be split into N transactions"), one line per transaction, then
/// the totals (amounts in atomic units).
fn summary_text(txs: &[Breakdown], address: Option<&str>) -> String {
    let n = txs.len();
    let total_fee: u128 = txs.iter().map(|b| u128::from(b.fee)).sum();
    let mut out = format!(
        "{n} transaction{} with a total fee of {total_fee}\n",
        if n == 1 { "" } else { "s" }
    );
    if n > 1 && address.is_some() {
        out.push_str(
            "note: transactions to one recipient at the same time are linkable by their timing\n",
        );
    }
    out.push_str("summary (what the signer shows; amounts in atomic units):\n");
    for (i, b) in txs.iter().enumerate() {
        let pays: Vec<String> = b
            .payments
            .iter()
            .map(|(_, v)| format!("pay {v} to {}", address.unwrap_or("the recipient")))
            .collect();
        let pays = if pays.is_empty() {
            "no payment (to this wallet)".to_string()
        } else {
            pays.join(", ")
        };
        out.push_str(&format!(
            "  transaction {}/{n}: {pays}; change {}; fee tier {}; fee {}\n",
            i + 1,
            b.change,
            b.tier,
            b.fee
        ));
    }
    let amount: u128 = txs.iter().map(Breakdown::amount).sum();
    let change: u128 = txs.iter().map(|b| u128::from(b.change)).sum();
    let fee: u128 = txs.iter().map(|b| u128::from(b.fee)).sum();
    out.push_str(&format!(
        "  total: paid {amount}, change {change}, fee {fee}"
    ));
    out
}

/// Show the summary on stderr and, on a terminal without `--yes`, ask before anything is
/// built or signed (07 §7.14).
fn confirm(
    txs: &[Breakdown],
    address: Option<&str>,
    args: &ConfirmArgs,
) -> Result<(), WalletError> {
    eprintln!("{}", summary_text(txs, address));
    if args.yes || !std::io::stdin().is_terminal() {
        return Ok(());
    }
    eprint!("Send? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| io_err(&e))?;
    if matches!(line.trim(), "y" | "Y" | "yes") {
        Ok(())
    } else {
        Err(WalletError::Invalid(
            "not confirmed: nothing was sent".into(),
        ))
    }
}

/// `summary_json` of built transactions (what their signer showed).
fn built_summary(txs: &[kd_wallet::build::PendingTx], address: Option<&str>) -> serde_json::Value {
    let b: Vec<Breakdown> = txs.iter().map(|p| p.summary.breakdown()).collect();
    summary_json(&b, address)
}

/// Options of an authorized account (owner type 1, 02 §2.8).
#[derive(clap::Args, Debug)]
struct AuthArgs {
    /// Authorized account: spends need a signature of the account's signer (here the
    /// in-process software signer).
    #[arg(long)]
    authorized: bool,
    /// Account index (with `--authorized`).
    #[arg(long, default_value_t = 0, requires = "authorized")]
    account: u32,
    /// Height of the signing key (with `--authorized`): 2^h signatures in all (1..=20).
    #[arg(long, default_value_t = kd_wallet::signer::DEFAULT_HEIGHT, requires = "authorized")]
    signer_height: usize,
}

/// The signer's state as JSON (`null` fields for a wallet without a signer).
fn signer_json(w: &Wallet) -> Result<serde_json::Value, WalletError> {
    Ok(match w.signer_status()? {
        Some(s) => json!({
            "owner_type": w.owner_type(),
            "height": s.height,
            "next_leaf": s.next_leaf,
            "remaining": s.remaining,
            "low": s.low(),
        }),
        None => json!({"owner_type": w.owner_type(), "signer": null}),
    })
}

/// Warn on stderr when the signing key of an authorized account is nearly exhausted.
fn warn_low_signer(w: &Wallet) {
    if let Ok(Some(s)) = w.signer_spend_status()
        && s.low()
    {
        if s.remaining == 0 {
            eprintln!("warning: the signer has no signing leaves at the current scan");
        } else {
            eprintln!(
                "warning: the signer has {} leaves at the current scan; create and back up a \
                 different wallet, then review `send <new-wallet-address> all` (07 §7.13)",
                s.remaining
            );
        }
    }
}

/// The amount of `send`: atomic units (positive), or `all` (0: send everything, D182).
fn parse_send_amount(s: &str) -> Result<u64, String> {
    if s.eq_ignore_ascii_case("all") {
        return Ok(0);
    }
    match s.parse::<u64>() {
        Ok(0) => Err("the amount must be positive (or `all`)".into()),
        Ok(v) => Ok(v),
        Err(_) => Err("expected an amount in atomic units or `all`".into()),
    }
}

/// `--tier`: `auto` ([`TIER_AUTO`]) or 0..=3.
fn parse_tier(s: &str) -> Result<u8, String> {
    if s.eq_ignore_ascii_case("auto") {
        return Ok(TIER_AUTO);
    }
    match s.parse::<u8>() {
        Ok(t) if t <= 3 => Ok(t),
        _ => Err("expected 0, 1, 2, 3 or auto".into()),
    }
}

fn passphrase() -> Zeroizing<String> {
    Zeroizing::new(std::env::var("KD_WALLET_PASSPHRASE").unwrap_or_default())
}

fn io_err(e: &std::io::Error) -> WalletError {
    WalletError::Invalid(format!("cannot read input: {e}"))
}

/// The file password: `--password`, `KD_WALLET_PASSWORD`, or a prompt (twice for a new file).
fn password(arg: Option<String>, new_file: bool) -> Result<Zeroizing<String>, WalletError> {
    if let Some(p) = arg {
        return Ok(Zeroizing::new(p));
    }
    if let Ok(p) = std::env::var("KD_WALLET_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    let p =
        Zeroizing::new(rpassword::prompt_password("Wallet password: ").map_err(|e| io_err(&e))?);
    if new_file {
        let again = Zeroizing::new(
            rpassword::prompt_password("Repeat password: ").map_err(|e| io_err(&e))?,
        );
        if *again != *p {
            return Err(WalletError::Invalid("passwords do not match".into()));
        }
    }
    Ok(p)
}

/// A secret read from `env`, else from stdin (hidden prompt on a terminal).
fn secret_input(env: &str, prompt: &str) -> Result<Zeroizing<String>, WalletError> {
    if let Ok(v) = std::env::var(env) {
        return Ok(Zeroizing::new(v));
    }
    if std::io::stdin().is_terminal() {
        return Ok(Zeroizing::new(
            rpassword::prompt_password(prompt).map_err(|e| io_err(&e))?,
        ));
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| io_err(&e))?;
    Ok(Zeroizing::new(line.trim().to_string()))
}

fn batch_acknowledged(id: &[u8; 32], result: &Result<[u8; 32], WalletError>) -> bool {
    match result {
        Ok(receipt) => receipt == id,
        Err(error) => error.accepted_txid() == Some(*id),
    }
}

fn batch_stop_receipt(
    accepted: &[serde_json::Value],
    current: [u8; 32],
    error: &WalletError,
    tail: impl IntoIterator<Item = [u8; 32]>,
    mut abandon: impl FnMut(&[u8; 32]) -> Result<(), WalletError>,
) -> serde_json::Value {
    let mut attempted_unconfirmed = Vec::new();
    let mut abandoned = Vec::new();
    let mut unattempted_pending = Vec::new();
    if error.accepted_txid() != Some(current) {
        if matches!(
            error,
            WalletError::SendUnconfirmed { .. } | WalletError::SendRecordingFailed { .. }
        ) {
            attempted_unconfirmed.push(hex::encode(current));
        } else {
            // Broadcast stopped before submission. Leave this item alone; only the
            // untouched suffix is eligible for automatic abandonment.
            unattempted_pending.push(hex::encode(current));
        }
    }
    for id in tail {
        if abandon(&id).is_ok() {
            abandoned.push(hex::encode(id));
        } else {
            unattempted_pending.push(hex::encode(id));
        }
    }
    json!({
        "accepted": accepted,
        "attempted_unconfirmed": attempted_unconfirmed,
        "abandoned": abandoned,
        "unattempted_pending": unattempted_pending,
    })
}

/// Broadcast in order. On a stop, account for every member and release only
/// the unattempted suffix whose abandonment commits.
fn broadcast_batch(
    w: &mut Wallet,
    txs: &[kd_wallet::build::PendingTx],
) -> Result<Vec<serde_json::Value>, WalletError> {
    let mut list = Vec::new();
    for (i, p) in txs.iter().enumerate() {
        let result = w.broadcast(&p.txid);
        let acknowledged = batch_acknowledged(&p.txid, &result);
        if acknowledged {
            list.push(json!({
                "txid": hex::encode(p.txid),
                "amount": p.amount,
                "fee": p.fee,
                "inputs": p.inputs,
            }));
        }
        let error = match result {
            Ok(_) if acknowledged => continue,
            Ok(_) => WalletError::SendUnconfirmed {
                txid: p.txid,
                cause: Box::new(WalletError::Node(
                    "acknowledgement named a different transaction".into(),
                )),
            },
            Err(error) => error,
        };
        let receipt = batch_stop_receipt(
            &list,
            p.txid,
            &error,
            txs[i + 1..].iter().map(|q| q.txid),
            |id| w.abandon(id),
        );
        eprintln!(
            "batch stopped at transaction {} of {}: {receipt}",
            i + 1,
            txs.len(),
        );
        return Err(error);
    }
    Ok(list)
}

fn txid_arg(s: &str) -> Result<[u8; 32], WalletError> {
    hex::decode(s.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| WalletError::Invalid("txid must be 32 bytes of hex".into()))
}

/// The file of the node list and the remembered keys: `--nodes-file` or `<wallet>.nodes.json`.
fn nodes_file(cli: &Cli) -> PathBuf {
    cli.nodes_file.clone().unwrap_or_else(|| {
        let mut f = cli.wallet.clone().into_os_string();
        f.push(".nodes.json");
        PathBuf::from(f)
    })
}

/// `node-keys list` / `node-keys forget`.
fn node_keys_cmd(keys: &NodeKeyStore, action: &NodeKeysCmd) -> Result<(), WalletError> {
    match action {
        NodeKeysCmd::List => {
            let k = keys.keys();
            let list: Vec<serde_json::Value> = k
                .iter()
                .map(|(e, r)| {
                    json!({
                        "node": e,
                        "fingerprint": r.fp.to_string(),
                        "source": r.source.as_str(),
                        "first_seen": format_day(r.first_seen),
                        "last_used": format_day(r.last_used),
                    })
                })
                .collect();
            println!("{}", serde_json::Value::Array(list));
        }
        NodeKeysCmd::Forget { endpoint } => {
            let e = endpoint.trim().to_ascii_lowercase();
            let forgotten = keys
                .forget(&e)
                .map_err(|x| WalletError::Invalid(format!("cannot write the key file: {x}")))?;
            if !forgotten {
                return Err(WalletError::NotFound(format!("no remembered key for {e}")));
            }
            println!("{}", json!({"forgotten": e}));
        }
    }
    Ok(())
}

/// Prints the key notices (first use, a replaced key) on stderr.
fn print_key_notices(keys: &NodeKeyStore) {
    for n in keys.take_notices() {
        eprintln!("note: {n}");
    }
}

fn run(cli: Cli) -> Result<(), WalletError> {
    let keys = NodeKeyStore::open(&nodes_file(&cli), &["node_keys"]);
    if let Cmd::NodeKeys { action } = &cli.cmd {
        return node_keys_cmd(&keys, action);
    }
    let r = run_wallet(cli, &keys);
    print_key_notices(&keys);
    r
}

fn run_wallet(cli: Cli, keys: &Arc<NodeKeyStore>) -> Result<(), WalletError> {
    let (mut cfg, default_url) = WalletConfig::preset(&cli.network)
        .ok_or_else(|| WalletError::Invalid("network must be mainnet, testnet or devnet".into()))?;
    cfg.override_genesis(
        &cli.network,
        cli.genesis_time,
        cli.genesis_btc_hash.as_deref(),
    )
    .map_err(WalletError::Invalid)?;
    cfg.override_initial_difficulty(&cli.network, cli.initial_difficulty)
        .map_err(WalletError::Invalid)?;
    if cli.no_verify_pow {
        cfg.verify_pow = false;
    }
    let mut conn = Conn::new(&cli, default_url, keys)?;
    if cli.insecure_mock_proofs {
        if cli.network != "devnet" {
            return Err(WalletError::Invalid(
                "--insecure-mock-proofs is only allowed with --network devnet".into(),
            ));
        }
        if !cfg!(feature = "mock-prover") {
            return Err(WalletError::Invalid(
                "--insecure-mock-proofs needs a build with the `mock-prover` feature".into(),
            ));
        }
        cfg.allow_insecure_prover = true;
        eprintln!("warning: proving with the INSECURE mock prover (devnet only)");
    }
    let path = cli.wallet.as_path();
    let new_file = matches!(
        cli.cmd,
        Cmd::Create { .. } | Cmd::Restore { .. } | Cmd::ImportViewkey { .. }
    );
    let pw = password(cli.password, new_file)?;
    match cli.cmd {
        Cmd::Create { birthday, auth } => {
            let (w, phrase) = if auth.authorized {
                eprintln!(
                    "generating the signing key (2^{} leaves)...",
                    auth.signer_height
                );
                Wallet::create_authorized(
                    Some(path),
                    &pw,
                    cfg,
                    conn.client()?,
                    &passphrase(),
                    birthday,
                    auth.account,
                    auth.signer_height,
                )?
            } else {
                Wallet::create(
                    Some(path),
                    &pw,
                    cfg,
                    conn.client()?,
                    &passphrase(),
                    birthday,
                )?
            };
            let phrase = Zeroizing::new(phrase);
            println!(
                "{}",
                json!({"mnemonic": phrase.as_str(), "address": w.address(0)?, "birthday": w.birthday(),
                       "owner_type": w.owner_type()})
            );
        }
        Cmd::Restore { auth } => {
            let mnemonic = secret_input("KD_WALLET_MNEMONIC", "Seed phrase (24 words): ")?;
            let w = if auth.authorized {
                eprintln!(
                    "generating the signing key (2^{} leaves)...",
                    auth.signer_height
                );
                Wallet::restore_authorized(
                    Some(path),
                    &pw,
                    cfg,
                    conn.client()?,
                    &mnemonic,
                    &passphrase(),
                    auth.account,
                    auth.signer_height,
                )?
            } else {
                Wallet::restore(
                    Some(path),
                    &pw,
                    cfg,
                    conn.client()?,
                    &mnemonic,
                    &passphrase(),
                )?
            };
            if auth.authorized {
                eprintln!(
                    "restored an authorized account: do not use its old signer any more (07 §7.13)"
                );
            }
            println!(
                "{}",
                json!({"address": w.address(0)?, "birthday": w.birthday(), "owner_type": w.owner_type()})
            );
        }
        Cmd::ImportViewkey { key, birthday } => {
            let key = match key {
                Some(k) => Zeroizing::new(k),
                None => secret_input("KD_WALLET_VIEWKEY", "Viewing key: ")?,
            };
            let w = Wallet::from_viewing_key(Some(path), &pw, cfg, conn.client()?, &key, birthday)?;
            println!("{}", json!({"level": w.level(), "address": w.address(0)?}));
        }
        cmd => {
            let mut w = Wallet::open(path, &pw, cfg, conn.client()?)?;
            match cmd {
                Cmd::Address {
                    sub,
                    deposit,
                    new,
                    new_deposit,
                } => {
                    const WARN: &str =
                        "give a deposit address to a single payer: it reveals incoming payments";
                    let out = if new_deposit {
                        let (j, a) = w.new_deposit_address()?;
                        json!({"deposit": j, "address": a, "warning": WARN})
                    } else if let Some(j) = deposit {
                        json!({"deposit": j, "address": w.deposit_address(j)?, "warning": WARN})
                    } else {
                        let i = if new {
                            w.new_address()?.0
                        } else {
                            sub.unwrap_or(0)
                        };
                        json!({"sub": i, "address": w.address(i)?})
                    };
                    println!("{out}");
                }
                Cmd::MinerPd { sub } => {
                    println!(
                        "{}",
                        json!({"sub": sub, "pd": hex::encode(w.subaddress_pd(sub)?)})
                    );
                }
                Cmd::Balance => {
                    conn.sync(&mut w)?;
                    let b = w.balance()?;
                    println!(
                        "{}",
                        json!({"total": b.total.to_string(), "spendable": b.spendable.to_string(),
                               "immature": b.immature.to_string(), "locked": b.locked.to_string(),
                               "height": w.synced_height()?})
                    );
                }
                Cmd::Sync => {
                    let r = conn.sync(&mut w)?;
                    println!(
                        "{}",
                        json!({"height": r.height, "blocks": r.blocks, "rolled_back": r.rolled_back, "rescanned": r.rescanned, "unverified_at": r.unverified_at})
                    );
                }
                Cmd::Send {
                    address,
                    amount,
                    tier,
                    confirm: args,
                } => {
                    // `amount` 0 is `all` (send everything, D182).
                    // Synced (with public nodes: cross-checked, so that it is built on the chain
                    // with the most work), so that the summary is the one the build will find.
                    conn.sync(&mut w)?;
                    let req = TransferRequest {
                        destination: address.clone(),
                        amount,
                        tier,
                        inputs: None,
                    };
                    let preview = w.preview_transfer(&req)?;
                    if args.dry_run {
                        println!(
                            "{}",
                            json!({"summary": summary_json(&preview.txs, Some(&address)),
                                   "first_contact": preview.quote.first_contact})
                        );
                        return Ok(());
                    }
                    confirm(&preview.txs, Some(&address), &args)?;
                    let txs = w.build_transfer_split_confirmed(&req, &preview.txs)?;
                    let summary = built_summary(&txs, Some(&address));
                    let list = broadcast_batch(&mut w, &txs)?;
                    let fee: u128 = txs.iter().map(|p| u128::from(p.fee)).sum();
                    let mut out = json!({
                        "txid": hex::encode(txs[0].txid),
                        "fee": fee,
                        "tier": txs[0].tx.fee_tier,
                        "summary": summary,
                    });
                    if txs.len() > 1 {
                        out["txs"] = serde_json::Value::Array(list);
                    }
                    println!("{out}");
                    warn_low_signer(&w);
                }
                Cmd::Consolidate {
                    tier,
                    max_txs,
                    all,
                    below,
                    confirm: args,
                } => {
                    let opts = kd_wallet::build::Consolidation {
                        max_txs: (!all).then_some(max_txs),
                        below,
                    };
                    // As for `send`.
                    conn.sync(&mut w)?;
                    let preview = w.preview_consolidation(tier, &opts)?;
                    if args.dry_run {
                        println!("{}", json!({"summary": summary_json(&preview, None)}));
                        return Ok(());
                    }
                    if !preview.is_empty() {
                        confirm(&preview, None, &args)?;
                    }
                    let txs = w.build_consolidation_confirmed(tier, &opts, &preview)?;
                    let summary = built_summary(&txs, None);
                    let notes: usize = txs.iter().map(|p| p.inputs).sum();
                    let fee: u128 = txs.iter().map(|p| u128::from(p.fee)).sum();
                    // The value of each merged note (both outputs are this wallet's).
                    let merged: Vec<u64> = txs
                        .iter()
                        .map(|p| {
                            w.sent(&p.txid).ok().flatten().map_or(0, |s| {
                                s.outputs
                                    .iter()
                                    .fold(0u64, |a, o| a.saturating_add(o.value))
                            })
                        })
                        .collect();
                    let mut list = broadcast_batch(&mut w, &txs)?;
                    for (v, m) in list.iter_mut().zip(merged) {
                        v["amount"] = json!(m);
                    }
                    println!(
                        "{}",
                        json!({"txs": list, "notes": notes, "fee": fee.to_string(),
                               "summary": summary})
                    );
                    warn_low_signer(&w);
                }
                Cmd::Broadcast { txid } => {
                    let txid = txid_arg(&txid)?;
                    w.broadcast(&txid)?;
                    println!("{}", json!({"txid": hex::encode(txid)}));
                }
                Cmd::ProvePayment { txid } => {
                    conn.sync(&mut w)?;
                    let p = w.payment_proof(&txid_arg(&txid)?)?;
                    println!("{}", json!({"proof": p.to_hex()}));
                }
                Cmd::VerifyPayment { address, proof } => {
                    w.resolve(&address)?;
                    let v = w.verify_payment_proof(&address, &PaymentProof::from_hex(&proof)?)?;
                    println!("{}", json!({"valid": true, "amount": v}));
                }
                Cmd::ExportViewkey { incoming } => {
                    println!("{}", json!({"key": w.export_viewkey(!incoming)?}));
                }
                Cmd::MiningKey => {
                    println!("{}", json!({"key": w.mining_key()?}));
                }
                Cmd::Transfers => {
                    conn.sync(&mut w)?;
                    let list: Vec<_> = w
                        .transfers()?
                        .into_iter()
                        .map(|t| {
                            json!({
                                "direction": if t.direction == Direction::In { "in" } else { "out" },
                                "height": t.height,
                                "txid": t.txid.map(hex::encode),
                                "amount": t.amount.to_string(),
                                "fee": t.fee,
                                "detail": t.detail,
                                "self_transfer": t.self_transfer,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::Value::Array(list));
                }
                Cmd::DeepScan {
                    deposit,
                    self_channel,
                    sub,
                } => {
                    use kd_wallet::deepscan::DeepScanTarget;
                    let target = match (deposit, sub) {
                        (Some(j), _) => DeepScanTarget::Deposit(j),
                        (None, Some(i)) => DeepScanTarget::Subaddress(i),
                        (None, None) if self_channel => DeepScanTarget::SelfChannel,
                        (None, None) => return Err(WalletError::Invalid("no channel".into())),
                    };
                    conn.sync(&mut w)?;
                    let r = w.deep_scan(target)?;
                    println!("{}", deep_scan_json(&r));
                }
                Cmd::Signer => println!("{}", signer_json(&w)?),
                Cmd::Create { .. }
                | Cmd::Restore { .. }
                | Cmd::ImportViewkey { .. }
                | Cmd::NodeKeys { .. } => {}
            }
        }
    }
    Ok(())
}

/// The answer of `deep-scan`.
fn deep_scan_json(r: &kd_wallet::deepscan::DeepScanReport) -> serde_json::Value {
    let found: Vec<_> = r
        .found
        .iter()
        .map(|h| {
            json!({"height": h.height, "txid": hex::encode(h.txid), "index": h.index,
                   "n": h.n, "amount": h.value.to_string()})
        })
        .collect();
    json!({
        "channels": r.channels,
        "blocks": r.blocks,
        "found": found,
        "height": r.sync.map(|s| s.height),
        "rescanned": r.sync.is_some_and(|s| s.rescanned),
    })
}

fn pinned_proxy(
    url: &str,
    explicit: Option<&str>,
    detect: impl FnOnce() -> Option<String>,
) -> Option<String> {
    explicit.map(str::to_owned).or_else(|| {
        if kd_wallet::discovery::is_onion_url(url) {
            detect()
        } else {
            None
        }
    })
}

/// How the wallet reaches nodes: a pinned node, or public nodes ([`Discovery`]).
enum Conn {
    Pinned {
        url: String,
        proxy: Option<String>,
        keys: Arc<NodeKeyStore>,
    },
    Auto {
        d: Box<Discovery>,
        file: PathBuf,
    },
}

impl Conn {
    fn new(cli: &Cli, default_url: String, keys: &Arc<NodeKeyStore>) -> Result<Self, WalletError> {
        let auto = match cli.node.as_deref() {
            Some("auto") => true,
            Some(_) => false,
            None => cli.network != "devnet",
        };
        if !auto {
            let url = cli.node.clone().unwrap_or(default_url);
            let proxy = pinned_proxy(&url, cli.proxy.as_deref(), || {
                let selected = kd_wallet::discovery::detect_tor();
                if let Some(proxy) = &selected {
                    eprintln!("note: using the local Tor at {proxy} for the pinned onion node");
                }
                selected
            });
            return Ok(Self::Pinned {
                url,
                proxy,
                keys: Arc::clone(keys),
            });
        }
        let file = nodes_file(cli);
        let stored = std::fs::read_to_string(&file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(serde_json::Value::Null);
        let list = NodeList::from_json(&cli.network, &stored);
        let proxy = match &cli.proxy {
            Some(p) => Some(p.clone()),
            None => {
                let t = kd_wallet::discovery::detect_tor();
                match &t {
                    Some(p) => eprintln!("note: using the local Tor at {p} for public nodes"),
                    None => eprintln!(
                        "note: no local Tor found (127.0.0.1:9050, 9150): onion nodes are \
                         unusable without --proxy"
                    ),
                }
                t
            }
        };
        let connect = kd_wallet::discovery::rpc_connector_with(Arc::clone(keys));
        let mut d = Discovery::new(list, proxy, connect);
        d.set_keys(Arc::clone(keys));
        Ok(Self::Auto {
            d: Box::new(d),
            file,
        })
    }

    /// The node connection a wallet is opened with.
    fn client(&mut self) -> Result<Box<dyn NodeClient + Send>, WalletError> {
        match self {
            Self::Pinned { url, proxy, keys } => {
                let c: Box<dyn NodeClient + Send> = Box::new(RpcNode::connect_with(
                    url,
                    proxy.as_deref(),
                    Arc::clone(keys),
                    false,
                )?);
                Ok(c)
            }
            Self::Auto { d, file } => {
                let r = d.choose();
                save(d, file);
                let (url, c) = r?;
                eprintln!("note: using the public node {url}");
                Ok(c)
            }
        }
    }

    /// Sync (with public nodes: fallback and the tip cross-check when due).
    fn sync(&mut self, w: &mut Wallet) -> Result<SyncReport, WalletError> {
        match self {
            Self::Pinned { .. } => w.sync(),
            Self::Auto { d, file } => {
                let r = d.sync(w);
                save(d, file);
                let out = r?;
                if let Some(c) = &out.check {
                    eprintln!("note: node {}: {}", out.node, c.summary());
                    for warning in c.warnings() {
                        eprintln!("WARNING: {warning}");
                    }
                }
                Ok(out.report)
            }
        }
    }
}

/// Store the public-node list when it changed (best effort), next to the remembered keys in
/// the same file; print warnings about entries whose key did not match.
fn save(d: &mut Discovery, file: &std::path::Path) {
    for w in d.take_key_warnings() {
        eprintln!("WARNING: {w}");
    }
    if d.take_changed() {
        let list = d.list().to_json();
        let _ = update_json_file(file, |root| {
            if let (Some(m), Some(l)) = (root.as_object_mut(), list.as_object()) {
                for (k, v) in l {
                    m.insert(k.clone(), v.clone());
                }
            }
        });
    }
}

/// Exit code of a refused node key (07 §7.11): a changed key or a key that is not the URL's.
const EXIT_NODE_KEY: u8 = 3;

/// The wallet file of `--wallet`, else `wallet.db` in the network's default data directory
/// (created owner-only if missing).
fn wallet_path(cli: &Cli) -> Result<PathBuf, WalletError> {
    if let Some(p) = &cli.wallet_arg {
        return Ok(p.clone());
    }
    let dir = kd_core::datadir::resolve(None, &cli.network).map_err(WalletError::Invalid)?;
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        b.mode(0o700);
    }
    b.create(&dir)
        .map_err(|e| WalletError::Invalid(format!("creating {}: {e}", dir.display())))?;
    Ok(dir.join(kd_core::datadir::DEFAULT_WALLET))
}

fn is_remote_key_failure(error: &WalletError) -> bool {
    matches!(error, WalletError::NodeKey(key) if !matches!(key.as_ref(), NodeKeyError::StoreUnavailable { .. }))
}

fn main() -> ExitCode {
    let mut cli = Cli::parse();
    // The mainnet before its launch (D189), before anything is created.
    if let Err(e) = kd_consensus::params::check_launched(&cli.network) {
        eprintln!("error: {e}");
        return ExitCode::FAILURE;
    }
    cli.wallet = match wallet_path(&cli) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if is_remote_key_failure(&e) => {
            eprintln!("{e}");
            ExitCode::from(EXIT_NODE_KEY)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_stop_receipt_accounts_for_current_and_every_suffix_item() {
        let current = [2; 32];
        let db_error = || WalletError::Db("fixture write failed".into());
        let recording_error = WalletError::SendRecordingFailed {
            txid: current,
            cause: Box::new(db_error()),
        };
        let unconfirmed_error = WalletError::SendUnconfirmed {
            txid: current,
            cause: Box::new(WalletError::Node("fixture connection lost".into())),
        };
        let prefix = json!({"txid": hex::encode([1; 32])});
        let stopped = json!({"txid": hex::encode(current)});
        for (error, accepted, attempted_unconfirmed, unattempted_pending) in [
            (
                recording_error,
                vec![prefix.clone(), stopped],
                vec![],
                vec![hex::encode([4; 32])],
            ),
            (
                unconfirmed_error,
                vec![prefix.clone()],
                vec![hex::encode(current)],
                vec![hex::encode([4; 32])],
            ),
            (
                db_error(),
                vec![prefix],
                vec![],
                vec![hex::encode(current), hex::encode([4; 32])],
            ),
        ] {
            let mut cleaned = Vec::new();
            let suffix = [[3; 32], [4; 32]];
            let receipt = batch_stop_receipt(&accepted, current, &error, suffix, |id| {
                cleaned.push(*id);
                if *id == [3; 32] {
                    Ok(())
                } else {
                    Err(db_error())
                }
            });
            assert_eq!(cleaned, suffix);
            assert_eq!(
                receipt,
                json!({
                    "accepted": accepted,
                    "attempted_unconfirmed": attempted_unconfirmed,
                    "abandoned": [hex::encode([3; 32])],
                    "unattempted_pending": unattempted_pending,
                })
            );
        }
    }

    #[test]
    fn batch_accepts_only_a_matching_acknowledgement() {
        let id = [1; 32];
        let recording_error = Err(WalletError::SendRecordingFailed {
            txid: id,
            cause: Box::new(WalletError::Db("fixture write failed".into())),
        });
        assert!(batch_acknowledged(&id, &Ok(id)));
        assert!(!batch_acknowledged(&id, &Ok([2; 32])));
        assert!(batch_acknowledged(&id, &recording_error));
        assert!(!batch_acknowledged(&[2; 32], &recording_error));
    }

    #[test]
    fn local_key_store_failure_has_no_fingerprint_mismatch_status() {
        use kd_wallet::nodekeys::Fingerprint;

        let store = WalletError::NodeKey(Box::new(NodeKeyError::StoreUnavailable {
            endpoint: "fixture.example:42".into(),
            detail: "local lock unavailable".into(),
        }));
        let mismatch = WalletError::NodeKey(Box::new(NodeKeyError::UrlMismatch {
            endpoint: "fixture.example:42".into(),
            expected: Fingerprint::of_spki(b"expected fixture bytes"),
            presented: Fingerprint::of_spki(b"presented fixture bytes"),
        }));
        assert!(!is_remote_key_failure(&store));
        assert!(is_remote_key_failure(&mismatch));
    }

    #[test]
    fn pinned_onion_checks_tor_only_without_an_explicit_proxy() {
        let onion = format!("https://{}.onion:42", "a".repeat(56));
        assert_eq!(
            pinned_proxy(&onion, None, || Some("socks5://127.0.0.1:9050".into())),
            Some("socks5://127.0.0.1:9050".into())
        );
        assert_eq!(
            pinned_proxy(&onion, Some("socks5://127.0.0.1:9150"), || panic!(
                "explicit proxy wins"
            )),
            Some("socks5://127.0.0.1:9150".into())
        );
        assert_eq!(
            pinned_proxy("https://example.test:42", None, || panic!(
                "clearnet must not probe"
            )),
            None
        );
        assert_eq!(pinned_proxy(&onion, None, || None), None);
    }

    /// The command line is well formed, and `deep-scan` takes exactly one channel (D190).
    #[test]
    fn deep_scan_takes_exactly_one_channel() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["kd-wallet-cli", "--wallet", "w.kdw"]
                    .iter()
                    .chain(args)
                    .copied(),
            )
            .map(|c| c.cmd)
        };
        assert!(matches!(
            parse(&["deep-scan", "--deposit", "3"]),
            Ok(Cmd::DeepScan {
                deposit: Some(3),
                self_channel: false,
                sub: None
            })
        ));
        assert!(matches!(
            parse(&["deep-scan", "--self-channel"]),
            Ok(Cmd::DeepScan {
                self_channel: true,
                ..
            })
        ));
        assert!(matches!(
            parse(&["deep-scan", "--sub", "1"]),
            Ok(Cmd::DeepScan { sub: Some(1), .. })
        ));
        assert!(parse(&["deep-scan"]).is_err());
        assert!(parse(&["deep-scan", "--deposit", "1", "--self-channel"]).is_err());
    }
}
