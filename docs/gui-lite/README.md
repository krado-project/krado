# krado-lite: desktop light wallet (egui)

`krado-lite` (crate `kd-wallet-gui` in the separate krado-lite repository, a Cargo workspace with its
own `Cargo.lock`) is a desktop wallet written in Rust with
[egui/eframe](https://github.com/emilk/egui). It uses the wallet library `kd-wallet` directly
and is krado's only graphical wallet (the earlier Qt GUI was removed, spec D175).

It is a **light wallet**: it talks to a node over JSON-RPC (a local one, a remote one, or one
behind Tor), keeps its keys on this computer, checks every header's RandomX proof of work and
every block's roots itself (spec 07 §7.1), and proves its transactions locally.

Pre-release software, not audited.

## Build

On Linux (Debian 13 / Ubuntu 24.04 or newer), with the Rust toolchain of the project:

```sh
cd /path/to/krado-lite
cargo build --locked --release              # target/release/krado-lite
```

No system development packages are needed: the window system libraries are loaded at run
time. At run time it needs an OpenGL 2+ (or GLES 2+) driver through GLX or EGL, and the usual
desktop libraries (on Debian: `libgl1` or `libegl1`, `libx11-6`, `libxcursor1`, `libxrandr2`,
`libxi6`, `libxkbcommon0`, or `libwayland-client0` + `libxkbcommon0` on Wayland). Any desktop
installation has them. Software rendering (Mesa llvmpipe) works.

## Run

```sh
krado-lite                       # the testnet until the mainnet launches (D189)
krado-lite --testnet
krado-lite --devnet --genesis-time 1794618289 --initial-difficulty 130000 \
    --node 'https://<onion>.onion:38481#kdn1…' --tor # the public devnet (URL from the website)
```

| option | |
|---|---|
| `--devnet`, `--testnet` | network (default: the mainnet once it has launched, as Monero GUI; the testnet until then, D189) |
| `--genesis-time T`, `--genesis-btc-hash H`, `--initial-difficulty N` | private devnet parameters, as `kradod` (devnet only; refused for other networks) |
| `--node URL` | node RPC URL: `https://host:port#kdn1…` for a remote node (the fingerprint pins its key), `http://127.0.0.1:port` for a node on this computer (default: the last one used, else the local node of the network) |
| `--tor` | all node traffic through the Tor daemon (`socks5h://127.0.0.1:9050`) |
| `--proxy URL` | all node traffic through a SOCKS5 proxy (`127.0.0.1:9150` for Tor Browser, …) |
| `--wallet FILE` | wallet file to prefill (default `~/krado/wallets/<network>.wallet`, on Windows `%USERPROFILE%\krado\wallets\<network>.wallet`) |
| `--no-verify-pow` | do not check the headers' proof of work (saves ≈ 256 MiB; trusts the node) |

The node URL, the proxy and the last wallet file are remembered per network in
`~/.config/krado-lite/settings.json` (`$XDG_CONFIG_HOME` if set; on Windows
`%APPDATA%\krado-lite\settings.json`; nothing secret). Wallet files are the library's encrypted
files (Argon2id + XChaCha20-Poly1305, spec 07 §7.6), the same format as the CLI and the RPC
wallet; the address book is the wallet attribute `gui.addressbook`.

## Node keys (post-quantum TLS)

A remote node is reached over TLS 1.3 with `X25519MLKEM768` and authenticated by its ML-DSA-65
key (spec 06 §6.11, 07 §7.11). The fingerprint in the URL (`#kdn1…`, 62 characters) pins the key;
without one the first key seen is remembered (a notice shows it: compare it with the operator's).
The status bar's tooltip and Settings → Connection → *Node details* show the key state: "key verified (from URL)", "key known
since <date>", "new key (first use) — kdn1…" (also "New node key" in amber in the status bar)
or "advertised key" (public nodes). If the key of the node in use changes, a red dialog **The
node's key changed: connection blocked** shows both
fingerprints; nothing is sent to the node, and the wallet does not reconnect by itself. Choose
**Disconnect**, **Use public nodes instead**, or **Trust the new key…** (only after ticking "The operator
confirmed this fingerprint"). A public node whose key does not match its advertised fingerprint
is skipped with a warning. The remembered keys live in `settings.json` next to the node list,
under `<network>.node_keys`.

## Tor and proxies

Settings → Connection (and *Network and connection* on the start screen) has **Connect
through Tor**: directly, the Tor service on this computer (`127.0.0.1:9050`), Tor Browser
(`127.0.0.1:9150`) or another SOCKS5 proxy.

- With a proxy, **every** request to the node goes through it, and the node's host name is
  sent to the proxy (SOCKS5 `CONNECT` by name, `socks5h` semantics): `.onion` nodes work and the
  node's name is never looked up on this computer.
- There is **no fallback**: if the proxy is down, the wallet stops syncing and says so
  ("cannot reach the proxy 127.0.0.1:9050 (is Tor running?)"); a proxy setting that cannot be
  used disconnects the wallet instead of reverting to a direct connection. Only choosing
  "direct" connects directly.
- A `.onion` node is refused without a proxy.
- The status bar shows the route as a chip: *Tor* / *Tor · onion* / *Proxy* in green,
  *Direct* in amber, *Proxy unusable* in red.

## Features

The window: a sidebar (the balance; Overview, Send, Receive, History, Mining; Advanced and
Settings at the bottom), a one-line status bar, the page. Technical details are in closed
sections (*details*) on each page. `docs/gui-lite/ux-review.md` explains the layout.

| | |
|---|---|
| start | open a wallet file (the wallets of the path's folder as links; *Browse…* opens a built-in file picker, also to choose where a new wallet is saved), create (24 words shown once, mandatory "I wrote it down"), restore from 24 words (the birthday is inside the words), import a view-only wallet from a `kdx…` / `kdv…` key; seed passphrase and birthday month under *Advanced options*; network, node and Tor under *Network and connection* |
| overview | the total balance, what can be sent now, the parts on their way with the reason (arriving: < 10 confirmations; mining rewards: < 70 confirmations; in own unconfirmed payments); *Send* and *Receive*; the six latest history entries (a click opens it in History) |
| history | one row per transaction: local date, type (Received, Sent, Mining reward, Pool payout(s), To yourself), details (contact or address, label, note), status (Confirmed, Confirming n/10, Maturing n/70, Pending, Not sent), amount with `XKD`; the rows scroll under the fixed head; P2Pool payouts as one row per local day (a click expands the day's payouts); a click on a row opens its details: status, date, fee, recipient, note editor; ids under *Technical details*, the payment proof under *Payment proof* |
| send | address (or from the address book), amount with *Max* (sends everything spendable while the amount is not edited, as Monero's `sweep_all`; D182) and the available balance, a fee card (network fee, total; the split warning with the number of transactions); *Review payment*; *Fee options and details*: fee level (automatic by default; fixed levels 0–3 with a privacy warning), fee level used, number of transactions and coins spent, first payment to the address, most you can send. Payments that need more than 8 coins are split into as many transactions as needed (D131, D182) — the confirmation shows what the signer shows (07 §7.14: amount, network fee, total, change back to the wallet, the number of transactions; every transaction's amount, change, fee and fee level under a closed section) and warns that they are linkable by timing; broadcast one after the other with progress, stoppable between transactions (the rest are abandoned) |
| receive | the chosen address: name, short form, *Copy address*, *Show QR code* (upper-case bech32m, alphanumeric mode), the full address and renaming on demand; the list of addresses with labels and received amounts; *New address* with an optional label |
| mining | on / off with the mode (P2Pool or Stratum) and the state; details below (what runs, pool status, settings, mining key) — see *Mining* |
| advanced | *Coins*: every coin (the rows scroll on their own; a click selects) with its state (Spendable, Confirming n/10, Maturing n/70, Being spent, Spent, Frozen), coin control (*Pay from these*), *Freeze* / *Unfreeze*, *Merge small coins* (consolidation, D131, D182: at most N transactions, default 4, or *Everything*; optionally only coins below an amount, as `sweep_below`) with confirmation; *Deposit addresses* (with the one-payer warning); *Payment proofs* (create for a sent payment, check one); *Viewing keys* (after the password) and writing a view-only wallet file; *Address book* |
| settings | *Connection*: public nodes or own node, Tor, *Apply*, *Sync now*, *Node details* (key, peers, relays for own transactions, proof lag, history replay, cross-check); *Wallet*: facts, rescan, close; *Security*: seed (after the password), password change; *About* |
| always | the balance in the sidebar; the status bar (sync state with progress and *Cancel*, route, last update, what runs, the last notice; connection details in its tooltip); periodic sync every 10 s; notes above the page for a node without relay peers, for unverified node state, and for unfinished (built, never broadcast) transactions with *Send again* / *Abandon* |

Long operations (opening — Argon2id —, sync, building and proving, broadcasting, password
checks) run on a worker thread that owns the wallet; the window never blocks. A user action
preempts a running periodic sync, which resumes afterwards. Sync and the sync before building
are cancellable; proving is not (≈ 1 s).

Amounts are integers in atomic units (1 XKD = 10^12) everywhere; `amount.rs` parses and
formats them without floating point.

## Mining

The *Mining* page (spec 06 §6.12, 07 §7.12; `docs/testnet.md` §6.5 and §8.1). One card with the
state, the hash rate and shares, the mode and **Start mining** / **Stop mining** + **Pause**;
below it closed sections *What is running*, *Pool status*, *Mining settings*, *Mining key*. Two
modes (owner decision 2026-11-14), chosen in the card before starting (*P2Pool (recommended)* /
*Pool or my own node (Stratum)*):

- **P2Pool mode** (default). **Start mining** makes krado-lite start, in this order:
  1. its own full node `kradod` (next to `krado-lite`; data in kradod's default data directory
     `~/.krado/<network>`, on Windows `%LOCALAPPDATA%\krado\<network>` (spec 07 §7.15, D180;
     earlier releases used `node-<network>` next to the wallet file, which is not moved: the
     log names it), log `kradod.log` there; RPC on the *kradod rpc* address, by default the
     network's local port), **always** with `--tor-only --tor-proxy <proxy>` (spec 06 §6.1,
     D174): every peer connection goes through Tor (onion peers, clearnet peers through Tor
     exits), there is no clearnet listener, and own transactions go only over Tor, so the node
     never reveals the user's IP address. The proxy is the one of the mining settings, else the
     wallet's; **without a Tor proxy P2Pool mode does not start** and says why. A node that
     already answers at the RPC address (the user's own) is used instead, but only if its
     genesis block is the wallet's network's (`get_blocks` from height 0); a node of another
     network or chain, or another program on that port, is refused with the address (spec
     07 §7.12, open item W1). Extra *node peers*
     are reached through Tor as well. A pool node needs its own full node; a remote or public
     node cannot be used.
  2. once the node is **synchronized** — its `get_info` reports `synchronized` and its height
     has reached `target_height` (D176; as the Monero GUI, "Your daemon must be synchronized
     before you can start mining"): krado-lite's **own** `krado-p2pool` with the wallet's
     mining key (always: it never mines on a pool node it did not start; if another program
     holds the *stratum* or *status* address, mining does not start and the page says which
     address to free or change),
     `--pd-policy window`, Stratum on krado-p2pool's default bind (port 3333 on all
     interfaces, as the Monero GUI starts P2Pool without a Stratum option, so that other
     miners of the LAN can mine on it; another *stratum* port binds that loopback address),
     the status API on the *status* address, the same Tor proxy (its overlay is Tor-only on mainnet and testnet,
     D170; on a devnet the proxy is used too), the *pool peers*, data and log in
     `p2pool-<wallet name>/` next to the wallet file;
  3. the **miner in the krado-lite process** over the exact pool child's private pipes (D329).
     It waits for the child to report successful binding and never dials the LAN Stratum port.
     If node synchronization is lost, hashing and submitting pause without replacing that stream.

  The page shows the phase (the node syncs over Tor with its height, of the best height its
  peers announce; starting; mining; stopping), each child with its pid and log, and a child that ended
  by itself with the end of its log. A child that ends by itself is restarted after 2 s, 10 s,
  30 s; a fourth end within 10 minutes stops everything with the reason. **Stop mining** (and closing
  the wallet, and quitting krado-lite in any way) stops the miner, then the pool node, then the
  node: each child stops when its standard input closes (`--stratum-stdio` for the managed pool,
  `--stop-on-stdin-close` for `kradod`) and is killed if it has not ended 10 s later. Once the node is synced the page offers **Use my
  node for this wallet**: the wallet then uses that node (directly: a node on this computer is
  never reached through a proxy; the node itself stays Tor-only) and the mining settings keep
  the Tor proxy for the node and pool node. Nothing switches by itself.
- **Stratum mode.** Nothing is started. The miner connects to the *stratum endpoint* the user
  gives (`host:port`): their own `kd-stratum` next to their own node for solo mining
  (`kd-stratum --miner-pd …`), or another pool, on this computer or another one. A
  `<name>.onion:<port>` endpoint is reached through the wallet's Tor proxy and refused without
  one (as onion node URLs are); other hosts directly.
- **The miner** (both modes): a Stratum client (the `rx/xkd` dialect of krado-p2pool and
  kd-stratum) with RandomX v2 from `kd-pow`; *threads* (default half the logical cores) at a
  lowered priority (Linux: each hashing thread reniced to 10; Windows: the process "below
  normal" while mining); RandomX *auto* (fast mode with the 2 GiB dataset when at least 3 GiB
  are free, else light mode), *fast* or *light*. The page shows the mode in use, the hash rate
  (30 s), accepted and rejected shares, the last error, and **pause** / **resume**.
- **Mining key** — the wallet's `kdm1…` / `kdmt1…` key with *Copy key* and *Show QR code*: a pool
  node derives fresh payout destinations of this wallet from it and nothing else (it cannot
  spend or see other payments). P2Pool mode passes it to the pool node it starts; a pool node
  the user runs needs `krado-p2pool --mining-key kdm…`. Below it, how many mining destinations
  the wallet watches ahead of the last one paid (default 10 000).
- **Pool status** — polled every 5 s from a krado-p2pool status API (JSON-RPC `get_status`;
  in P2Pool mode the one it started, default `127.0.0.1:3334`; in Stratum mode an optional
  address, `.onion` through the wallet's proxy): "Pool node running" or "No pool node answers" with the
  reason, a warning if the pool runs on another network, whether the pool pays this wallet's
  key (krado-p2pool does not report its key: the page then says that the pool node must be
  started with this wallet's mining key, except for the pool node it started itself), tiles
  (the pool node's shares / all in the PPLNS window with the percentage of its weight, the
  expected payout of the next pool block and the miner total, the hash rate of its miners and
  the pool's, peers), then the last pool block, the share-chain height, pool blocks seen,
  shares and blocks found there, connected miners, the node's height and the index of the
  current payout destination. Fields an older pool node does not report show `-`.
- **Mining settings** (per network in `settings.json` under `<network>.p2pool`): mode (saved
  when chosen), memory (RandomX auto / fast / light), threads; P2Pool mode: *Node address*
  (kradod's RPC), *Node peers*, *Pool peers* (`<onion>.onion:<port>`), *Tor proxy* (empty: the
  wallet's), *Status address*, *Stratum address* (loopback addresses); Stratum mode: *Endpoint*
  (also in the card), optional *Status address*.
- When mining starts, or while a pool node answers, the wallet raises a lowered mining
  lookahead to the default 10 000 (`Wallet::set_mining_lookahead`), so that payouts are found.

**Antivirus.** krado-lite contains a CPU miner. Antivirus programs, Windows Defender in
particular, may flag `krado-lite.exe` (and `kradod.exe`, which has a built-in miner too) as a
coin miner ("potentially unwanted application") and quarantine it, even when it never mines.
The owner accepted this risk; restore the file from the quarantine or add an exception if you
trust the build (compare `SHA256SUMS`).

The history groups the pool payouts (coinbase outputs to `Dest::Mining` destinations) per local
calendar day; the day boundaries use the system's current UTC offset (read once at start from
`date +%z`, on Windows from PowerShell; UTC until then). Other rows, including the spend of a
payout, stay rows of their own.

## Look

The website's terminal style (`static/style.css` in the separate krado-site repository), dark only: black
ground, panels `#0c0d10` with 1px rules `#23252b`, nearly square corners, egui's bundled
monospace font (Hack) for all text; ink `#d6d2c4`, muted `#8a877d`; the periwinkle accent
`#9db0ff` only for the main button of a page, the active page, links and the 2px ring of the
keyboard-focused widget (Tab moves the focus); green, amber and red only for meaning (money in
and OK, attention, errors). Every amount carries `XKD` and its full precision, as in Monero
GUI: all significant decimals (up to 12), trailing zeros trimmed to at least two, never cut or
rounded (owner decisions 2026-11-15).

## Tests

```sh
cd /path/to/krado-lite
scripts/check.sh      # fmt, clippy -D warnings, tests
```

- unit tests: amounts, operation state machines (batch flow, quote invalidation), cancellation
  targeting, proxy settings and routes, settings file, contacts, QR, dates and local days, the
  grouping of pool payouts per day (day boundaries and UTC offsets, mixed rows, immature
  payouts, a spent payout), the pool's command line and its refusals, status answers, the
  status poll (a local status API, an unreachable one, an onion one without a proxy), HTTP
  answers, endpoints and their routes (`.onion` only through the proxy), log tails, children
  that stop when their input closes; the rig's plan (start order, restart limits of crashed
  children, the clean stop in reverse order), the sync judgement, the node's Tor-only command
  line, no start without Tor; the miner against a scripted Stratum server with a mock hash
  (jobs, nonces, submits, accepted and rejected shares, a new seed, pause, reconnect, stop);
- `tests/solo.rs`: solo mining in process: a devnet node with real RandomX (every hash a block),
  `kd-stratum`'s bridge (as the user runs it) paying the wallet's mining destination, the
  in-process miner connecting by host and port in light mode finds a block, and the wallet
  finds the reward as a mining payout;
- `tests/e2e.rs`: the app logic (the `Controller` the pages drive) against an in-process node
  behind the daemon's JSON-RPC with the mock prover: create a wallet file, seed, mining
  rewards, sync, balances and immature rows, labels, fee quote and `max`, send (build, confirm,
  broadcast), the mined outgoing row, recipient credited, note, payment proof, freeze and
  consolidation (self-transfer row), close and reopen with the password, pool payouts to the
  mining key grouped per day; and the proxy test:
  `.onion` refused without a proxy, everything through a local SOCKS5 test proxy by name, no
  sync and a clear error once the proxy is gone, an unusable proxy setting disconnects.

## Limits (first version)

- One wallet per window; no multi-account.
- No payment URIs, no offline signing, no hardware wallets.
- No file dialog (the path is typed or picked from `~/krado/wallets`).
- No accessibility tree (eframe's `accesskit` is off to keep the dependency set small).
