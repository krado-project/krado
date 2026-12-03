# krado-lite: UX review (2026-11-15)

The owner's verdict on the first version: the interface is overwhelming, the eye does not know
where to look. The target user is not technical and wants to receive, send and maybe mine.
Reference: Monero GUI (a left navigation, the balance always in sight, one main action per
screen, the technical tools in an advanced part).

Every screen was rendered headless (the egui output rasterised to images by a small harness
outside the repository, against an in-process devnet node with the mock prover) before and
after the redesign. This file lists what was wrong per screen and what was done.

## Across all screens

| problem | fix |
|---|---|
| Seven equal tabs in a top bar (`history send receive coins mining advanced settings`), the active one marked only by `> `; nothing says what is primary. | A left sidebar: Overview, Send, Receive, History, Mining; Advanced and Settings at the bottom. The balance (total, and what is available when it differs) sits above the pages on every screen. Coins moved into Advanced. |
| `# section` headers, `> tab` markers, `[direct]` brackets and a colour per value: decoration that carries no meaning. | The website's terminal skin is kept (black ground, monospace, thin rules, owner decision), with plain section titles and colour only for meaning: green money in / OK, amber attention, red errors, the accent for the main action and the active page. |
| Several "primary" (filled) buttons on one page, small lower-case buttons (`send`, `ok`, `max`). | One filled button per screen (Send → *Review payment*, Receive → *Copy address*, Mining → *Start mining*, …), sentence-case labels, a minimum size for the main button. |
| Long paragraphs of protocol detail above every page (mining: 6 lines before the first control). | One plain sentence under the title; the details moved next to the setting they explain or into closed *details* sections. |
| Jargon in labels: `tier`, `x1`, `2x2`, `8x2`, `inputs`, `first contact`, `immature`, `locked`, `PPLNS window`, `side chain`, `kradod rpc`, `status api`, `nullifier`-level facts. | Plain words in the main view ("Network fee", "Fee level", "Maturing 12/70", "Coins spent", "Your shares"); the exact technical values stay available in *Fee options and details*, *Technical details*, *Node details*. |
| Amounts with all 12 decimals and faint padding zeros in tables, often without the unit. | Every amount with `XKD` and its full precision (as Monero GUI; owner decision): every significant decimal, trailing zeros trimmed to at least two, never cut or rounded; right-aligned in tables, the column as wide as the longest amount. |
| The status bar packs height, route, node URL, key state, cross-check, peers and the last sync into one line. | One compact line: a coloured dot with *Synced · block N* / *Syncing N of M (x%)* / *Not connected* / *Connecting…*, a *Tor* / *Direct* chip, *updated n s ago*, what is running, the last notice. The node URL, key, peers and cross-check are in the tooltip and under Settings → Connection; warnings that matter (nodes disagree, a new node key, a blocked key) stay visible. |
| Errors in lower case that do not say what to do (`wrong wallet password`); a node that does not answer showed only as red text in the status bar. | Error notes with a red rule that start with a capital and add the next step where the app knows it (check the password, choose a Tor option, Settings › Connection, …). A node that does not answer puts a red note above every page with *Connection settings*, and the status bar says *Not connected* with the same link. |

## Start (open / create / restore / view-only)

- Before: the wallet form and the full network/node/Tor form side by side, 15+ controls at
  once; the mode switch looked like plain text; "seed passphrase" and "birthday month" shown to
  everyone creating a wallet.
- After: one centred column. A segmented switch (Open, Create new, Restore from seed,
  View-only), a card with only what that mode needs (file, password, repeat), one button
  (*Open wallet*, *Create wallet*, …). Seed passphrase and birthday month under *Advanced
  options*. Network and connection in one closed section whose title summarises the current
  choice ("devnet, node 127.0.0.1, direct"). Wallets in the folder of the path field are links
  under it. The file picker uses the same style (*Home*, *Wallets folder*, *Folder* path field).

## New seed

- Before: correct but plain; the warning was part of a long paragraph.
- After: the words in a numbered card (monospace), the warning as an amber note, the
  checkbox and *Continue*.

## Overview (new; was the balance tiles of History)

- Before: five equal tiles (spendable, confirming, immature, locked, total) with 12-decimal
  numbers, the total in the accent colour at the far right.
- After: one balance card: the total in large type, "X XKD available to send now", and only
  the non-zero parts that are on their way with the reason ("arriving (spendable after 10
  confirmations)", "in mining rewards (spendable after 70 confirmations)", "in your
  unconfirmed payments"). *Send* (filled) and *Receive*; for an empty wallet *Receive* is the
  filled one. Below, the six latest entries; a click opens the entry in History.

## History

- Before: `date (utc) height conf kind amount description`, `1/70`, `mined`, 12 decimals.
- After: Date (local time), Type (Received, Sent, Mining reward, Pool payouts, To yourself),
  Details, Status (Confirmed, Confirming 3/10, Maturing 12/70, Pending, Not sent), Amount
  (`+34.827911244289 XKD`). The block height moved into the details; narrow windows drop the Details
  column. An empty history says what to do
  and offers *Receive XKD*. The details window: the type and the amount in large type, the
  status in words, date, fee, the recipient (copy), the note; transaction and block ids under
  *Technical details*, the payment proof under *Payment proof*.

## Send

- Before: two columns, a "fee quote" box with six technical rows (tier, `auto → 0 (x1)`,
  `1 (2x2, 1 input)`, first contact, max sendable), the fee tier combo box always visible,
  a small `send` button.
- After: one column: *Pay to* (with the recognised kind and the address book), *Amount* with
  *Max* and "Available: …", a card with *Network fee* and *Total* (or what is missing / the
  error in plain words), the split warning when the payment needs several transactions, one
  button *Review payment*. Fee level, transactions, coins spent, first payment and the most you
  can send are under *Fee options and details*, with the privacy warning of a fixed level.
- Confirm: *To*, *Amount*, *Network fee*, *Total* (large), the change and the number of
  transactions in one sentence, the linkability warning for split payments, the per-transaction
  table (amount, change, fee, coins, first payment) under a closed section; *Send* / *Send N
  transactions* and *Cancel*; while broadcasting "Sending 2 of 3…" and *Stop*.
- Result: one line (sent, partly sent, cancelled, failed) with *OK*; the transaction ids under
  a closed section.

## Receive

- Before: a table with an index column, the full 1500-character address in a scroll box,
  `copy address` and `show qr` side by side, the label editor always visible.
- After: a card with the address's name, its short form, *Copy address* (filled) and *Show QR
  code*; the full address under *Show the full address*, renaming under *Rename*. The address
  list on the right with names ("Main address", labels) and what each received; *New address*
  with an optional label below it.

## Mining

- Before: a six-line paragraph, then the mining key, then `mine`, then pool status with
  tiles, then eight settings fields, all open.
- After: one card: the state with a coloured dot ("Not mining", "Preparing: your node is
  syncing over Tor (block 812 of 2400, 5 peers)…", "Mining (P2Pool)", "Stopped: …"), the hash
  rate and shares while mining, the mode as a segmented choice (P2Pool (recommended) / Pool or
  my own node (Stratum)) with two sentences about it, the endpoint field in Stratum mode, *Start
  mining* / *Stop mining* + *Pause*. Errors as a red note with the next step; while the miner waits for its endpoint, the reason
  in small type under the state. Below, closed
  sections: *What is running* (node, pool node, miner, logs of children that ended; open while
  mining), *Pool status* (open when a pool node answers), *Mining settings* (threads, memory,
  the P2Pool addresses), *Mining key*.

## Advanced (new home of Coins)

- A segmented switch: Coins, Deposit addresses, Payment proofs, Viewing keys, Address book; one
  part at a time instead of four long sections on one page.
- Coins: check boxes instead of `[x]`, states in words ("Spendable", "Maturing 3/70", "Being
  spent", "Frozen"), *Pay from these*, *Freeze*, *Unfreeze*; *Merge small coins* with its one
  button.
- Payment proofs: the payment chosen by date, amount and recipient (not by a txid prefix).

## Settings

- Before: the node paragraph, the node form, a 9-row node status table, wallet facts, seed,
  password and about all open.
- After: *Connection* (public nodes / my own node as a segmented choice, "Connect through Tor"
  with plain options, *Apply*, *Sync now*; the node status under *Node details*), *Wallet*
  (facts, *Rescan from the birthday*, *Close wallet*), *Security* (seed words and password
  change, each under a closed section), *About*.

## Node key dialog

- Kept as it is (it is already a single decision with three choices); restyled, with the
  title in red and plain labels ("Remembered key", "Key it shows now").

## Not changed

- The controller and worker logic, the send and consolidation flows and the mining start
  rules (other work changes them; only their presentation changed here).
- Texts of the library's errors (shown as they come, with a capital letter).
