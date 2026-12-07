# Wallet scanning: parallel first-contact trial decapsulation

Date: 2026-12-05. Code: `crates/kd-wallet/src/scan.rs`
(`prefetch_first_contacts`, `trial`), benchmark `crates/kd-wallet/src/scan/bench.rs`.

## What is measured

The only expensive scan step is first contact (07 §7.1): every output with a KEM ciphertext
whose tag the wallet does not know is trial-decapsulated with **every** watched subaddress key
(`S ≥ SUBADDRESS_GAP = 50`). `WalletConfig::scan_threads` (CLI / RPC `--scan-threads`,
default: available parallelism capped at 16, `1` = the sequential loop) runs these trials on a
rayon pool: per block, all candidate outputs × all keys in parallel, then the unchanged
sequential pass consumes the results (lowest-index hit, same errors, same writes).

The benchmark drives the block transaction step (`Wallet::scan_txs`: tag lookups, prefetch,
trials, journaled writes) over `B` blocks of `T = 64` first-contact outputs each, none
addressed to the wallet (the common case: every key is tried), with `S` watched subaddresses.

```text
bash -c 'cd scan && KD_SCAN_BENCH="40,64,50,1;40,64,50,4;40,64,50,8;40,64,50,16;4,64,1000,1;8,64,1000,4;8,64,1000,8;16,64,1000,16" \
  CARGO_TARGET_DIR=../scan-target cargo test -j 8 --release -p kd-wallet --lib scan::bench -- --ignored --nocapture'
```

## Results (build box, 32 hardware threads, **shared and loaded**)

Load average during the runs: 52–62 on 32 threads (other jobs on the box). Under that load
`kem_bench` gives 10 129 decapsulations/s on one thread (16 488 /s on a quiet box), so every
number below is pessimistic and the scaling flattens where the box runs out of free cores.

| S | threads | outputs/s (run 1) | outputs/s (run 2) | decaps/s (run 2) |
|---:|---:|---:|---:|---:|
| 50 | 1 | 171 | 194 | 9 700 |
| 50 | 4 | 633 | 392 | 19 600 |
| 50 | 8 | 879 | 599 | 30 000 |
| 50 | 16 | 644 | 613 | 30 700 |
| 1 000 | 1 | 7 | 6 | 6 500 |
| 1 000 | 4 | 25 | 29 | 29 000 |
| 1 000 | 8 | 38 | 39 | 39 000 |
| 1 000 | 16 | 65 | 78 | 78 000 |

Run 1: 20 blocks (S = 50) / 4 blocks (S = 1 000); run 2: 40 / 4–16 blocks. One thread is the
decapsulation rate itself (the rest of the scan path is negligible); with S = 1 000 each output
offers 1 000 independent trials and the speedup is near the free core count (12× at 16 threads
in run 2); with S = 50 it is bounded here by the load on the box.

## Projection: 30 000 first-contact outputs per day

One year = 10.95 M first-contact outputs (the change output of other wallets' transactions
carries no ciphertext and costs one tag lookup).

| S | threads | rate used | one day of chain | one year of chain |
|---:|---:|---:|---:|---:|
| 50 | 1 | 330 /s (quiet box: 16 488 / 50) | 91 s | 9.2 h |
| 50 | 1 | 194 /s (measured, loaded) | 155 s | 15.7 h |
| 50 | 8 | 599 /s (measured, loaded) | 50 s | 5.1 h |
| 50 | 16 | 613–644 /s (measured, loaded) | 48 s | 4.9 h |
| 50 | 16 | ≈ 4 000 /s (quiet box, 0.75 × linear, estimate) | 7.5 s | 45 min |
| 1 000 | 1 | 6 /s (measured, loaded) | 83 min | 21 days |
| 1 000 | 16 | 78 /s (measured, loaded) | 6.4 min | 39 h |

The cost stays linear in `S` and in the number of first contacts; threads divide it.

## Not done (would change what is detected or the formats)

- Skipping keys of subaddresses that "cannot have received yet": every watched subaddress can
  receive at any height once its address is handed out (addresses are derived, not
  registered), so no key can be skipped without missing payments.
- Ordering keys by recent hits: a non-addressed output (almost all of them) must be tried with
  every key anyway, so ordering only shortens the rare hits; the lowest-index rule then needs
  the remaining lower keys too. No gain.
- Early rejection inside X-Wing (e.g. checking the X25519 part first) is impossible: the
  combiner gives no per-component validity signal, ML-KEM decapsulation is implicit-rejection.
