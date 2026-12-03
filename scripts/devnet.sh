#!/usr/bin/env bash
# Local 3-node devnet with two wallets, everything bound to 127.0.0.1.
#
#   scripts/devnet.sh start      # start node1 (mines to wallet A), node2 (mines to wallet B),
#                                # node3 (relay only) and kd-wallet-rpc for wallet B
#   scripts/devnet.sh status     # heights and tips of the nodes, running processes
#   scripts/devnet.sh cli a ARGS # run kd-wallet-cli on wallet A against node3 (e.g. `balance`,
#                                # `address`, `send <addr> <amount>`)
#   scripts/devnet.sh rpc N METHOD [JSON]   # JSON-RPC call to node N (1..3)
#   scripts/devnet.sh wrpc METHOD [JSON]    # authenticated call to wallet B's kd-wallet-rpc
#   scripts/devnet.sh stop       # stop every process started by `start` (pid files)
#
# Binaries come from $BIN_DIR (default: target/release; build them with
#   cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc --bins).
# Settings (environment): DEVNET_DIR (default ./devnet-data), BASE_PORT (default 38500; uses
# BASE_PORT..BASE_PORT+20), MINING_DELAY_MS (pause of each miner after its own block, default
# 0: the devnet's minimum difficulty, D118, already paces the light-mode miners at roughly
# 5-15 s per block and thread), MINING_THREADS (default 1), KD_WALLET_PASSWORD (default "devnet").
#
# The devnet uses the real STARK verifier and real RandomX (light mode). It is for local
# experiments only: wallet seeds are written to DEVNET_DIR/*.create.json.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN_DIR="${BIN_DIR:-$ROOT/target/release}"
DIR="${DEVNET_DIR:-$PWD/devnet-data}"
BASE="${BASE_PORT:-38500}"
DELAY="${MINING_DELAY_MS:-0}"
THREADS="${MINING_THREADS:-1}"
export KD_WALLET_PASSWORD="${KD_WALLET_PASSWORD:-devnet}"
PIDS="$DIR/pids"

p2p_port() { echo $((BASE + $1)); }        # node N: BASE+N
rpc_port() { echo $((BASE + 10 + $1)); }   # node N: BASE+10+N
WRPC_PORT=$((BASE + 20))

die() { echo "devnet.sh: $*" >&2; exit 1; }

need_bins() {
    for b in kradod kd-wallet-cli kd-wallet-rpc; do
        [[ -x "$BIN_DIR/$b" ]] || die "$BIN_DIR/$b missing (build with: cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc --bins)"
    done
}

# True if the pid file names a live process running binary $2.
alive() {
    local f="$PIDS/$1.pid" pid
    [[ -f "$f" ]] || return 1
    pid="$(cat "$f")"
    [[ -r "/proc/$pid/cmdline" ]] && tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q -- "$2"
}

wallet_cli() { # wallet node args...
    local w="$1" n="$2"; shift 2
    "$BIN_DIR/kd-wallet-cli" --devnet --wallet "$DIR/$w.wallet" \
        --node "http://127.0.0.1:$(rpc_port "$n")" "$@"
}

json_field() { # key  (reads JSON from stdin)
    python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

start_node() { # N [miner_pd]
    local n="$1" pd="${2:-}" args=()
    alive "node$n" kradod && { echo "node$n already running"; return; }
    mkdir -p "$DIR/node$n"
    args=(--devnet --datadir "$DIR/node$n"
          --p2p-bind "127.0.0.1:$(p2p_port "$n")" --rpc-bind "127.0.0.1:$(rpc_port "$n")")
    for ((k = 1; k < n; k++)); do args+=(--peer "127.0.0.1:$(p2p_port "$k")"); done
    if [[ -n "$pd" ]]; then
        args+=(--mine --mining-light --miner-pd "$pd" --mining-threads "$THREADS"
               --mining-delay-ms "$DELAY")
    fi
    nohup "$BIN_DIR/kradod" "${args[@]}" > "$DIR/node$n.log" 2>&1 &
    echo $! > "$PIDS/node$n.pid"
    echo "node$n: pid $!, p2p 127.0.0.1:$(p2p_port "$n"), rpc http://127.0.0.1:$(rpc_port "$n")${pd:+, mining}"
}

cmd_start() {
    need_bins
    mkdir -p "$DIR" "$PIDS"
    chmod 700 "$DIR"
    for w in a b; do
        if [[ ! -f "$DIR/$w.wallet" ]]; then
            (umask 077; wallet_cli "$w" 3 create --birthday 0 > "$DIR/$w.create.json")
            echo "wallet $w: created (seed in $DIR/$w.create.json)"
        fi
    done
    local pd_a pd_b
    pd_a="$(wallet_cli a 3 miner-pd | json_field pd)"
    pd_b="$(wallet_cli b 3 miner-pd | json_field pd)"
    start_node 1 "$pd_a"
    start_node 2 "$pd_b"
    start_node 3
    # Wallet B behind kd-wallet-rpc (its bearer token is written next to the wallet file).
    if ! alive wallet-rpc kd-wallet-rpc; then
        for _ in $(seq 1 50); do
            curl -sf -o /dev/null -X POST -H 'content-type: application/json' \
                -d '{"jsonrpc":"2.0","id":1,"method":"get_info"}' \
                "http://127.0.0.1:$(rpc_port 2)" && break
            sleep 0.2
        done
        nohup "$BIN_DIR/kd-wallet-rpc" --devnet --wallet "$DIR/b.wallet" \
            --node "http://127.0.0.1:$(rpc_port 2)" --rpc-bind "127.0.0.1:$WRPC_PORT" \
            > "$DIR/wallet-rpc.log" 2>&1 &
        echo $! > "$PIDS/wallet-rpc.pid"
        echo "wallet-rpc (wallet b): pid $!, http://127.0.0.1:$WRPC_PORT (token: $DIR/b.wallet.rpc-token)"
    fi
    echo "logs and data: $DIR; stop with: $0 stop"
}

cmd_stop() {
    [[ -d "$PIDS" ]] || { echo "nothing to stop"; return; }
    local f name pid
    for f in "$PIDS"/*.pid; do
        [[ -e "$f" ]] || continue
        name="$(basename "$f" .pid)"
        pid="$(cat "$f")"
        local bin=kradod
        [[ "$name" == wallet-rpc ]] && bin=kd-wallet-rpc
        if alive "$name" "$bin"; then
            kill -TERM "$pid" 2>/dev/null || true
            for _ in $(seq 1 150); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
            if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid" 2>/dev/null || true; fi
            echo "$name (pid $pid) stopped"
        fi
        rm -f "$f"
    done
}

rpc_call() { # port method params|null [extra curl args...]
    local port="$1" method="$2" params="$3" body
    shift 3
    if [[ "$params" == null ]]; then
        body="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\"}"
    else
        body="{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\",\"params\":$params}"
    fi
    curl -sf -X POST -H 'content-type: application/json' "$@" -d "$body" "http://127.0.0.1:$port"
    echo
}

cmd_status() {
    local n
    for n in 1 2 3; do
        if alive "node$n" kradod; then
            echo "node$n: $(rpc_call "$(rpc_port "$n")" get_info null || echo 'rpc not ready')"
        else
            echo "node$n: not running"
        fi
    done
    if alive wallet-rpc kd-wallet-rpc; then echo "wallet-rpc: running"; else echo "wallet-rpc: not running"; fi
}

case "${1:-}" in
    start) cmd_start ;;
    stop) cmd_stop ;;
    status) cmd_status ;;
    cli)
        [[ $# -ge 3 ]] || die "usage: $0 cli a|b ARGS..."
        need_bins
        w="$2"; shift 2
        [[ "$w" == b ]] && alive wallet-rpc kd-wallet-rpc && die "wallet b is held by kd-wallet-rpc; use: $0 wrpc ..."
        wallet_cli "$w" 3 "$@"
        ;;
    rpc)
        [[ $# -ge 3 ]] || die "usage: $0 rpc N METHOD [JSON]"
        rpc_call "$(rpc_port "$2")" "$3" "${4:-null}"
        ;;
    wrpc)
        [[ $# -ge 2 ]] || die "usage: $0 wrpc METHOD [JSON]"
        rpc_call "$WRPC_PORT" "$2" "${3:-null}" \
            -H "authorization: Bearer $(cat "$DIR/b.wallet.rpc-token")"
        ;;
    *) sed -n '2,20p' "$0"; exit 1 ;;
esac
