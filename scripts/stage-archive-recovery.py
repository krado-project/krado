#!/usr/bin/env python3
"""Stage a fully checked archive in a fresh directory, without changing the live node."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

RPC_ADDRESS = re.compile(rb"rpc \(trusted\) listening on 127\.0\.0\.1:(\d{1,5})\b")
HEX_ID = re.compile(r"[0-9a-f]{64}")
RPC_LIMIT = 128 << 20


class StageError(RuntimeError):
    pass


def positive(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return n


def block_id(value):
    if not HEX_ID.fullmatch(value):
        raise argparse.ArgumentTypeError("expected a lowercase 64-digit block id")
    return value


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kradod", type=Path, required=True, help="authenticated node executable")
    parser.add_argument("--network", choices=("mainnet", "testnet", "devnet"), required=True)
    parser.add_argument("--stage", type=Path, required=True, help="new directory, never the existing node's data")
    parser.add_argument("--peer", action="append", required=True, help="explicit archive peer (repeatable)")
    parser.add_argument("--tor-proxy", help="SOCKS address; also enables tor-only transport")
    parser.add_argument("--height", type=positive, required=True, help="independently checked anchor height")
    parser.add_argument("--id", type=block_id, required=True, help="independently checked anchor id")
    parser.add_argument("--timeout", type=positive, default=14400, help="sync deadline in seconds")
    parser.add_argument("--genesis-time", type=positive)
    parser.add_argument("--genesis-btc-hash", type=block_id)
    parser.add_argument("--initial-difficulty", type=positive)
    args = parser.parse_args()
    if len(args.peer) > 8 or any(not p or p != p.strip() for p in args.peer):
        parser.error("enter 1–8 explicit, nonempty peers")
    if args.network != "devnet" and any(
        value is not None for value in (args.genesis_time, args.genesis_btc_hash, args.initial_difficulty)
    ):
        parser.error("genesis and difficulty overrides are devnet-only")
    return args


def archive_args(args, stage):
    command = [str(args.kradod), "--network", args.network, "--archive",
               "--datadir", str(stage / "chain")]
    for key in ("genesis_time", "genesis_btc_hash", "initial_difficulty"):
        value = getattr(args, key)
        if value is not None:
            command.extend(("--" + key.replace("_", "-"), str(value)))
    return command


def command(args, stage):
    command = archive_args(args, stage) + ["--rpc-bind", "127.0.0.1:0",
                                           "--archive-outbound-only", "--stop-on-stdin-close"]
    command.extend("--exclusive-peer=" + p for p in args.peer)
    if args.tor_proxy:
        command.extend(("--tor-only", "--tor-proxy=" + args.tor_proxy))
    return command


def inspect_candidate(args, stage, env):
    argv = archive_args(args, stage) + ["--inspect-archive-anchor", f"{args.height}:{args.id}"]
    with (stage / "inspect.log").open("xb") as log:
        try:
            result = subprocess.run(argv, cwd=stage, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=log, timeout=args.timeout)
        except subprocess.TimeoutExpired as e:
            raise StageError("offline archive inspection exceeded the deadline") from e
    if result.returncode:
        raise StageError(f"offline archive inspection exited {result.returncode}; see inspect.log")
    reopened = json.loads(result.stdout)
    if (reopened["anchor"] != {"height": args.height, "id": args.id}
            or type(reopened["height"]) is not int or reopened["height"] < args.height
            or not HEX_ID.fullmatch(reopened["tip"])
            or not HEX_ID.fullmatch(reopened.get("sha256", ""))
            or not re.fullmatch(r"[1-9][0-9]*", reopened["cumulative_work"])):
        raise StageError("offline inspection did not bind the checked archive anchor")
    return reopened


def rpc(port, method, params):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        connection.request("POST", "/", request, {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise StageError(f"{method}: HTTP {response.status}")
        data = response.read(RPC_LIMIT + 1)
        if len(data) > RPC_LIMIT:
            raise StageError("archive check RPC response exceeds local read limit")
        reply = json.loads(data)
        if not isinstance(reply, dict) or "error" in reply or "result" not in reply:
            raise StageError(f"{method}: invalid response or daemon error")
        return reply["result"]
    finally:
        connection.close()


def checked_anchor(port, height, wanted):
    before = rpc(port, "get_info", [])
    if before["base"] is not None or before["state_only"] is not False:
        raise StageError("candidate is not a full archive sync")
    if (before["synchronized"] is not True or before["resync"] is not False
            or before["history"] != "complete" or before["height"] < height):
        return None
    entries = rpc(port, "get_blocks", [{"from": height, "count": 1, "epoch_proofs": False}])
    if len(entries) != 1 or entries[0]["height"] != height or entries[0]["verified"] is not True:
        raise StageError("the anchor block is not marked verified in the candidate")
    after = rpc(port, "get_info", [])
    for key in ("height", "tip", "synchronized", "resync", "base", "history", "state_only"):
        if before[key] != after[key]:
            return None
    if entries[0]["id"] != wanted:
        raise StageError("the fully checked candidate does not contain the expected branch anchor")
    return {"height": before["height"], "tip": block_id(before["tip"])}


def wait_for_anchor(child, log, args):
    deadline = time.monotonic() + args.timeout
    port = None
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise StageError(f"archive daemon exited {child.returncode}; see node.log")
        if port is None:
            with log.open("rb") as file:
                match = RPC_ADDRESS.search(file.read(1 << 20))
            if match:
                port = int(match[1])
        if port is not None:
            try:
                checked = checked_anchor(port, args.height, args.id)
            except OSError:
                checked = None
            if checked is not None:
                return checked
        time.sleep(1)
    raise StageError("archive sync did not reach a checked, synchronized anchor before the deadline")


def stop(child):
    # Only the owned child; EOF normally lets kradod finish an in-progress transaction.
    child.stdin.close()
    try:
        return child.wait(timeout=60)
    except subprocess.TimeoutExpired as e:
        if child.poll() is None:
            child.kill()
        child.wait()
        raise StageError("archive daemon did not shut down cleanly") from e


def publish_receipt(stage, receipt):
    with tempfile.TemporaryDirectory(prefix=".receipt-", dir=stage) as scratch:
        temporary = Path(scratch) / "candidate.json"
        with temporary.open("x", encoding="utf-8") as file:
            json.dump(receipt, file, indent=2, sort_keys=True)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        # Link only the completed file. Never replace an entry at the final name.
        os.link(temporary, stage / "candidate.json")


def confirm_candidate_digest(candidate, expected):
    def version(s):
        return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(os.open(candidate, flags), "rb") as file:
        before = os.fstat(file.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise StageError("the staged archive path is not a regular database file")
        actual = hashlib.file_digest(file, "sha256").hexdigest()
        after = candidate.lstat()
        if (actual != expected or not stat.S_ISREG(after.st_mode)
                or version(os.fstat(file.fileno())) != version(before)
                or version(after) != version(before)):
            raise StageError("the staged archive path no longer matches the locked inspection")


def stage_archive(args):
    args.kradod = args.kradod.resolve(strict=True)
    if not args.kradod.is_file():
        raise StageError("--kradod must name an executable file")
    stage = args.stage.parent.resolve(strict=True) / args.stage.name
    stage.mkdir(mode=0o700, exist_ok=False)
    log = stage / "node.log"
    env = {**os.environ, "RUST_LOG": "info", "NO_COLOR": "1"}
    with log.open("xb") as output:
        child = subprocess.Popen(command(args, stage), stdin=subprocess.PIPE, stdout=output,
                                 stderr=subprocess.STDOUT, cwd=stage, env=env)
    try:
        checked = wait_for_anchor(child, log, args)
    finally:
        code = stop(child)
    if code != 0:
        raise StageError(f"archive daemon shut down with code {code}; see node.log")
    candidate = stage / "chain" / args.network / "node.db"
    if candidate.is_symlink() or not candidate.is_file():
        raise StageError("the stopped archive did not leave its expected database")
    reopened = inspect_candidate(args, stage, env)
    digest = reopened.pop("sha256")
    confirm_candidate_digest(candidate, digest)
    publish_receipt(stage, {"schema": 2, "active": False, "network": args.network,
                            "anchor": {"height": args.height, "id": args.id},
                            "observed_before_shutdown": checked,
                            "reopened": reopened,
                            "candidate": candidate.relative_to(stage).as_posix(),
                            "sha256": digest})
    return stage


def main():
    args = arguments()
    os.umask(0o077)
    try:
        stage = stage_archive(args)
    except (StageError, ValueError, KeyError, TypeError, OSError, KeyboardInterrupt) as e:
        print(f"archive staging stopped: {e}; no live database was changed", file=sys.stderr)
        return 1
    print(f"Archive candidate staged, not activated: {stage / 'candidate.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
