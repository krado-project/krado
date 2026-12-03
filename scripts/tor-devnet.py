#!/usr/bin/env python3
"""Real Tor devnet measurements; all IP listeners are loopback and all state is new.

Run one stage at a time under the project's heavy-job lock. This harness never uses the
system Tor service, changes system settings, or opens a previously existing run directory.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import socket
import socketserver
import threading
import statistics
import struct
import subprocess
import time
import urllib.request

MAX_RECORD = 256 * 1024


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def rpc(address, method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": {} if params is None else params}).encode()
    request = urllib.request.Request("http://" + address, body,
                                     {"Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=15) as response:
        answer = json.load(response)
    if "error" in answer:
        raise RuntimeError(f"{method}: {answer['error']}")
    return answer["result"]


def wait_for(label, check, timeout=180, processes=()):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        for process in processes:
            if process.proc.poll() is not None:
                raise RuntimeError(f"{process.name} exited before {label}; see {process.log}")
        try:
            result = check()
            if result:
                return result
        except (OSError, ValueError, RuntimeError) as error:
            last = str(error)
        time.sleep(0.25)
    raise RuntimeError(f"timeout waiting for {label}: {last}")


class XmrigSelfTestFailed(Exception):
    """The miner reported a failed KAT; do not retry it as a transient log read."""


def xmrig_selftest_result(native_log):
    try:
        text = native_log.read_text(errors="replace")
    except FileNotFoundError:
        return None
    if "rx/xkd self-test FAILED" in text:
        raise XmrigSelfTestFailed(f"patched xmrig RandomX v2 self-test FAILED; see {native_log}")
    match = re.search(r"(rx/xkd self-test passed)\b", text)
    return match.group(1) if match else None


class Process:
    def __init__(self, owner, name, command, env=None, json_output=False):
        self.name = name
        self.log = owner.directory / f"{name}.log"
        self.stdout = owner.directory / f"{name}.jsonl" if json_output else self.log
        self.files = [self.log.open("wb")]
        output = self.files[0]
        if json_output:
            output = self.stdout.open("wb")
            self.files.append(output)
        self.proc = subprocess.Popen(command, cwd=owner.directory, env=env or owner.env,
                                     stdin=subprocess.PIPE, stdout=output,
                                     stderr=self.files[0])
        owner.processes.append(self)
        owner.commands.append({"name": name, "pid": self.proc.pid, "argv": list(map(str, command))})

    def match(self, pattern):
        match = re.search(pattern, self.log.read_text(errors="replace"))
        return match.group(1) if match else None

    def events(self):
        if self.stdout == self.log:
            raise RuntimeError("process has no JSON output")
        values = []
        for line in self.stdout.read_text(errors="replace").splitlines():
            try:
                values.append(json.loads(line))
            except json.JSONDecodeError:
                pass  # An in-progress final line is observed again on the next poll.
        return values

    def stop(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.send_signal(signal.SIGINT)  # Exact process owned by this harness.
                try:
                    self.proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
        for file in self.files:
            file.close()


class Run:
    def __init__(self, args):
        self.args = args
        self.directory = args.run_dir.resolve()
        self.directory.mkdir(mode=0o700)  # Refuse reuse, including an existing empty directory.
        self.env = dict(os.environ, RUST_LOG="info,kd_agg_net=debug,kd_p2pool=debug",
                        KD_WALLET_PASSWORD="tor-validation-fixture",
                        KD_P2POOL_STRATUM_PASSWORD="x", KD_STRATUM_PASSWORD="x")
        self.env.pop("KD_WALLET_MNEMONIC", None)
        self.env.pop("KD_WALLET_PASSPHRASE", None)
        self.processes = []
        self.commands = []
        self.genesis = int(time.time()) - 1
        self.btc_hash = os.urandom(32).hex()
        self.services = {}
        self.socks = "auto"
        self.control = "auto"
        self.tor_dir = self.directory / "tor"
        self.tor_dir.mkdir(mode=0o700)
        self.torrc = self.tor_dir / "torrc"
        self.result = {"stage": args.stage, "started_unix_ns": time.time_ns(),
                       "started_monotonic_ns": time.monotonic_ns(), "genesis_time": self.genesis,
                       "genesis_btc_hash": self.btc_hash, "initial_difficulty": args.difficulty,
                       "all_listeners": "loopback", "real_tor": True}

    def binary(self, name):
        path = self.args.bin_dir / name
        if not path.is_file() or not os.access(path, os.X_OK):
            raise RuntimeError(f"missing executable {path}")
        return str(path)

    def example(self, name):
        path = self.args.example_dir / name
        if not path.is_file() or not os.access(path, os.X_OK):
            raise RuntimeError(f"missing example {path}; build the examples listed in tor-validation.md")
        return str(path)

    def config(self):
        lines = [f'DataDirectory "{self.tor_dir / "data"}"', "ClientOnly 1", "ORPort 0",
                 "RunAsDaemon 0", "CookieAuthentication 1",
                 f'CookieAuthFile "{self.tor_dir / "cookie"}"',
                 f"SocksPort {self.socks} IsolateSOCKSAuth", f"ControlPort {self.control}",
                 f'ControlPortWriteToFile "{self.tor_dir / "control-port"}"',
                 "SafeLogging 1", "Log notice stdout"]
        for service, ports in self.services.items():
            lines += [f'HiddenServiceDir "{self.tor_dir / service}"', "HiddenServiceVersion 3",
                      "HiddenServiceExportCircuitID haproxy"]
            lines += [f"HiddenServicePort {virtual} {target}" for virtual, target in ports.items()]
        self.torrc.write_text("\n".join(lines) + "\n")

    def control_command(self, command):
        with socket.create_connection(tuple_address(self.control), timeout=15) as stream:
            stream.settimeout(15)
            file = stream.makefile("rb")
            def exchange(value):
                stream.sendall(value.encode() + b"\r\n")
                reply = []
                while True:
                    line = file.readline(16384)
                    if not line:
                        raise RuntimeError("Tor control connection closed")
                    text = line.decode().rstrip("\r\n")
                    reply.append(text)
                    if text.startswith("250+"):
                        while True:
                            data = file.readline(16384)
                            if not data:
                                raise RuntimeError("Tor control data block closed")
                            data = data.decode().rstrip("\r\n")
                            if data == ".":
                                break
                            reply.append(data[1:] if data.startswith("..") else data)
                    elif text.startswith("250 "):
                        return "\n".join(reply)
                    elif not text.startswith("250-"):
                        raise RuntimeError(f"Tor control: {text}")
            exchange("AUTHENTICATE " + (self.tor_dir / "cookie").read_bytes().hex())
            return exchange(command)

    def start_tor(self, services):
        class Placeholder(socketserver.BaseRequestHandler):
            def handle(self):
                pass  # Close early connections until all port-zero apps have bound.
        self.placeholder = socketserver.TCPServer(("127.0.0.1", 0), Placeholder)
        self.placeholder_thread = threading.Thread(target=self.placeholder.serve_forever,
                                                    kwargs={"poll_interval":0.1}, daemon=True)
        self.placeholder_thread.start()
        target = "127.0.0.1:" + str(self.placeholder.server_address[1])
        self.services = {name: {port: target for port in ports}
                         for name, ports in services.items()}
        self.config()
        self.tor = Process(self, "tor", [str(self.args.tor), "--defaults-torrc", "/dev/null", "-f", str(self.torrc)])
        def control_ready():
            text = (self.tor_dir / "control-port").read_text()
            return control_address(text)
        self.control = wait_for("Tor control listener", control_ready, processes=[self.tor])
        reply = self.control_command("GETINFO net/listeners/socks")
        self.socks = re.search(r'"(127\.0\.0\.1:\d+)"', reply).group(1)
        self.hosts = {name: wait_for(f"{name} hostname", lambda n=name:
                                  (self.tor_dir / n / "hostname").read_text().strip(),
                                  processes=[self.tor]) for name in services}
        self.result["tor_version"] = subprocess.check_output([str(self.args.tor), "--version"], text=True).splitlines()[0]
        self.result["onion_hosts"] = self.hosts

    def retarget(self, name, ports):
        self.services[name].update(ports)
        self.config()
        self.tor.proc.send_signal(signal.SIGHUP)  # Never reload an existing system service.
        targets = list(ports.values())
        wait_for("Tor service target reload", lambda: all(target in self.control_command("GETINFO config-text") for target in targets),
                 processes=[self.tor])
        if self.socks not in self.control_command("GETINFO net/listeners/socks"):
            raise RuntimeError("Tor's SOCKS listener changed on reload")

    def tor_bytes(self):
        reply = self.control_command("GETINFO traffic/read traffic/written")
        return {name:int(re.search(r"traffic/" + name + r"=(\d+)", reply).group(1))
                for name in ["read", "written"]}

    def bootstrap(self):
        wait_for("Tor bootstrap", lambda: "PROGRESS=100" in self.control_command("GETINFO status/bootstrap-phase"),
                 timeout=self.args.bootstrap_timeout, processes=[self.tor])
        self.result["tor_counters_at_bootstrap"] = self.tor_bytes()

    def node(self, index, peer, mining=False):
        if not peer or peer not in self.hosts:
            raise RuntimeError("each test node needs an explicit owned exclusive peer")
        name = f"node{index}"
        command = [self.binary("kradod"), "--devnet", "--datadir", str(self.directory / name),
                   "--genesis-time", str(self.genesis), "--genesis-btc-hash", self.btc_hash,
                   "--initial-difficulty", str(self.args.difficulty), "--tor-only",
                   "--tor-proxy", self.socks, "--p2p-bind", "127.0.0.1:0", "--onion-bind", "127.0.0.1:0",
                   "--onion-circuit-id", "--onion-address", self.hosts[name] + ":28480",
                   "--rpc-bind", "127.0.0.1:0", "--rpc-onion-bind", "127.0.0.1:0",
                   "--rpc-restricted-bind", "127.0.0.1:0", "--public-rpc", self.hosts[name] + ":28481",
                   "--stop-on-stdin-close"]
        if peer:
            command += ["--exclusive-peer", self.hosts[peer] + ":28480"]
        if mining:
            command += ["--mine", "--mining-light", "--mining-threads", "1", "--mining-delay-ms", "2000",
                        "--miner-pd", "01" * 32]
        process = Process(self, name, command)
        def address(marker):
            return wait_for(marker, lambda: process.match(re.escape(marker) + r"(127\.0\.0\.1:\d+)"), processes=[process])
        process.rpc = address("rpc (trusted) listening on ")
        process.restricted = address("rpc (restricted) listening on ")
        p2p = address("p2p listening for the onion service on ")
        onion_rpc = address("rpc listening for the onion service on ")
        self.retarget(name, {28480: p2p, 28481: onion_rpc})
        wait_for(name + " RPC", lambda: rpc(process.rpc, "get_info"), processes=[process])
        process.fingerprints = {kind: process.match(r"rpc TLS key \(" + kind + r", [^)]+\): (kdn1[a-z0-9]+)")
                                for kind in ["clearnet", "onion"]}
        if not all(process.fingerprints.values()) or process.fingerprints["clearnet"] == process.fingerprints["onion"]:
            raise RuntimeError("distinct RPC key fingerprints were not logged")
        return process

    def command(self, name, command, timeout=120, check=True):
        output = subprocess.run(command, cwd=self.directory, env=self.env, capture_output=True,
                                timeout=timeout)
        (self.directory / f"{name}.stderr").write_bytes(output.stderr)
        if check and output.returncode:
            raise RuntimeError(f"{name} exited {output.returncode}; see {name}.stderr")
        return output

    def ready_nodes(self, nodes):
        def ready():
            infos = [rpc(n.rpc, "get_info") for n in nodes]
            return all(info["synchronized"] and info["inbound_peers"] + info["outbound_peers"] > 0 for info in infos)
        wait_for("Tor full-node consensus peers", ready, timeout=600, processes=nodes)

    def rpc_stage(self):
        self.start_tor({"node1": [28480, 28481], "node2": [28480, 28481]})
        nodes = [self.node(1, "node2"), self.node(2, "node1")]
        node = nodes[0]
        self.bootstrap()
        self.ready_nodes(nodes)
        host = self.hosts["node1"]
        probe = self.example("tor_tls_probe")
        results = {}
        for label, target, port, fp, proxy in [
            ("direct", *node.restricted.split(":"), node.fingerprints["clearnet"], "-"),
            ("onion", host, "28481", node.fingerprints["onion"], "socks5://" + self.socks),
        ]:
            command = [probe, target, str(port), fp, proxy, str(self.args.samples)]
            # First use also waits for the service descriptor and rendezvous circuit.
            if label == "onion":
                wait_for("onion TLS readiness", lambda: self.command("onion-warmup", command[:-1] + ["1"], check=False).returncode == 0,
                         timeout=600, processes=[node, self.tor])
            tor_before = self.tor_bytes()
            started = time.monotonic_ns()
            output = self.command("tls-" + label, command, timeout=60 * self.args.samples)
            (self.directory / f"tls-{label}.jsonl").write_bytes(output.stdout)
            results[label] = [json.loads(line) for line in output.stdout.splitlines()]
            if len(results[label]) != self.args.samples:
                raise RuntimeError("incomplete TLS samples")
            results[label + "_wall_ns"] = time.monotonic_ns() - started
            tor_after = self.tor_bytes()
            results[label + "_tor_process_counters"] = {"before":tor_before, "after":tor_after,
                "delta":{key:tor_after[key]-tor_before[key] for key in tor_before}}
        wallet = self.directory / "fixture.wallet"
        base = [self.binary("kd-wallet-cli"), "--devnet", "--genesis-time", str(self.genesis),
                "--genesis-btc-hash", self.btc_hash, "--initial-difficulty", str(self.args.difficulty),
                "--wallet", str(wallet)]
        self.command("wallet-create", base + ["--node", "http://" + node.rpc, "create", "--birthday", "0"])
        endpoint = f"https://{host}:28481#{node.fingerprints['onion']}"
        start = time.monotonic_ns()
        self.command("wallet-onion-sync", base + ["--node", endpoint, "--proxy", "socks5://" + self.socks, "sync"])
        results["wallet_cli_sync_ns"] = time.monotonic_ns() - start
        # A syntactically valid, wrong key (the other listener) must fail before RPC use.
        wrong = f"https://{host}:28481#{node.fingerprints['clearnet']}"
        output = self.command("wallet-wrong-pin", base + ["--node", wrong, "--proxy", "socks5://" + self.socks, "sync"], check=False)
        if output.returncode != 3:
            raise RuntimeError(f"wrong node key returned {output.returncode}, expected 3")
        results["wrong_pin_exit"] = output.returncode
        self.result["rpc"] = results

    def overlay_stage(self):
        self.start_tor({"node1": [28480, 28481], "node2": [28480, 28481], "agg1": [28482], "agg2": [28482]})
        nodes = [self.node(1, "node2", mining=True), self.node(2, "node1")]
        self.bootstrap()
        self.ready_nodes(nodes)
        probe = self.example("tor_overlay_probe")
        aggregators = []
        for index, role in [(1, "coordinator"), (2, "helper")]:
            work = self.directory / f"agg{index}-work"
            if index == 2:
                work.mkdir(mode=0o700)
                # Only public verifier keys and public sample proofs, never signing keys.
                for cache in (self.directory / "agg1-work").glob("keys-v1-*"):
                    shutil.copytree(cache, work / cache.name)
            command = [probe, "--rpc", "http://" + nodes[index - 1].rpc,
                       "--genesis-time", str(self.genesis), "--initial-difficulty", str(self.args.difficulty),
                       "--role", role, "--listen", "127.0.0.1:0", "--onion", self.hosts[f"agg{index}"] + ":28482",
                       "--peer", self.hosts[f"agg{3-index}"] + ":28482", "--proxy", self.socks,
                       "--payout", f"{index+1:02x}" * 32, "--work-dir", str(work),
                       "--seconds", str(self.args.overlay_timeout)]
            process = Process(self, f"agg{index}", command, json_output=True)
            ready = wait_for("aggregator key generation/listener", lambda p=process:
                             next((v for v in p.events() if v.get("kind") == "ready"), None),
                             timeout=1800, processes=[process])
            self.retarget(f"agg{index}", {28482: ready["listen"]})
            aggregators.append(process)
        def complete():
            events = [[e for e in p.events() if e.get("kind") == "status"] for p in aggregators]
            info = [rpc(p.rpc, "get_info") for p in nodes]
            fetched = max((e["fetches"] for e in events[0]), default=0)
            credited = max((e["credit_units"] for e in events[1]), default=0)
            connected = all(max((e["peers"] for e in row), default=0) > 0 for row in events)
            if connected and fetched > 0 and credited > 0 and all(i["epochs_proven"] >= 1 for i in info):
                return {"nodes": info, "coordinator_fetches": fetched, "helper_credit_units": credited,
                        "latest_status": [row[-1] for row in events]}
            return None
        self.result["overlay"] = wait_for("real remote proof fetch and claimed epoch", complete,
                                         timeout=self.args.overlay_timeout, processes=nodes + aggregators)

    def pool_p2p_args(self, index, direct_listener):
        # Both arms have the same single dial direction. Every listener is owned
        # and uses port zero; pool 2 is started only after pool 1 reports its port.
        args = ["--closed"]
        if self.args.pool_transport == "onion":
            args += ["--proxy", self.socks, "--onion-bind", "127.0.0.1:0",
                     "--onion-circuit-id", "--onion-address", self.hosts[f"pool{index}"] + ":28485"]
            if index == 2:
                args += ["--peer", self.hosts["pool1"] + ":28485"]
        else:
            args += ["--listen", "127.0.0.1:0"]
            if index == 2:
                if not direct_listener or re.fullmatch(r"127\.0\.0\.1:(?:[1-9]\d{0,4})", direct_listener) is None:
                    raise RuntimeError("direct pool peer must be the owned loopback listener")
                tuple_address(direct_listener)
                args += ["--peer", direct_listener]
        return args

    def pool_stage(self):
        if not self.args.xmrig or not self.args.xmrig.is_file():
            raise RuntimeError("pool stage needs --xmrig PATH to the patched rx/xkd build")
        onion_pools = self.args.pool_transport == "onion"
        self.result["pool_transport"] = self.args.pool_transport
        services = {"node1": [28480, 28481], "node2": [28480, 28481]}
        if onion_pools:
            services.update({"pool1": [28485], "pool2": [28485]})
        self.start_tor(services)  # Full-node transport is held constant across both arms.
        nodes = [self.node(1, "node2"), self.node(2, "node1")]
        self.bootstrap()
        self.ready_nodes(nodes)
        pools = []
        first_listener = None
        marker = ("pool listening for the onion service on " if onion_pools
                  else "pool listening for direct peers on ")
        for index, node in enumerate(nodes, 1):
            pool_env = None
            if self.args.pool_sync_trace:
                pool_env = dict(self.env, RUST_LOG=self.env["RUST_LOG"] + ",kd_p2pool::sync=trace")
            process = Process(self, f"pool{index}", [self.binary("krado-p2pool"), "--devnet",
                "--node-rpc", "http://" + node.rpc, "--payout-pd", f"{index+4:02x}" * 32,
                *self.pool_p2p_args(index, first_listener),
                "--stratum-bind", "127.0.0.1:0", "--status-bind", "127.0.0.1:0", "--verify-threads", "1",
                "--data-dir", str(self.directory / f"pool{index}-data"), "--stop-on-stdin-close"], env=pool_env)
            target = wait_for("owned pool listener", lambda p=process: p.match(
                re.escape(marker) + r"(127\.0\.0\.1:\d+)\b"), processes=[process])
            tuple_address(target)
            if index == 1:
                first_listener = target
            if onion_pools:
                self.retarget(f"pool{index}", {28485: target})
            process.status = wait_for("pool status listener", lambda p=process: p.match(r"status=(127\.0\.0\.1:\d+)"), processes=[process])
            process.stratum = wait_for("pool Stratum listener", lambda p=process: p.match(r'stratum="?(127\.0\.0\.1:\d+)'), processes=[process])
            pools.append(process)
        wait_for("pool peers/templates", lambda: all(
            (lambda status: status["peers"] > 0 and status["templates"] > 0)(rpc(p.status, "get_status"))
            for p in pools), timeout=600, processes=pools)
        self.result["stratum_adversarial"] = [stratum_rejections(p.stratum) for p in pools]
        miners, launches, kats = [], {}, {}
        lead = self.args.pool_first_worker_lead_shares
        startup = {"launch_monotonic_ns":launches, "kat_observed_monotonic_ns":kats,
                   "pool1_lead_shares_required":lead}
        self.result["miner_startup"] = startup

        def observe_kat(miner, native_log):
            if xmrig_selftest_result(native_log):
                kats.setdefault(miner.name, time.monotonic_ns())
                return True
            return False

        for index, pool in enumerate(pools, 1):
            # XMRig's console backend suppresses regular-file stdout; use its native logger.
            native_log = self.directory / f"xmrig{index}-native.log"
            config = {"autosave":False, "colors":False, "donate-level":0, "donate-over-proxy":0,
                "log-file":str(native_log),
                "randomx":{"mode":"fast", "init":self.args.miner_threads, "1gb-pages":False, "rdmsr":False, "wrmsr":False},
                "cpu":{"enabled":True, "huge-pages":False, "huge-pages-jit":False, "max-threads-hint":self.args.miner_threads},
                "opencl":False, "cuda":False,
                "pools":[{"algo":"rx/xkd", "url":pool.stratum, "user":"fixture", "pass":"x", "nicehash":False, "keepalive":True, "tls":False}]}
            path = self.directory / f"xmrig{index}.json"
            write_json(path, config)
            name = f"xmrig{index}"
            launches[name] = time.monotonic_ns()
            miner = Process(self, name, [str(self.args.xmrig), "--config", str(path), "--threads", str(self.args.miner_threads)])
            miners.append((miner, native_log))
            if index == 1 and lead:
                def lead_ready():
                    if not observe_kat(miner, native_log):
                        return None
                    statuses = [rpc(p.status, "get_status") for p in pools]
                    if statuses[0]["own_shares"] < lead:
                        return None
                    return {"observed_monotonic_ns":time.monotonic_ns(), "pools":[
                        {k:status[k] for k in ("own_shares", "received", "tip", "side_height", "peers")}
                        for status in statuses]}
                snapshot = wait_for("first worker share lead", lead_ready,
                                    timeout=300, processes=pools + [miner])
                if snapshot["pools"][1]["own_shares"] != 0:
                    raise RuntimeError("pool 2 produced work before its worker was started")
                startup["pre_second_worker"] = snapshot
        def selftests_ready():
            # Read every worker's log even if the first is not ready, so an
            # explicit KAT failure never waits behind a missing success marker.
            return all([observe_kat(miner, log) for miner, log in miners])
        wait_for("both patched xmrig RandomX v2 self-tests", selftests_ready,
                 timeout=300, processes=[miner for miner, _ in miners])
        snapshots, arrivals, jobs = [], [], []
        selector = selectors.DefaultSelector()
        observers, buffers = [], {}
        for index, pool in enumerate(pools, 1):
            stream = socket.create_connection(tuple_address(pool.stratum), timeout=15)
            stream.sendall(json.dumps({"id":1, "jsonrpc":"2.0", "method":"login", "params":{
                "login":"observation-only", "pass":"x", "agent":"krado-tor-validation", "algo":["rx/xkd"]}}).encode() + b"\n")
            stream.setblocking(False)
            selector.register(stream, selectors.EVENT_READ, index)
            observers.append(stream)
            buffers[index] = b""
        sessions = {}
        keepalive_at = time.monotonic() + 30
        offsets = [0, 0]
        start = time.monotonic()
        while time.monotonic() - start < self.args.pool_seconds:
            at = time.monotonic_ns()
            statuses = [rpc(p.status, "get_status") for p in pools]
            infos, observations = [], []
            for node in nodes:
                begun = time.monotonic_ns()
                infos.append(rpc(node.rpc, "get_info"))
                observations.append({"request_started_ns":begun,
                                     "response_finished_ns":time.monotonic_ns()})
            row = {"started_ns":at, "at_ns":time.monotonic_ns(), "pools":statuses,
                   "nodes":infos, "node_observations":observations}
            snapshots.append(row)
            for key, _mask in selector.select(timeout=0):
                data = key.fileobj.recv(65536)
                if not data:
                    raise RuntimeError("Stratum observation connection closed")
                buffers[key.data] += data
                if len(buffers[key.data]) > 1 << 20:
                    raise RuntimeError("oversized Stratum observation buffer")
                while b"\n" in buffers[key.data]:
                    line, buffers[key.data] = buffers[key.data].split(b"\n", 1)
                    message = json.loads(line)
                    if message.get("error"):
                        raise RuntimeError(f"Stratum observer: {message['error']}")
                    result = message.get("result")
                    if isinstance(result, dict) and "job" in result:
                        sessions[key.data] = result["id"]
                    job = message.get("params") if message.get("method") == "job" else result.get("job") if isinstance(result, dict) else None
                    if job:
                        height, parent = job_parent(job["blob"])
                        if height != job["height"]:
                            raise RuntimeError("Stratum height and header disagree")
                        jobs.append({"pool":key.data, "at_ns":time.monotonic_ns(),
                                     "height":height, "parent":parent, "job_id":job["job_id"]})
            for index in [0, 1]:
                path = self.directory / f"pool{index+1}-data" / "shares.dat"
                if not path.exists():
                    continue
                with path.open("rb") as file:
                    file.seek(offsets[index])
                    while True:
                        length = file.read(4)
                        if len(length) < 4:
                            break
                        n = struct.unpack("<I", length)[0]
                        if not 0 < n <= MAX_RECORD:
                            raise RuntimeError("invalid public share-store record length")
                        data = file.read(n)
                        if len(data) != n:
                            break
                        offsets[index] += 4 + n
                        arrivals.append({"pool":index+1, "at_ns":time.monotonic_ns(),
                                         "record_sha3":hashlib.sha3_256(data).hexdigest()})
            if time.monotonic() >= keepalive_at:
                for index, stream in enumerate(observers, 1):
                    if index in sessions:
                        stream.sendall(json.dumps({"id":2, "jsonrpc":"2.0", "method":"keepalived",
                                                   "params":{"id":sessions[index]}}).encode() + b"\n")
                keepalive_at = time.monotonic() + 30
            for process in self.processes:
                if process.proc.poll() is not None:
                    raise RuntimeError(f"{process.name} exited; see its log")
            time.sleep(self.args.poll_seconds)
        write_json(self.directory / "pool-samples.json", snapshots)
        write_json(self.directory / "share-arrivals.json", arrivals)
        write_json(self.directory / "stratum-jobs.json", jobs)
        for stream in observers:
            stream.close()
        selector.close()
        for process in reversed(self.processes[1:]):
            process.stop()
        records = []
        for index in [1, 2]:
            output = self.command(f"share-store-{index}", [self.example("share_store_report"),
                                  str(self.directory / f"pool{index}-data" / "shares.dat")])
            decoded = [json.loads(line) for line in output.stdout.splitlines()]
            records.append(decoded)
            write_json(self.directory / f"shares-{index}.json", decoded)
        self.result["pool"] = summarize_pools(snapshots, arrivals, records, jobs)
        if not all(s["stratum"]["accepted"] > 0 for s in snapshots[-1]["pools"]):
            raise RuntimeError("both independent xmrig miners must have accepted work")
        if not all(s["received"] > 0 and s["invalid"] == 0 for s in snapshots[-1]["pools"]):
            raise RuntimeError("pool peers must exchange valid shares")

    def close(self):
        # A second interrupt must not abandon the remaining exact owned PIDs mid-cleanup.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if hasattr(self, "tor") and self.tor.proc.poll() is None and self.control != "auto":
            try:
                self.result["tor_counters_before_cleanup"] = self.tor_bytes()
            except (OSError, ValueError, RuntimeError) as error:
                self.result["tor_counters_error"] = str(error)
        for process in reversed(self.processes):
            process.stop()
        if hasattr(self, "placeholder"):
            self.placeholder.shutdown()
            self.placeholder.server_close()
            self.placeholder_thread.join(timeout=2)
        write_json(self.directory / "commands.json", self.commands)
        self.result["finished_unix_ns"] = time.time_ns()
        self.result["finished_monotonic_ns"] = time.monotonic_ns()
        write_json(self.directory / "report.json", self.result)


def control_address(text):
    # Tor writes this file asynchronously. Do not connect to a truncated port prefix.
    for line in text.splitlines(keepends=True):
        match = re.fullmatch(r"PORT=(127\.0\.0\.1):([0-9]{1,5})\r?\n", line)
        if match and 1 <= int(match[2]) <= 65535:
            return f"{match[1]}:{int(match[2])}"
    return None


def observed_job_lags(snapshots, jobs):
    if not jobs:
        return []
    previous, windows, initial = {}, {}, set()
    for sample in snapshots:
        for index, (node, observation) in enumerate(zip(sample["nodes"], sample["node_observations"]), 1):
            tip = node["tip"]
            if index not in previous:
                initial.add((index, tip))
            if index in previous and previous[index][0] != tip:
                # The old read happened no earlier than its request began, and the new read
                # no later than its response ended. Before all-RPC sample timestamps cannot
                # provide these bounds, especially when trusted local RPC calls are delayed.
                low = previous[index][1]
                high = observation["response_finished_ns"]
                windows.setdefault((index, tip), []).append((low, high))
            previous[index] = (tip, observation["request_started_ns"])
    first_job = {}
    for job in jobs:
        key = (job["pool"], job["parent"])
        # A reused tip has ambiguous activation time; never manufacture a tight interval.
        if key in initial or len(windows.get(key, [])) != 1:
            continue
        at = job["at_ns"]
        if at >= windows[key][0][0]:
            # Pool-tip updates can produce another job on the same main-chain parent.
            # Their age relative to that parent is not the main-tip-to-first-job lag.
            first_job[key] = min(at, first_job.get(key, at))
    result = []
    for key, at in sorted(first_job.items()):
        low, high = windows[key][0]
        result.append({"pool":key[0], "lo_ms":max(0, at-high)/1e6,
                       "hi_ms":max(0, at-low)/1e6})
    return result


def stratum_rejections(address):
    def exchange(stream, file, value):
        stream.sendall(json.dumps(value).encode() + b"\n")
        for _ in range(128):
            data = file.readline(1 << 20)
            if not data or not data.endswith(b"\n"):
                raise RuntimeError("incomplete Stratum response")
            response = json.loads(data)
            if response.get("id") == value["id"]:
                return response
        raise RuntimeError("Stratum response hidden by excessive notifications")
    with socket.create_connection(tuple_address(address), timeout=15) as stream:
        stream.settimeout(15)
        file = stream.makefile("rb")
        bad = exchange(stream, file, {"id":1, "jsonrpc":"2.0", "method":"login",
            "params":{"login":"fixture", "pass":"x", "algo":["rx/0"]}})
        if not bad.get("error"):
            raise RuntimeError("incompatible mining algorithm was accepted")
    with socket.create_connection(tuple_address(address), timeout=15) as stream:
        stream.settimeout(15)
        file = stream.makefile("rb")
        good = exchange(stream, file, {"id":1, "jsonrpc":"2.0", "method":"login",
            "params":{"login":"fixture", "pass":"x", "algo":["rx/xkd"]}})
        if good.get("error") or not good.get("result", {}).get("job"):
            raise RuntimeError("compatible Stratum login has no job")
        bad_nonce = exchange(stream, file, {"id":2, "jsonrpc":"2.0", "method":"submit", "params":{
            "id":good["result"]["id"], "job_id":good["result"]["job"]["job_id"],
            "nonce":"zz", "result":"00"*32, "commitment":"00"*32}})
        if not bad_nonce.get("error"):
            raise RuntimeError("malformed nonce was accepted")
    return {"wrong_algorithm":bad["error"], "malformed_nonce":bad_nonce["error"]}


def tuple_address(address):
    host, port = address.rsplit(":", 1)
    if host != "127.0.0.1":
        raise RuntimeError("only loopback listeners are allowed")
    port = int(port)
    if not 1 <= port <= 65535:
        raise RuntimeError("loopback listener port is out of range")
    return host, port


def job_parent(blob):
    data = bytes.fromhex(blob)
    if not data or data[0] != 1:
        raise RuntimeError("unknown Stratum header version")
    position = 1
    fields = []
    for _ in range(2):
        value = 0
        for shift in range(0, 70, 7):
            if position >= len(data):
                raise RuntimeError("truncated Stratum header")
            byte = data[position]
            position += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                break
        else:
            raise RuntimeError("oversized Stratum header varint")
        fields.append(value)
    parent = data[position:position+32]
    if len(parent) != 32:
        raise RuntimeError("truncated Stratum header parent")
    return fields[0], parent.hex()


def summarize_pools(snapshots, arrivals, records, jobs):
    mapping = {r["record_sha3"]:r["id"] for rows in records for r in rows}
    first = {}
    for a in arrivals:
        identifier = mapping.get(a["record_sha3"])
        if identifier:
            first.setdefault(identifier, {}).setdefault(a["pool"], a["at_ns"])
    delays = [abs(v[1]-v[2])/1_000_000 for v in first.values() if 1 in v and 2 in v]
    all_records = {r["id"]:r for rows in records for r in rows}
    tip = snapshots[-1]["pools"][0]["tip"]
    canonical, uncles = set(), set()
    while tip and tip != "00" * 32:
        if tip in canonical or tip not in all_records:
            raise RuntimeError("incomplete or cyclic final share ancestry")
        canonical.add(tip)
        uncles.update(all_records[tip]["uncles"])
        tip = all_records[tip]["parent"]
    if not canonical:
        raise RuntimeError("no final canonical share chain was observed")
    outside = set(all_records) - canonical - uncles
    job_lags = observed_job_lags(snapshots, jobs)
    chain = sorted((all_records[x] for x in canonical), key=lambda r:r["side_height"])
    intervals = [b["timestamp"]-a["timestamp"] for a,b in zip(chain, chain[1:])]
    # Startup retarget and the live right tail are not evidence about steady-state rates.
    warmup_ns = min(300_000_000_000, (snapshots[-1]["at_ns"]-snapshots[0]["at_ns"]) // 3)
    first_seen = {identifier:min(v.values()) for identifier,v in first.items()}
    stable = {identifier for identifier,record in all_records.items()
              if record["side_height"] + 9 <= chain[-1]["side_height"]
              and first_seen.get(identifier, 0) >= snapshots[0]["at_ns"] + warmup_ns}
    stable_intervals = [b["timestamp"]-a["timestamp"] for a,b in zip(chain, chain[1:])
                        if a["id"] in stable and b["id"] in stable]
    paired_tips = [(a["tip"], b["tip"]) for a, b in (row["pools"] for row in snapshots)]
    final_a, final_b = paired_tips[-1]
    return {"stored_unique":len(all_records), "canonical":len(canonical), "included_uncles":len(uncles),
        "share_chain_reference_pool":1,
        "share_tip_samples_total":len(paired_tips),
        "share_tip_samples_comparable":sum(bool(a and b) for a, b in paired_tips),
        "share_tip_samples_equal":sum(bool(a and b and a == b) for a, b in paired_tips),
        "share_tip_final_equal":final_a == final_b if final_a and final_b else None,
        "outside_final_ancestry_and_uncles":len(outside),
        "both_nodes_observed":len(delays), "stored_observation_delay_ms":distribution(delays),
        "canonical_share_interval_seconds":distribution(intervals),
        "steady_share_interval_seconds":distribution(stable_intervals),
        "steady_stored_shares":len(stable), "warmup_seconds":warmup_ns/1e9,
        "steady_uncle_fraction":fraction(len(stable & uncles), len(stable)),
        "steady_unreferenced_fraction":fraction(len(stable & outside), len(stable)),
        "pending_orphans_max":[max(s["pools"][i]["orphans"] for s in snapshots) for i in [0,1]],
        "final_status":snapshots[-1]["pools"],
        "stratum_jobs":len(jobs), "main_tip_activations_with_first_job":len(job_lags),
        "main_tip_to_first_stratum_job_lag_lower_ms":distribution([v["lo_ms"] for v in job_lags]),
        "main_tip_to_first_stratum_job_lag_upper_ms":distribution([v["hi_ms"] for v in job_lags]),
        "measurement":"store-append observations include verification, scheduling and polling; not raw Tor-cell latency"}


def fraction(count, total):
    if not total:
        return None
    p, z = count/total, 1.96
    divisor = 1 + z*z/total
    centre = (p + z*z/(2*total))/divisor
    radius = z*math.sqrt((p*(1-p) + z*z/(4*total))/total)/divisor
    # Share outcomes can be correlated. This binomial reference interval does not
    # establish 95% coverage for this time series or for other network conditions.
    return {"count":count, "total":total, "fraction":p,
            "wilson95_nominal_binomial":[max(0, centre-radius), min(1, centre+radius)],
            "interval_assumption":"independent Bernoulli outcomes; not established for shares"}


def distribution(values):
    if not values:
        return None
    ordered = sorted(values)
    return {"n":len(values), "mean":statistics.mean(values), "median":statistics.median(values),
            "p90":ordered[min(len(ordered)-1, int(len(ordered)*0.9))], "max":ordered[-1]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=["rpc", "overlay", "pool"])
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--example-dir", type=Path, required=True)
    parser.add_argument("--tor", type=Path, default=Path("/usr/sbin/tor"))
    parser.add_argument("--xmrig", type=Path)
    parser.add_argument("--samples", type=int, default=12)
    parser.add_argument("--pool-seconds", type=int, default=3600)
    parser.add_argument("--pool-transport", choices=["onion", "loopback"], default="onion",
                        help="pool peer link only; the attached full nodes still use Tor")
    parser.add_argument("--pool-first-worker-lead-shares", type=int, default=0,
                        help="start worker 2 only after pool 1 stores at least N own shares (0: joint launch)")
    parser.add_argument("--pool-sync-trace", action="store_true", help="write local pool sync trace to the private test logs")
    parser.add_argument("--poll-seconds", type=float, default=0.25)
    parser.add_argument("--overlay-timeout", type=int, default=1800)
    parser.add_argument("--bootstrap-timeout", type=int, default=600)
    parser.add_argument("--miner-threads", type=int, default=1)
    parser.add_argument("--difficulty", type=int)
    args = parser.parse_args()
    if args.stage != "pool" and (args.pool_transport != "onion" or args.pool_first_worker_lead_shares
                                 or args.pool_sync_trace):
        parser.error("pool transport, worker lead and sync trace options apply only to the pool stage")
    if not 0 <= args.pool_first_worker_lead_shares <= 128:
        parser.error("first worker lead must be 0–128 shares")
    args.bin_dir = args.bin_dir.resolve()
    args.example_dir = args.example_dir.resolve()
    args.tor = args.tor.resolve()
    if args.xmrig:
        args.xmrig = args.xmrig.resolve()
    args.difficulty = args.difficulty or (262144 if args.stage == "pool" else 512)
    if not 1 <= args.samples <= 256 or args.pool_seconds < 60 or not 0.1 <= args.poll_seconds <= 5:
        parser.error("invalid sampling bounds")
    if not 1 <= args.miner_threads <= 16 or args.difficulty < 512:
        parser.error("invalid miner configuration")
    if any(c in str(args.run_dir) for c in '\n\r"\\'):
        parser.error("run directory contains torrc control characters")
    os.umask(0o077)
    run = Run(args)
    def interrupted(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    try:
        getattr(run, args.stage + "_stage")()
        run.result["passed"] = True
    except BaseException as error:
        run.result["passed"] = False
        run.result["error"] = str(error) or type(error).__name__
        raise
    finally:
        run.close()


if __name__ == "__main__":
    main()
