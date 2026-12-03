#!/usr/bin/env python3
"""Pure XMRig log-oracle regressions; no subprocess, Tor, mining or network work."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "tor_devnet", Path(__file__).resolve().parents[1] / "tor-devnet.py")
TOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOR)
SUCCESS = "[timestamp] randomx rx/xkd self-test passed (123 ms)\n"
FAILURE = "[timestamp] randomx rx/xkd self-test FAILED: hashes differ\n"


class NativeLogTests(unittest.TestCase):
    def test_missing_empty_and_stdout_marker_are_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            native = Path(tmp) / "xmrig1-native.log"
            (Path(tmp) / "xmrig1.log").write_text(SUCCESS)
            self.assertIsNone(TOR.xmrig_selftest_result(native))
            for text in ("", "initializing dataset\n", "rx/xkd self-test passedness\n"):
                native.write_text(text)
                self.assertIsNone(TOR.xmrig_selftest_result(native))

    def test_native_success_and_failure_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            native = Path(tmp) / "xmrig1-native.log"
            native.write_text(SUCCESS)
            self.assertEqual(TOR.xmrig_selftest_result(native), "rx/xkd self-test passed")
            for text in (FAILURE, SUCCESS + FAILURE, FAILURE + SUCCESS):
                native.write_text(text)
                with self.assertRaisesRegex(TOR.XmrigSelfTestFailed, "FAILED"):
                    TOR.xmrig_selftest_result(native)

    def test_explicit_failure_escapes_transient_wait_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            native = Path(tmp) / "native.log"
            native.write_text(FAILURE)
            with mock.patch.object(TOR.time, "monotonic", return_value=0), \
                    mock.patch.object(TOR.time, "sleep") as sleep:
                with self.assertRaises(TOR.XmrigSelfTestFailed):
                    TOR.wait_for("KAT", lambda: TOR.xmrig_selftest_result(native), timeout=300)
                sleep.assert_not_called()

    def test_missing_native_log_times_out_and_child_exit_still_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            native = Path(tmp) / "native.log"
            with mock.patch.object(TOR.time, "monotonic", side_effect=[0, 0, 301]), \
                    mock.patch.object(TOR.time, "sleep"):
                with self.assertRaisesRegex(RuntimeError, "timeout waiting for KAT"):
                    TOR.wait_for("KAT", lambda: TOR.xmrig_selftest_result(native), timeout=300)
            native.write_text(SUCCESS)
            child = SimpleNamespace(name="xmrig1", log=Path(tmp) / "stdout.log",
                                    proc=SimpleNamespace(poll=lambda: 3))
            with self.assertRaisesRegex(RuntimeError, "exited before KAT"):
                TOR.wait_for("KAT", lambda: TOR.xmrig_selftest_result(native),
                             timeout=300, processes=[child])

    def test_pool_configures_two_distinct_native_logs_and_watches_them(self):
        self.exercise_worker_start(0)

    def test_second_worker_waits_for_observed_first_pool_lead(self):
        self.exercise_worker_start(75)

    def exercise_worker_start(self, lead):
        class MinersChecked(Exception):
            pass

        with tempfile.TemporaryDirectory() as tmp:
            run = TOR.Run.__new__(TOR.Run)
            run.directory = Path(tmp)
            run.args = SimpleNamespace(xmrig=Path(tmp) / "fake-xmrig", miner_threads=1,
                                       pool_transport="onion", pool_first_worker_lead_shares=lead,
                                       pool_sync_trace=bool(lead))
            run.args.xmrig.write_bytes(b"owned test placeholder, never executed")
            run.result = {}
            run.env = {"RUST_LOG":"info,kd_p2pool=debug"}
            run.socks = "fake-socks"
            run.hosts = {f"pool{i}": f"fake-pool{i}.onion" for i in (1, 2)}
            for name in ("start_tor", "bootstrap", "ready_nodes", "retarget"):
                setattr(run, name, mock.Mock())
            run.node = mock.Mock(side_effect=lambda *args: SimpleNamespace(rpc="unused"))
            run.binary = mock.Mock(return_value="never-executed")
            workers = []

            def fake_process(owner, name, command, env=None):
                if name.startswith("pool") and lead:
                    self.assertEqual(env["RUST_LOG"], "info,kd_p2pool=debug,kd_p2pool::sync=trace")
                else:
                    self.assertIsNone(env)
                process = SimpleNamespace(name=name, log=owner.directory / f"{name}.log",
                                          match=mock.Mock(return_value="127.0.0.1:12345"))
                if name.startswith("xmrig"):
                    index = len(workers) + 1
                    config = json.loads((owner.directory / f"xmrig{index}.json").read_text())
                    native = Path(config.pop("log-file"))
                    self.assertEqual(native, owner.directory / f"xmrig{index}-native.log")
                    self.assertNotEqual(native, process.log)
                    self.assertEqual(config, {
                        "autosave": False, "colors": False, "donate-level": 0,
                        "donate-over-proxy": 0,
                        "randomx": {"mode": "fast", "init": 1, "1gb-pages": False,
                                    "rdmsr": False, "wrmsr": False},
                        "cpu": {"enabled": True, "huge-pages": False,
                                "huge-pages-jit": False, "max-threads-hint": 1},
                        "opencl": False, "cuda": False,
                        "pools": [{"algo": "rx/xkd", "url": "127.0.0.1:12345",
                                   "user": "fixture", "pass": "x", "nicehash": False,
                                   "keepalive": True, "tls": False}]})
                    self.assertEqual(command, [str(run.args.xmrig), "--config",
                                              str(owner.directory / f"xmrig{index}.json"),
                                              "--threads", "1"])
                    workers.append((process, native))
                return process

            def fake_wait(label, check, timeout=180, processes=()):
                if label == "first worker share lead":
                    self.assertEqual(lead, 75)
                    self.assertEqual(len(workers), 1)
                    self.assertEqual(timeout, 300)
                    self.assertIs(processes[-1], workers[0][0])
                    workers[0][1].write_text(SUCCESS)
                    def status(own, received):
                        return {"own_shares":own, "received":received, "tip":"t",
                                "side_height":own+received, "peers":1}
                    with mock.patch.object(TOR, "rpc", side_effect=[status(74,0), status(0,73),
                                                                   status(76,0), status(0,74)]):
                        self.assertIsNone(check())
                        return check()
                if label == "both patched xmrig RandomX v2 self-tests":
                    # No serial KAT wait may occur before the second worker launches.
                    self.assertEqual(len(workers), 2)
                    self.assertEqual(timeout, 300)
                    self.assertEqual(processes, [process for process, _ in workers])
                    for process, _ in workers:
                        process.log.write_text(SUCCESS)
                    self.assertFalse(check())  # stdout is not the oracle.
                    workers[1][1].write_text(FAILURE)
                    with self.assertRaises(TOR.XmrigSelfTestFailed):
                        check()  # A missing first log must not hide the second failure.
                    workers[0][1].write_text(SUCCESS)
                    workers[1][1].write_text(SUCCESS)
                    self.assertTrue(check())
                    return True
                return "127.0.0.1:12345"

            with mock.patch.object(TOR, "Process", side_effect=fake_process), \
                    mock.patch.object(TOR, "wait_for", side_effect=fake_wait), \
                    mock.patch.object(TOR, "stratum_rejections", return_value={}), \
                    mock.patch.object(TOR.selectors, "DefaultSelector", side_effect=MinersChecked), \
                    mock.patch.object(TOR.subprocess, "Popen", side_effect=AssertionError("no native execution")), \
                    mock.patch.object(TOR.socket, "create_connection", side_effect=AssertionError("no network")):
                with self.assertRaises(MinersChecked):
                    run.pool_stage()
            self.assertEqual(len(workers), 2)
            self.assertNotEqual(workers[0][1], workers[1][1])
            startup = run.result["miner_startup"]
            self.assertEqual(set(startup["launch_monotonic_ns"]), {"xmrig1", "xmrig2"})
            self.assertEqual(set(startup["kat_observed_monotonic_ns"]), {"xmrig1", "xmrig2"})
            if lead:
                snap = startup["pre_second_worker"]
                self.assertEqual([s["own_shares"] for s in snap["pools"]], [76, 0])
                self.assertEqual(snap["pools"][1]["received"], 74)
                self.assertLessEqual(startup["kat_observed_monotonic_ns"]["xmrig1"], snap["observed_monotonic_ns"])
                self.assertLessEqual(snap["observed_monotonic_ns"], startup["launch_monotonic_ns"]["xmrig2"])
            else:
                self.assertNotIn("pre_second_worker", startup)
                self.assertLessEqual(max(startup["launch_monotonic_ns"].values()),
                                     min(startup["kat_observed_monotonic_ns"].values()))


if __name__ == "__main__":
    unittest.main()
