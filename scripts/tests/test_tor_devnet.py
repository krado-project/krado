"""Lightweight observer/control tests; no Tor process, miner, proof or external network."""
import importlib.util
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tor_devnet", Path(__file__).resolve().parents[1] / "tor-devnet.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ObserverTests(unittest.TestCase):
    def test_header_prefix_uses_protocol_varints(self):
        # v1, height253 (fd01), timestamp127, a complete parent hash.
        self.assertEqual(module.job_parent("01fd017f" + "a5" * 32), (253, "a5" * 32))
        for data in ["", "00", "0180", "01" + "80" * 10]:
            with self.assertRaises(RuntimeError):
                module.job_parent(data)

    def test_control_data_block_and_cookie_authentication(self):
        with tempfile.TemporaryDirectory() as directory:
            run = module.Run.__new__(module.Run)
            run.tor_dir = Path(directory)
            cookie = bytes(range(32))
            (run.tor_dir / "cookie").write_bytes(cookie)
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)
            run.control = "127.0.0.1:" + str(listener.getsockname()[1])
            observed = []
            def controller():
                with listener.accept()[0] as stream:
                    stream.settimeout(5)
                    file = stream.makefile("rb")
                    observed.append(file.readline())
                    stream.sendall(b"250 OK\r\n")
                    observed.append(file.readline())
                    stream.sendall(b"250+config-text=\r\nHiddenServicePort 28480 127.0.0.1:4567\r\n..dot\r\n.\r\n250 OK\r\n")
            thread = threading.Thread(target=controller)
            thread.start()
            reply = run.control_command("GETINFO config-text")
            thread.join(timeout=5)
            listener.close()
            self.assertFalse(thread.is_alive())
            self.assertEqual(observed, [b"AUTHENTICATE " + cookie.hex().encode() + b"\r\n", b"GETINFO config-text\r\n"])
            self.assertIn("HiddenServicePort 28480 127.0.0.1:4567", reply)
            self.assertIn("\n.dot\n", reply)

    def test_dag_counts_uncle_and_unreferenced_share_separately(self):
        identifier = lambda n: f"{n+1:064x}"
        rows = []
        for height in range(25):
            rows.append({"id":identifier(height), "record_sha3":str(height),
                         "parent":identifier(height-1) if height else "00"*32,
                         "uncles":[identifier(100)] if height == 14 else [],
                         "side_height":height, "timestamp":height*30})
        for index,height in [(100,13),(101,14)]:
            rows.append({"id":identifier(index), "record_sha3":str(index), "parent":identifier(height-1),
                         "uncles":[], "side_height":height, "timestamp":height*30})
        arrivals = [{"pool":pool, "at_ns":record["timestamp"]*1_000_000_000 + pool*100_000_000,
                     "record_sha3":record["record_sha3"]} for record in rows for pool in [1,2]]
        status = {"tip":identifier(24), "orphans":0}
        other_status = {"tip":identifier(23), "orphans":0}
        absent = {"tip":None, "orphans":0}
        samples = [{"at_ns":at, "pools":[status,other], "nodes":[{"tip":"main"}]}
                   for at, other in [(0, absent), (300_000_000_000, status), (3_600_000_000_000, other_status)]]
        report = module.summarize_pools(samples, arrivals, [rows,rows], [])
        self.assertEqual(report["share_chain_reference_pool"], 1)
        self.assertEqual(report["share_tip_samples_total"], 3)
        self.assertEqual(report["share_tip_samples_comparable"], 2)
        self.assertEqual(report["share_tip_samples_equal"], 1)
        self.assertIs(report["share_tip_final_equal"], False)
        self.assertEqual(report["canonical"], 25)
        self.assertEqual(report["included_uncles"], 1)
        self.assertEqual(report["outside_final_ancestry_and_uncles"], 1)
        self.assertEqual(report["steady_stored_shares"], 8)
        self.assertEqual(report["steady_uncle_fraction"]["count"], 1)
        self.assertEqual(report["steady_unreferenced_fraction"]["count"], 1)
        self.assertEqual(report["stored_observation_delay_ms"]["median"], 100)
        self.assertEqual(report["steady_share_interval_seconds"]["mean"], 30)

    def test_partial_control_file_never_selects_a_port_prefix(self):
        for text in ["", "PORT=", "PORT=127.0.0.1:", "PORT=127.0.0.1:12"]:
            self.assertIsNone(module.control_address(text))
        self.assertEqual(module.control_address("PORT=127.0.0.1:12345\n"), "127.0.0.1:12345")
        self.assertEqual(module.control_address("PORT=127.0.0.1:65535\r\n"), "127.0.0.1:65535")
        for text in ["xPORT=127.0.0.1:123\n", "PORT=127.0.0.1:0\n",
                     "PORT=127.0.0.1:65536\n", "PORT=0.0.0.0:123\n"]:
            self.assertIsNone(module.control_address(text))

    def test_job_lag_uses_own_node_rpc_intervals(self):
        ms = 1_000_000
        samples = [
            {"nodes":[{"tip":"old"},{"tip":"old"}], "node_observations":[
                {"request_started_ns":10*ms,"response_finished_ns":80*ms},
                {"request_started_ns":90*ms,"response_finished_ns":110*ms}]},
            {"nodes":[{"tip":"new"},{"tip":"old"}], "node_observations":[
                {"request_started_ns":200*ms,"response_finished_ns":400*ms},
                {"request_started_ns":500*ms,"response_finished_ns":600*ms}]},
        ]
        jobs = [{"pool":1,"parent":"new","at_ns":9700*ms},  # refresh, not a new tip
                {"pool":1,"parent":"new","at_ns":700*ms},
                {"pool":1,"parent":"new","at_ns":5*ms},  # predates the plausible window
                {"pool":2,"parent":"new","at_ns":700*ms},
                {"pool":1,"parent":"old","at_ns":700*ms}]
        self.assertEqual(module.observed_job_lags(samples,jobs),
                         [{"pool":1,"lo_ms":300,"hi_ms":690}])
        # Seeing an old tip again after a reorg gives no unambiguous activation interval.
        samples.append({"nodes":[{"tip":"old"},{"tip":"old"}], "node_observations":[
            {"request_started_ns":800*ms,"response_finished_ns":900*ms},
            {"request_started_ns":910*ms,"response_finished_ns":920*ms}]})
        self.assertEqual(module.observed_job_lags(samples,[{"pool":1,"parent":"old","at_ns":1000*ms}]), [])

    def test_node_creation_requires_a_closed_owned_peer(self):
        run = module.Run.__new__(module.Run)
        run.hosts = {"node1":"fixture.onion"}
        for peer in [None,"", "not-owned"]:
            with self.assertRaisesRegex(RuntimeError,"exclusive peer"):
                run.node(1,peer)

    def test_pool_control_modes_match_direction_and_pin_loopback(self):
        from argparse import Namespace
        run = module.Run.__new__(module.Run)
        run.args = Namespace(pool_transport="loopback")
        self.assertEqual(run.pool_p2p_args(1, None), ["--closed", "--listen", "127.0.0.1:0"])
        self.assertEqual(run.pool_p2p_args(2, "127.0.0.1:3377"),
                         ["--closed", "--listen", "127.0.0.1:0", "--peer", "127.0.0.1:3377"])
        for peer in (None, "0.0.0.0:3377", "127.0.0.1:0", "127.0.0.1:65536", "example.org:3377"):
            with self.assertRaisesRegex(RuntimeError, "pool peer|port is out of range"):
                run.pool_p2p_args(2, peer)
        run.args.pool_transport = "onion"
        run.socks = "127.0.0.1:1080"
        run.hosts = {"pool1":"first.onion", "pool2":"second.onion"}
        self.assertNotIn("--peer", run.pool_p2p_args(1, None))
        onion = run.pool_p2p_args(2, None)
        self.assertEqual(onion[-2:], ["--peer", "first.onion:28485"])
        self.assertNotIn("--listen", onion)
        self.assertIn("--closed", onion)

    def test_run_directory_cannot_be_reused(self):
        from argparse import Namespace
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileExistsError):
                module.Run(Namespace(run_dir=Path(directory)))
        with self.assertRaises(RuntimeError):
            module.tuple_address("0.0.0.0:9000")


if __name__ == "__main__":
    unittest.main()
