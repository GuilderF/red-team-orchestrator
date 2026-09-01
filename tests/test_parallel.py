"""Testes do helper de paralelismo (scan_hosts_parallel)."""

import unittest

from src.gate import AuthorizationGate
from src.parallel import scan_hosts_parallel


def _running_gate():
    gate = AuthorizationGate()
    gate.declare_objective("x")
    gate.confirm_objective()
    gate.confirm_authorization(scope={"hosts": ["127.0.0.1"]})
    return gate


class TestScanHostsParallel(unittest.TestCase):
    def test_runs_all_hosts(self):
        calls = []

        def fake(host):
            calls.append(host)
            return f"scan {host}"

        res = scan_hosts_parallel(["a", "b", "c"], fake, max_workers=2)
        self.assertEqual(set(res), {"a", "b", "c"})
        self.assertEqual(res["a"], "scan a")
        self.assertEqual(sorted(calls), ["a", "b", "c"])

    def test_empty_hosts(self):
        self.assertEqual(scan_hosts_parallel([], lambda h: "x"), {})

    def test_runs_all_hosts_with_gate(self):
        def fake(host):
            return f"scan {host}"

        res = scan_hosts_parallel(["127.0.0.1", "10.0.0.5"], fake, gate=_running_gate())
        self.assertEqual(res["127.0.0.1"], "scan 127.0.0.1")
        self.assertEqual(res["10.0.0.5"], "scan 10.0.0.5")

    def test_tool_error_is_captured(self):
        def boom(host):
            raise RuntimeError("falhou")

        res = scan_hosts_parallel(["h1"], boom)
        self.assertIn("ERRO", res["h1"])


if __name__ == "__main__":
    unittest.main()
