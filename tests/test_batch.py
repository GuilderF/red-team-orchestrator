"""Testes da tool batch scan_hosts (paralelismo de scans determinísticos)."""

import unittest

import src.tools.batch as batch
from src.tools.batch import (
    _build_host_args,
    _digest,
    _parse_hosts,
    _SCANS,
    scan_hosts_tool,
)


class TestParseHosts(unittest.TestCase):
    def test_accepts_list_and_dedupes(self):
        self.assertEqual(_parse_hosts(["a", "b", "a"]), ["a", "b"])

    def test_accepts_string(self):
        self.assertEqual(_parse_hosts("a, b\nc"), ["a", "b", "c"])

    def test_empty(self):
        self.assertEqual(_parse_hosts(""), [])
        self.assertEqual(_parse_hosts(None), [])


class TestDigest(unittest.TestCase):
    def test_nmap_open_ports(self):
        out = "22/tcp open ssh\n80/tcp open http\n443/tcp open https"
        d = _digest("nmap_scan", out)
        self.assertIn("3 porta(s)", d)
        self.assertIn("22/tcp/ssh", d)

    def test_nmap_no_ports(self):
        self.assertIn("sem porta", _digest("nmap_scan", "All 1000 scanned ports are closed"))

    def test_other_scan_uses_first_line(self):
        self.assertEqual(_digest("http_probe", "HTTP/1.1 200 OK\nmais linhas"), "HTTP/1.1 200 OK")


class TestBuildHostArgs(unittest.TestCase):
    def test_target_kind(self):
        self.assertEqual(_build_host_args("nmap_scan", "1.2.3.4", {}), {"target": "1.2.3.4"})

    def test_nmap_extra_params(self):
        a = _build_host_args(
            "nmap_scan", "1.2.3.4", {"ports": "80,443", "service_detection": True}
        )
        self.assertEqual(a, {"target": "1.2.3.4", "ports": "80,443", "service_detection": True})

    def test_url_kind_scheme(self):
        self.assertEqual(
            _build_host_args("http_headers", "host.com", {"scheme": "https"}),
            {"url": "https://host.com"},
        )

    def test_domain_kind(self):
        self.assertEqual(_build_host_args("subfinder_enum", "x.com", {}), {"domain": "x.com"})


class TestScanHostsTool(unittest.TestCase):
    def test_executes_all_hosts_and_aggregates(self):
        calls = []

        def fake(args):
            calls.append(args["target"])
            return "22/tcp open ssh"

        orig = dict(_SCANS)
        _SCANS["nmap_scan"] = {"func": fake, "kind": "target", "label": "nmap"}
        try:
            out = scan_hosts_tool({"hosts": ["h1", "h2", "h3"], "scan": "nmap_scan"})
        finally:
            _SCANS.clear()
            _SCANS.update(orig)

        self.assertEqual(sorted(calls), ["h1", "h2", "h3"])
        self.assertIn("3 host(s)", out)
        for h in ("h1", "h2", "h3"):
            self.assertIn(f"[{h}]", out)
        self.assertIn("22/tcp/ssh", out)

    def test_unknown_scan(self):
        out = scan_hosts_tool({"hosts": ["h1"], "scan": "nmap_syn_scan"})
        self.assertIn("ERRO", out)

    def test_empty_hosts(self):
        self.assertIn("ERRO", scan_hosts_tool({"hosts": []}))


if __name__ == "__main__":
    unittest.main()
