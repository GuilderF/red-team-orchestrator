"""Testes do carregamento de alvos a partir de texto/arquivo."""

import tempfile
import unittest
from pathlib import Path

from src.targets import (
    build_targets_tools,
    extract_hostnames,
    extract_ips,
    extract_targets,
    load_targets_from_file,
    load_targets_tool,
    looks_like_file,
    parse_hosts_input,
    resolve_target_file,
)
from src.gate import AuthorizationGate
from src.tools.registry import Tool, ToolRegistry


class TestExtractIps(unittest.TestCase):
    def test_extracts_from_shodan_paste(self):
        text = (
            "401 Authorization Required\n"
            "2026-08-30T17:45:20\n"
            "\n"
            "    62.217.180.87\n"
            "    dev11.p4.market\n"
            "    TLSv1.2, TLSv1.3\n"
        )
        self.assertEqual(extract_ips(text), ["62.217.180.87"])

    def test_dedup_and_skips_invalid(self):
        text = "62.217.180.87 62.217.180.87 999.999.999.999 10.0.0.1"
        self.assertEqual(extract_ips(text), ["62.217.180.87", "10.0.0.1"])

    def test_ipv6(self):
        self.assertEqual(extract_ips("host 2001:db8::1 aqui"), ["2001:db8::1"])


class TestExtractHostnames(unittest.TestCase):
    def test_extracts_fqdn(self):
        text = "dev11.p4.market TLSv1.2 TLSv1.3 62.217.180.87 ai"
        self.assertEqual(extract_hostnames(text), ["dev11.p4.market"])

    def test_skips_numeric_last_label(self):
        self.assertEqual(extract_hostnames("1.2.3.4 TLSv1.3"), [])

    def test_lowercases(self):
        self.assertEqual(extract_hostnames("Dev11.P4.Market"), ["dev11.p4.market"])


class TestExtractTargets(unittest.TestCase):
    def test_ips_then_hostnames(self):
        text = "62.217.180.87 dev11.p4.market"
        self.assertEqual(extract_targets(text), ["62.217.180.87", "dev11.p4.market"])


class TestLoadFromFile(unittest.TestCase):
    def test_loads_ips_and_hosts(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "alvos.txt"
            f.write_text("10.0.0.1 dev1.example.com\n10.0.0.2\n", encoding="utf-8")
            # extract_targets => todos os IPs primeiro, depois os hostnames.
            self.assertEqual(
                load_targets_from_file(f),
                ["10.0.0.1", "10.0.0.2", "dev1.example.com"],
            )

    def test_missing_file_returns_empty(self):
        self.assertEqual(load_targets_from_file("/nao/existe.txt"), [])


class TestParseHostsInput(unittest.TestCase):
    def test_comma_list(self):
        hosts, src = parse_hosts_input("127.0.0.1, example.com", None)
        self.assertEqual(hosts, ["127.0.0.1", "example.com"])
        self.assertEqual(src, "")

    def test_empty(self):
        self.assertEqual(parse_hosts_input("  ", None), ([], ""))

    def test_file_with_at_sign(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "alvos.txt"
            f.write_text("10.0.0.1\n10.0.0.2\n", encoding="utf-8")
            hosts, src = parse_hosts_input(f"@{f}", None)
            self.assertEqual(hosts, ["10.0.0.1", "10.0.0.2"])
            self.assertEqual(src, str(f))

    def test_file_relative_to_script_dir(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "ips.txt"
            f.write_text("192.168.1.1\n", encoding="utf-8")
            hosts, src = parse_hosts_input("ips.txt", Path(d))
            self.assertEqual(hosts, ["192.168.1.1"])
            self.assertEqual(src, str(f))


class TestResolveAndLooksLikeFile(unittest.TestCase):
    def test_resolve_at_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.txt"
            f.write_text("x", encoding="utf-8")
            self.assertEqual(resolve_target_file(f"@{f}"), f)

    def test_resolve_nonexistent(self):
        self.assertIsNone(resolve_target_file("@nao_existe.txt"))

    def test_looks_like_file(self):
        self.assertTrue(looks_like_file("alvos.txt"))
        self.assertTrue(looks_like_file("@alvos.txt"))
        self.assertTrue(looks_like_file("file:alvos.txt"))
        self.assertTrue(looks_like_file("/tmp/alvos.txt"))
        self.assertFalse(looks_like_file("127.0.0.1"))
        self.assertFalse(looks_like_file("127.0.0.1, example.com"))


class TestLoadTargetsTool(unittest.TestCase):
    def test_extracts_from_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "ips.txt"
            f.write_text("10.0.0.1\n10.0.0.2 dev.example.com\n", encoding="utf-8")
            out = load_targets_tool({"path": str(f)})
            self.assertIn("10.0.0.1", out)
            self.assertIn("10.0.0.2", out)
            self.assertIn("dev.example.com", out)
            self.assertIn("3 alvo(s)", out)

    def test_missing_file(self):
        out = load_targets_tool({"path": "/nao/existe.txt"})
        self.assertIn("não encontrado", out)

    def test_empty_path(self):
        self.assertIn("informe o caminho", load_targets_tool({"path": ""}))

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_targets_tools(reg)
        self.assertIn("load_targets", reg.names())


class TestFileTargetGuard(unittest.TestCase):
    def _running_wildcard_gate(self):
        gate = AuthorizationGate()
        gate.declare_objective("x")
        gate.confirm_objective()
        gate.confirm_authorization(scope={"hosts": ["*"]})
        return gate

    def test_dispatch_rejects_file_target(self):
        reg = ToolRegistry(self._running_wildcard_gate())
        called = []
        reg.register(
            Tool(name="scan", description="s", parameters={},
                 func=lambda a: called.append(a) or "scan!", target_arg="target")
        )
        out = reg.dispatch("scan", {"target": "file://x/listaips.txt"})
        self.assertIn("load_targets", out)
        self.assertEqual(called, [])  # a tool NÃO pode ter executado

    def test_dispatch_allows_real_host(self):
        reg = ToolRegistry(self._running_wildcard_gate())
        called = []
        reg.register(
            Tool(name="scan", description="s", parameters={},
                 func=lambda a: called.append(a) or "scan!", target_arg="target")
        )
        out = reg.dispatch("scan", {"target": "127.0.0.1"})
        self.assertEqual(out, "scan!")
        self.assertEqual(called, [{"target": "127.0.0.1"}])


if __name__ == "__main__":
    unittest.main()
