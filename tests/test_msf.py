"""Testes das tools de Metasploit (msf_search, msf_run, msf_resource)."""

import unittest
from pathlib import Path
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.registry import ToolRegistry
from src.tools.msf import (
    _clean,
    build_msf_tools,
    msf_resource_tool,
    msf_run_tool,
    msf_search_tool,
)


def _fake_run(stdout="", stderr=""):
    return mock.Mock(stdout=stdout, stderr=stderr)


class TestMsfSearch(unittest.TestCase):
    def test_builds_command(self):
        with mock.patch("src.tools.msf.subprocess.run", return_value=_fake_run("x")) as m:
            msf_search_tool({"query": "log4shell"})
        cmd = m.call_args[0][0]
        self.assertEqual(cmd[0], "msfconsole")
        self.assertIn("-q", cmd)
        self.assertIn("-x", cmd)
        self.assertIn("search log4shell", cmd[-1])
        self.assertIn("exit", cmd[-1])

    def test_empty_query(self):
        self.assertIn("informe a consulta", msf_search_tool({"query": ""}))

    def test_not_found(self):
        with mock.patch("src.tools.msf.subprocess.run", side_effect=FileNotFoundError):
            out = msf_search_tool({"query": "x"})
        self.assertIn("msfconsole", out)


class TestMsfRun(unittest.TestCase):
    def test_builds_command(self):
        with mock.patch("src.tools.msf.subprocess.run", return_value=_fake_run("ok")) as m:
            msf_run_tool({"commands": "use exploit/x; run"})
        cmd = m.call_args[0][0]
        self.assertEqual(cmd[0], "msfconsole")
        self.assertIn("use exploit/x; run", cmd[-1])
        self.assertIn("exit", cmd[-1])

    def test_empty_commands(self):
        self.assertIn("informe os comandos", msf_run_tool({"commands": ""}))


class TestMsfResource(unittest.TestCase):
    def test_writes_rc_and_runs(self):
        with mock.patch(
            "src.tools.msf.subprocess.run", return_value=_fake_run("session opened")
        ) as m:
            out = msf_resource_tool({"script": "use exploit/x\nrun"})
        self.assertIn("session opened", out)
        cmd = m.call_args[0][0]
        self.assertIn("-r", cmd)
        self.assertTrue(cmd[-1].endswith(".rc"))
        # o resource script temporário é removido após a execução
        self.assertFalse(Path(cmd[-1]).exists())

    def test_empty_script(self):
        self.assertIn("informe o conteúdo", msf_resource_tool({"script": ""}))


class TestClean(unittest.TestCase):
    def test_strips_ansi(self):
        out = _clean("\x1b[32m[+] ok\x1b[0m\n")
        self.assertIn("[+] ok", out)
        self.assertNotIn("\x1b[32m", out)

    def test_normalizes_carriage_return(self):
        out = _clean("a\rb")
        self.assertIn("a\nb", out)


class TestMsfRegistered(unittest.TestCase):
    def test_registered_and_host_scan(self):
        reg = ToolRegistry(AuthorizationGate())
        build_msf_tools(reg)
        for n in ("msf_search", "msf_run", "msf_resource"):
            self.assertIn(n, reg.names())
        self.assertEqual(reg._tools["msf_run"].host_scan_args, ["commands"])
        self.assertEqual(reg._tools["msf_resource"].host_scan_args, ["script"])


if __name__ == "__main__":
    unittest.main()
