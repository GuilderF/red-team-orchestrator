"""Testes das tools de análise de vulnerabilidades (nuclei, searchsploit/CVE)."""

import json
import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.registry import ToolRegistry
from src.tools.vuln import build_vuln_tools, nuclei_tool, search_cve_tool


def _fake_run(stdout="", stderr=""):
    return mock.Mock(stdout=stdout, stderr=stderr)


class TestNucleiTool(unittest.TestCase):
    def test_not_found(self):
        with mock.patch("src.tools.vuln.subprocess.run", side_effect=FileNotFoundError):
            out = nuclei_tool({"target": "127.0.0.1"})
        self.assertIn("não encontrado", out)

    def test_builds_command(self):
        with mock.patch("src.tools.vuln.subprocess.run", return_value=_fake_run("ok")) as m:
            out = nuclei_tool({"target": "127.0.0.1", "severity": "high,critical", "tags": "rce"})
        self.assertEqual(out, "ok")
        cmd = m.call_args[0][0]
        self.assertEqual(cmd[0], "nuclei")
        self.assertIn("-u", cmd)
        self.assertIn("127.0.0.1", cmd)
        self.assertIn("-severity", cmd)
        self.assertIn("high,critical", cmd)
        self.assertIn("-tags", cmd)
        self.assertIn("rce", cmd)

    def test_default_severity(self):
        with mock.patch("src.tools.vuln.subprocess.run", return_value=_fake_run("x")) as m:
            nuclei_tool({"target": "127.0.0.1"})
        cmd = m.call_args[0][0]
        self.assertIn("low,medium,high,critical", cmd)

    def test_empty_target(self):
        self.assertIn("informe o target", nuclei_tool({"target": ""}))


class TestSearchCveTool(unittest.TestCase):
    def test_cve_query_uses_cve_flag(self):
        with mock.patch("src.tools.vuln.subprocess.run", return_value=_fake_run("{}")) as m:
            search_cve_tool({"query": "CVE-2024-1234"})
        cmd = m.call_args[0][0]
        self.assertEqual(cmd[0], "searchsploit")
        self.assertIn("--cve", cmd)
        self.assertIn("CVE-2024-1234", cmd)

    def test_product_query_uses_title(self):
        with mock.patch("src.tools.vuln.subprocess.run", return_value=_fake_run("{}")) as m:
            search_cve_tool({"query": "nginx 1.18.0"})
        cmd = m.call_args[0][0]
        self.assertIn("-t", cmd)
        self.assertIn("nginx 1.18.0", cmd)

    def test_formats_json_results(self):
        payload = json.dumps({
            "SEARCH": "foo",
            "RESULTS_EXPLOIT": [
                {
                    "Title": "Foo - SQL Injection (CVE-2024-1)",
                    "EDB-ID": "12345",
                    "Type": "webapps",
                    "Platform": "php",
                    "CVE": "CVE-2024-1",
                }
            ],
        })
        with mock.patch("src.tools.vuln.subprocess.run", return_value=_fake_run(payload)):
            out = search_cve_tool({"query": "foo"})
        self.assertIn("CVE-2024-1", out)
        self.assertIn("SQL Injection", out)
        self.assertIn("EDB 12345", out)

    def test_no_results(self):
        payload = json.dumps({"SEARCH": "x", "RESULTS_EXPLOIT": []})
        with mock.patch("src.tools.vuln.subprocess.run", return_value=_fake_run(payload)):
            out = search_cve_tool({"query": "foo"})
        self.assertIn("nenhum resultado", out)

    def test_fallback_to_raw_on_bad_json(self):
        with mock.patch("src.tools.vuln.subprocess.run", return_value=_fake_run("não é json", "erro")):
            out = search_cve_tool({"query": "foo"})
        self.assertIn("não é json", out)

    def test_empty_query(self):
        self.assertIn("informe a consulta", search_cve_tool({"query": ""}))

    def test_not_found(self):
        with mock.patch("src.tools.vuln.subprocess.run", side_effect=FileNotFoundError):
            out = search_cve_tool({"query": "foo"})
        self.assertIn("searchsploit", out)
        self.assertIn("exploitdb", out)


class TestVulnToolsRegistered(unittest.TestCase):
    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_vuln_tools(reg)
        self.assertIn("nuclei_scan", reg.names())
        self.assertIn("search_cve", reg.names())


if __name__ == "__main__":
    unittest.main()
