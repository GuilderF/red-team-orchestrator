"""Testes das tools cve_lookup e lookup_exploit (funções de consulta mockadas)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.cve import build_cve_tools, cve_lookup_tool, lookup_exploit_tool
from src.tools.registry import ToolRegistry


def _fake_run(stdout="", stderr=""):
    return mock.Mock(stdout=stdout, stderr=stderr)


class TestCveLookupTool(unittest.TestCase):
    def test_cve_id_mode(self):
        fake = {
            "cve_id": "CVE-2024-0001", "description": "desc", "severity": "CRITICAL",
            "cvss": 9.8, "vector": "CVSS:3.1/x", "published": "2024-01-01",
        }
        with mock.patch("src.tools.cve.query_cve", return_value=fake):
            out = cve_lookup_tool({"cve_id": "CVE-2024-0001"})
        self.assertIn("CVE-2024-0001", out)
        self.assertIn("CRITICAL", out)

    def test_cve_id_missing(self):
        with mock.patch("src.tools.cve.query_cve", return_value=None):
            out = cve_lookup_tool({"cve_id": "CVE-9999-0000"})
        self.assertIn("não encontrado", out)

    def test_product_mode(self):
        rows = [
            {"cve_id": "CVE-2024-0001", "severity": "CRITICAL", "cvss": 9.8,
             "description": "x", "match": "exact"},
            {"cve_id": "CVE-2024-0002", "severity": "HIGH", "cvss": 7.5,
             "description": "y", "match": "range"},
        ]
        with mock.patch("src.tools.cve.query_by_product", return_value=rows):
            out = cve_lookup_tool({"product": "nginx", "version": "1.18.0"})
        self.assertIn("2 CVE(s)", out)
        self.assertIn("CVE-2024-0001", out)
        self.assertIn("exact", out)

    def test_no_args(self):
        self.assertIn("informe", cve_lookup_tool({}))

    def test_db_missing(self):
        with mock.patch("src.tools.cve.query_by_product", side_effect=FileNotFoundError("x")):
            out = cve_lookup_tool({"product": "nginx"})
        self.assertIn("ERRO", out)


class TestLookupExploitTool(unittest.TestCase):
    def test_lists_edb_and_path(self):
        results = [{"EDB-ID": "51996", "Title": "Palo Alto RCE", "Type": "remote",
                    "Platform": "linux", "Path": "/usr/share/exploitdb/exploits/51996.py"}]
        with mock.patch("src.tools.cve._searchsploit_for_cve", return_value=(results, None)):
            out = lookup_exploit_tool({"cve": "CVE-2024-3400"})
        self.assertIn("51996", out)
        self.assertIn("Palo Alto RCE", out)
        self.assertIn("arquivo local", out)
        self.assertIn("/usr/share/exploitdb/exploits/51996.py", out)

    def test_no_results(self):
        with mock.patch("src.tools.cve._searchsploit_for_cve", return_value=([], None)):
            out = lookup_exploit_tool({"cve": "CVE-9999-0000"})
        self.assertIn("nenhum exploit", out)

    def test_error_propagates(self):
        with mock.patch("src.tools.cve._searchsploit_for_cve", return_value=(None, "ERRO: searchsploit não encontrado.")):
            out = lookup_exploit_tool({"cve": "CVE-2024-3400"})
        self.assertIn("searchsploit não encontrado", out)

    def test_msf_included(self):
        with mock.patch("src.tools.cve._searchsploit_for_cve", return_value=([], None)), \
             mock.patch("src.tools.cve._msf_search", return_value="    exploit/linux/http/x"):
            out = lookup_exploit_tool({"cve": "CVE-2024-3400", "include_msf": True})
        self.assertIn("Metasploit", out)
        self.assertIn("exploit/linux/http/x", out)

    def test_empty_cve(self):
        self.assertIn("informe o 'cve'", lookup_exploit_tool({}))


class TestCveToolsRegistered(unittest.TestCase):
    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_cve_tools(reg)
        self.assertIn("cve_lookup", reg.names())
        self.assertIn("lookup_exploit", reg.names())


if __name__ == "__main__":
    unittest.main()
