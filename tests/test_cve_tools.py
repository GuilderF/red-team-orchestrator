"""Testes das tools cve_lookup e lookup_exploit (funções de consulta mockadas)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.cve import (
    _edb_path,
    build_cve_tools,
    confirm_cve_tool,
    cve_lookup_tool,
    draft_exploit_tool,
    fetch_exploit_tool,
    lookup_exploit_tool,
    version_cve_scan_tool,
)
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

    def test_filters_null_severity_when_scored(self):
        rows = [{"cve_id": f"CVE-2024-{i:04d}", "severity": "HIGH", "cvss": 7.0,
                 "description": "x", "match": "exact", "range": ""} for i in range(6)]
        rows.append({"cve_id": "CVE-1999-0001", "severity": None, "cvss": None,
                     "description": "antigo", "match": "exact", "range": ""})
        with mock.patch("src.tools.cve.query_by_product", return_value=rows):
            out = cve_lookup_tool({"product": "nginx"})
        self.assertIn("6 CVE(s)", out)
        self.assertNotIn("CVE-1999-0001", out)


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
        self.assertIn("confirm_cve", reg.names())
        self.assertIn("version_cve_scan", reg.names())


class TestConfirmCve(unittest.TestCase):
    def _findings(self):
        return [{"template_id": "CVE-2021-23017", "name": "nginx resolver",
                 "severity": "high", "cve": "CVE-2021-23017", "host": "1.2.3.4",
                 "matched_at": "http://1.2.3.4/"}]

    def test_confirmed(self):
        with mock.patch("src.tools.cve.run_nuclei", return_value=(self._findings(), None)), \
             mock.patch("src.tools.cve.record_nuclei_findings", return_value=1):
            out = confirm_cve_tool({"cve": "CVE-2021-23017", "target": "1.2.3.4"})
        self.assertIn("CONFIRMADO", out)

    def test_not_confirmed(self):
        with mock.patch("src.tools.cve.run_nuclei", return_value=([], None)):
            out = confirm_cve_tool({"cve": "CVE-2021-23017", "target": "1.2.3.4"})
        self.assertIn("NÃO confirmado", out)

    def test_invalid_cve(self):
        out = confirm_cve_tool({"cve": "abc", "target": "1.2.3.4"})
        self.assertIn("CVE-ID", out)

    def test_missing_args(self):
        self.assertIn("informe", confirm_cve_tool({}))


class TestVersionCveScan(unittest.TestCase):
    def test_lists_and_confirms(self):
        rows = [
            {"cve_id": "CVE-2024-0001", "severity": "CRITICAL", "cvss": 9.8,
             "description": "x", "match": "exact", "range": "1.18.0"},
            {"cve_id": "CVE-2024-0002", "severity": "HIGH", "cvss": 7.5,
             "description": "y", "match": "range", "range": "< 1.18.0"},
        ]
        findings = [{"cve": "CVE-2024-0001", "name": "x", "severity": "critical",
                     "template_id": "CVE-2024-0001", "host": "1.2.3.4", "matched_at": "u"}]
        with mock.patch("src.tools.cve.query_by_product", return_value=rows), \
             mock.patch("src.tools.cve.run_nuclei", return_value=(findings, None)), \
             mock.patch("src.tools.cve.record_nuclei_findings", return_value=1):
            out = version_cve_scan_tool({"target": "1.2.3.4", "product": "nginx", "version": "1.18.0"})
        self.assertIn("2 CVE(s)", out)
        self.assertIn("CONFIRMADO", out)
        self.assertIn("candidato", out)
        self.assertIn("afeta", out)

    def test_no_candidates(self):
        with mock.patch("src.tools.cve.query_by_product", return_value=[]):
            out = version_cve_scan_tool({"target": "1.2.3.4", "product": "naoexiste"})
        self.assertIn("Nenhum CVE", out)

    def test_missing_args(self):
        self.assertIn("informe", version_cve_scan_tool({}))


class TestEdbPath(unittest.TestCase):
    def test_found(self):
        proc = mock.Mock(stdout="/usr/share/exploitdb/exploits/unix/remote/49757.py\n", stderr="")
        with mock.patch("src.tools.cve.os.path.isdir", return_value=True), \
             mock.patch("src.tools.cve.subprocess.run", return_value=proc):
            self.assertEqual(_edb_path("49757"),
                             "/usr/share/exploitdb/exploits/unix/remote/49757.py")

    def test_not_found(self):
        proc = mock.Mock(stdout="", stderr="")
        with mock.patch("src.tools.cve.os.path.isdir", return_value=True), \
             mock.patch("src.tools.cve.subprocess.run", return_value=proc):
            self.assertIsNone(_edb_path("999999"))


class TestFetchExploit(unittest.TestCase):
    def test_by_edb(self):
        src = "#!/usr/bin/python\nprint('backdoor')\n"
        with mock.patch("src.tools.cve._edb_path", return_value="/tmp/49757.py"), \
             mock.patch("builtins.open", mock.mock_open(read_data=src)):
            out = fetch_exploit_tool({"edb_id": "49757"})
        self.assertIn("backdoor", out)

    def test_by_cve(self):
        rows = [{"EDB-ID": "49757", "Title": "x", "Type": "remote", "Platform": "unix",
                 "Path": "/tmp/49757.py"}]
        with mock.patch("src.tools.cve._searchsploit_for_cve", return_value=(rows, None)), \
             mock.patch("builtins.open", mock.mock_open(read_data="print('x')\n")):
            out = fetch_exploit_tool({"cve": "CVE-2011-2523"})
        self.assertIn("print('x')", out)

    def test_missing(self):
        with mock.patch("src.tools.cve._edb_path", return_value=None):
            self.assertIn("não encontrado", fetch_exploit_tool({"edb_id": "1"}))

    def test_missing_args(self):
        self.assertIn("informe", fetch_exploit_tool({}))


class TestLookupExploitFunctional(unittest.TestCase):
    def test_mentions_fetch(self):
        rows = [{"EDB-ID": "49757", "Title": "vsftpd backdoor", "Type": "remote",
                 "Platform": "unix", "Path": "/tmp/49757.py"}]
        with mock.patch("src.tools.cve._searchsploit_for_cve", return_value=(rows, None)):
            out = lookup_exploit_tool({"cve": "CVE-2011-2523"})
        self.assertIn("fetch_exploit", out)
        self.assertIn("49757", out)


class TestDraftExploitCoder(unittest.TestCase):
    def test_build_cve_tools_accepts_coder(self):
        reg = ToolRegistry(AuthorizationGate())
        build_cve_tools(reg, coder_llm=mock.Mock(), gate=AuthorizationGate())
        self.assertIn("draft_exploit", reg.names())

    def test_draft_exploit_no_coder_writes_skeleton(self):
        with mock.patch("src.tools.cve.query_cve", return_value=None), \
             mock.patch("src.tools.cve._searchsploit_for_cve", return_value=([], None)):
            out = draft_exploit_tool({"cve": "CVE-2024-0000"})
        self.assertIn("esqueleto", out.lower())


if __name__ == "__main__":
    unittest.main()
