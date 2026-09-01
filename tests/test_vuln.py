"""Testes das tools de análise de vulnerabilidades (nuclei, searchsploit/CVE)."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.findings import init_store
from src.gate import AuthorizationGate
from src.tools.registry import ToolRegistry
from src.tools.vuln import (
    build_vuln_tools,
    nuclei_tool,
    parse_nuclei_jsonl,
    record_nuclei_findings,
    search_cve_tool,
)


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


class TestNucleiParser(unittest.TestCase):
    def test_parses_jsonl(self):
        line = json.dumps({
            "template-id": "CVE-2024-3400",
            "info": {"name": "PAN RCE", "severity": "critical",
                     "classification": {"cve-id": ["CVE-2024-3400"]}},
            "matched-at": "https://1.2.3.4/x", "host": "1.2.3.4",
        })
        fs = parse_nuclei_jsonl(line)
        self.assertIsNotNone(fs)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["cve"], "CVE-2024-3400")
        self.assertEqual(f["host"], "1.2.3.4")
        self.assertEqual(f["name"], "PAN RCE")

    def test_empty_returns_empty_list(self):
        self.assertEqual(parse_nuclei_jsonl(""), [])

    def test_non_json_returns_none(self):
        self.assertIsNone(parse_nuclei_jsonl("isso não é json"))

    def test_host_fallback_from_matched_at(self):
        line = json.dumps({"template-id": "t", "info": {"name": "n", "severity": "low"},
                           "matched-at": "https://host.com/a"})
        fs = parse_nuclei_jsonl(line)
        self.assertIsNotNone(fs)
        self.assertEqual(fs[0]["host"], "host.com")


class TestNucleiRecording(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_records_findings(self):
        fs = [{"name": "PAN RCE", "template_id": "CVE-2024-3400", "severity": "critical",
               "cve": "CVE-2024-3400", "host": "1.2.3.4", "matched_at": "https://1.2.3.4/x"}]
        n = record_nuclei_findings(fs)
        self.assertEqual(n, 1)
        self.assertEqual(self.store.count(), 1)
        f = self.store.list_findings()[0]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["cve"], "CVE-2024-3400")
        self.assertEqual(f["host"], "1.2.3.4")
        self.assertEqual(f["source"], "nuclei")

    def test_nuclei_tool_records_to_store(self):
        line = json.dumps({"template-id": "t", "info": {"name": "achado", "severity": "high",
                          "classification": {"cve-id": ["CVE-2024-1"]}},
                          "matched-at": "http://h/", "host": "h"})
        with mock.patch("src.tools.vuln.subprocess.run", return_value=_fake_run(line)):
            out = nuclei_tool({"target": "h"})
        self.assertIn("1 achado", out)
        self.assertIn("HIGH", out)
        self.assertEqual(self.store.count(), 1)


if __name__ == "__main__":
    unittest.main()
