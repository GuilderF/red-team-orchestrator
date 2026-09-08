"""Testes do findings store e das tools de registro/relatório."""

import tempfile
import unittest
from pathlib import Path

from src.findings import FindingsStore, init_store
from src.gate import AuthorizationGate
from src.tools.findings import (
    build_findings_tools,
    list_findings_tool,
    progress_tool,
    record_finding_tool,
    report_findings_tool,
)
from src.tools.network import _record_nmap_ports
from src.tools.registry import ToolRegistry


class TestFindingsStore(unittest.TestCase):
    def _store(self):
        d = tempfile.mkdtemp()
        s = FindingsStore(Path(d) / "f.db")
        self.addCleanup(s.close)
        return s

    def test_add_and_dedupe(self):
        s = self._store()
        i1 = s.add_finding("h1", "porta aberta", finding_type="open_port", port="22", severity="info")
        i2 = s.add_finding("h1", "porta aberta", finding_type="open_port", port="22", severity="info")
        self.assertIsNotNone(i1)
        self.assertIsNone(i2)
        self.assertEqual(s.count(), 1)

    def test_report_groups_and_sorts(self):
        s = self._store()
        s.add_finding("h1", "baixo", severity="low")
        s.add_finding("h2", "alto", severity="high")
        s.add_finding("h1", "critico", severity="critical")
        r = s.report()
        self.assertIn("[h1]", r)
        self.assertIn("[h2]", r)
        self.assertLess(r.index("critico"), r.index("baixo"))

    def test_report_empty(self):
        s = self._store()
        self.assertIn("nenhum achado", s.report())

    def test_report_verdict(self):
        s = self._store()
        s.add_finding("h1", "RCE crítica", severity="critical")
        s.add_finding("h2", "porta aberta", severity="info")
        r = s.report()
        self.assertIn("VULNERÁVEL", r)
        self.assertIn("SEM VULNERABILIDADE CRÍTICA", r)

    def test_report_verdict_excludes_unverified(self):
        s = self._store()
        s.add_finding("h1", "RCE não verificada", severity="critical", status="unverified")
        r = s.report()
        self.assertIn("SEM VULNERABILIDADE CRÍTICA", r)
        self.assertIn("0 host(s) VULNERÁVEL(is)", r)

    def test_report_verdict_excludes_refuted(self):
        s = self._store()
        s.add_finding("h1", "RCE refutada", severity="critical", status="refuted")
        r = s.report()
        self.assertIn("SEM VULNERABILIDADE CRÍTICA", r)
        self.assertIn("0 host(s) VULNERÁVEL(is)", r)

    def test_report_includes_clean_target(self):
        s = self._store()
        s.set_targets(["h1", "h2"])
        s.add_finding("h1", "RCE", severity="high")
        r = s.report()
        self.assertIn("[h2] — nenhum achado", r)
        self.assertIn("NENHUMA VULNERABILIDADE", r)

    def test_clear(self):
        s = self._store()
        s.add_finding("h1", "x")
        s.clear()
        self.assertEqual(s.count(), 0)

    def test_report_includes_cvss(self):
        from unittest import mock
        s = self._store()
        s.add_finding("h1", "RCE", cve="CVE-2024-6387", severity="critical")
        with mock.patch("src.cve_db.query_cve",
                        return_value={"cvss": 9.8, "severity": "critical"}):
            r = s.report()
        self.assertIn("CVE-2024-6387", r)
        self.assertIn("CVSS 9.8", r)


class TestFindingsTools(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_record_finding(self):
        out = record_finding_tool({"host": "h1", "title": "CVE-2024-1",
                                   "cve": "CVE-2024-1", "severity": "high"})
        self.assertIn("registrado", out)

    def test_record_finding_missing_args(self):
        self.assertIn("ERRO", record_finding_tool({}))

    def test_record_finding_unverified(self):
        record_finding_tool({"host": "h1", "title": "RCE", "severity": "critical"})
        f = self.store.list_findings()[0]
        self.assertEqual(f["status"], "unverified")

    def test_record_finding_duplicate(self):
        record_finding_tool({"host": "h1", "title": "x"})
        out = record_finding_tool({"host": "h1", "title": "x"})
        self.assertIn("duplicado", out)

    def test_report_findings(self):
        record_finding_tool({"host": "h1", "title": "achado A", "severity": "medium"})
        out = report_findings_tool({})
        self.assertIn("achado A", out)
        self.assertIn("[h1]", out)

    def test_list_findings_tool(self):
        record_finding_tool({"host": "h1", "title": "porta 22 ssh", "severity": "info"})
        out = list_findings_tool({"host": "h1"})
        self.assertIn("ssh", out)
        self.assertIn("h1", out)

    def test_list_findings_tool_empty(self):
        out = list_findings_tool({"host": "h9"})
        self.assertIn("nenhum achado", out)
        self.assertIn("h9", out)

    def test_list_findings_tool_all_hosts(self):
        record_finding_tool({"host": "h1", "title": "porta 80 http", "severity": "low"})
        record_finding_tool({"host": "h2", "title": "cve x", "severity": "high"})
        out = list_findings_tool({})
        self.assertIn("h1", out)
        self.assertIn("h2", out)

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_findings_tools(reg)
        self.assertIn("record_finding", reg.names())
        self.assertIn("report_findings", reg.names())
        self.assertIn("list_findings", reg.names())


class TestNmapRecord(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_records_open_ports_only(self):
        out = (
            "PORT     STATE SERVICE VERSION\n"
            "22/tcp   open  ssh     OpenSSH 8.9p1\n"
            "80/tcp   open  http    nginx\n"
            "443/tcp  closed https\n"
        )
        _record_nmap_ports("192.168.1.10", out)
        self.assertEqual(self.store.count(), 2)
        titles = [f["title"] for f in self.store.list_findings()]
        self.assertIn("ssh aberto em 22/tcp", titles)
        self.assertIn("http aberto em 80/tcp", titles)


class TestTargetsProgress(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_targets_and_pending(self):
        self.store.set_targets(["h1", "h2", "h3"])
        self.assertEqual(self.store.targets(), ["h1", "h2", "h3"])
        self.assertEqual(self.store.pending_targets(), ["h1", "h2", "h3"])
        self.store.add_finding("h1", "porta aberta")
        self.assertEqual(self.store.pending_targets(), ["h2", "h3"])

    def test_progress_tool(self):
        self.store.set_targets(["h1", "h2"])
        self.store.add_finding("h1", "x")
        out = progress_tool({})
        self.assertIn("1/2", out)
        self.assertIn("h2", out)

    def test_progress_no_targets(self):
        self.assertIn("Nenhum alvo", progress_tool({}))

    def test_progress_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_findings_tools(reg)
        self.assertIn("progress", reg.names())


if __name__ == "__main__":
    unittest.main()
