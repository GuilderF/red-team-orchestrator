"""Testes de evidência/verificação de achados e dos campos status/evidence."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.findings import init_store
from src.gate import AuthorizationGate
from src.tools.evidence import (
    build_evidence_tools,
    capture_evidence_tool,
    verify_finding_tool,
)
from src.tools.registry import ToolRegistry


class TestFindingsStatusEvidence(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_default_status_open(self):
        self.store.add_finding("h1", "porta aberta", finding_type="open_port", port="80")
        f = self.store.list_findings()[0]
        self.assertEqual(f["status"], "open")
        self.assertIsNone(f["evidence"])

    def test_set_status_and_evidence(self):
        self.store.add_finding("h1", "porta aberta", finding_type="open_port", port="80", cve="CVE-1")
        self.assertEqual(self.store.set_status("h1", "porta aberta", "confirmed", "CVE-1"), 1)
        self.assertEqual(self.store.attach_evidence("h1", "porta aberta", "/tmp/e.txt"), 1)
        f = self.store.list_findings()[0]
        self.assertEqual(f["status"], "confirmed")
        self.assertEqual(f["evidence"], "/tmp/e.txt")

    def test_report_shows_status_and_evidence(self):
        self.store.add_finding("h1", "RCE", severity="critical")
        self.store.set_status("h1", "RCE", "confirmed")
        self.store.attach_evidence("h1", "RCE", "/tmp/e.txt")
        r = self.store.report()
        self.assertIn("[confirmed]", r)
        self.assertIn("evidência: /tmp/e.txt", r)


class TestCaptureEvidence(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)
        self.evdir = Path(d) / "evidence"
        self.patch_evdir = mock.patch("src.tools.evidence.EVIDENCE_DIR", self.evdir)
        self.patch_evdir.start()
        self.addCleanup(self.patch_evdir.stop)

    def test_captures_and_links(self):
        self.store.add_finding("h1", "admin exposto", severity="medium")
        fake = mock.Mock(stdout="HTTP/1.1 200 OK\r\n\r\n<html>admin</html>", stderr="")
        with mock.patch("src.tools.evidence.subprocess.run", return_value=fake):
            out = capture_evidence_tool(
                {"url": "http://h1/admin", "host": "h1", "title": "admin exposto"}
            )
        self.assertIn("Evidência salva em", out)
        files = list(self.evdir.glob("*.txt"))
        self.assertEqual(len(files), 1)
        f = self.store.list_findings()[0]
        self.assertEqual(f["evidence"], str(files[0]))

    def test_missing_url(self):
        self.assertIn("ERRO", capture_evidence_tool({}))


class TestVerifyFinding(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_open_port_confirmed(self):
        self.store.add_finding("h1", "ssh aberto em 22/tcp", finding_type="open_port", port="22")
        fake = mock.Mock(stdout="22/tcp open ssh", stderr="")
        with mock.patch("src.tools.evidence.subprocess.run", return_value=fake):
            out = verify_finding_tool({"host": "h1", "title": "ssh aberto em 22/tcp"})
        self.assertIn("CONFIRMADO", out)
        self.assertEqual(self.store.list_findings()[0]["status"], "confirmed")

    def test_confirm_persists_evidence(self):
        self.store.add_finding("h1", "ssh aberto em 22/tcp", finding_type="open_port", port="22")
        fake = mock.Mock(stdout="22/tcp open ssh", stderr="")
        with mock.patch("src.tools.evidence.subprocess.run", return_value=fake):
            verify_finding_tool({"host": "h1", "title": "ssh aberto em 22/tcp"})
        f = self.store.list_findings()[0]
        self.assertEqual(f["status"], "confirmed")
        self.assertTrue(f["evidence"])

    def test_open_port_refuted(self):
        self.store.add_finding("h1", "http aberto em 80/tcp", finding_type="open_port", port="80")
        fake = mock.Mock(stdout="80/tcp closed http", stderr="")
        with mock.patch("src.tools.evidence.subprocess.run", return_value=fake):
            out = verify_finding_tool({"host": "h1", "title": "http aberto em 80/tcp"})
        self.assertIn("REFUTADO", out)
        self.assertEqual(self.store.list_findings()[0]["status"], "refuted")

    def test_cve_confirmed(self):
        self.store.add_finding("h1", "PAN RCE", finding_type="nuclei", cve="CVE-2024-3400", severity="critical")
        line = json.dumps({
            "template-id": "CVE-2024-3400",
            "info": {"name": "PAN RCE", "severity": "critical",
                     "classification": {"cve-id": ["CVE-2024-3400"]}},
            "matched-at": "https://h1/", "host": "h1",
        })
        fake = mock.Mock(stdout=line, stderr="")
        with mock.patch("src.tools.evidence.subprocess.run", return_value=fake):
            out = verify_finding_tool({"host": "h1", "title": "PAN RCE"})
        self.assertIn("CONFIRMADO", out)
        self.assertEqual(self.store.list_findings()[0]["status"], "confirmed")

    def test_missing_finding(self):
        self.assertIn("não está na base", verify_finding_tool({"host": "h1", "title": "x"}))

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_evidence_tools(reg)
        self.assertIn("capture_evidence", reg.names())
        self.assertIn("verify_finding", reg.names())


if __name__ == "__main__":
    unittest.main()
