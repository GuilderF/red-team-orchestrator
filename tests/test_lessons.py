"""Testes da memória cross-missão (lições aprendidas)."""

import tempfile
import unittest
from pathlib import Path

from src.findings import init_store
from src.lessons import (
    capture_lessons_from_findings,
    lessons_search_tool,
    record_lesson_tool,
)


class TestLessons(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_record_and_query(self):
        self.store.record_lesson("nginx", "T1190", "CVE-2021-23017", "confirmed", "RCE")
        rows = self.store.query_lessons(host_type="nginx")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cve"], "CVE-2021-23017")

    def test_capture_only_confirmed(self):
        findings = [
            {"host": "h", "service": "vsftpd", "cve": "CVE-2011-2523",
             "status": "confirmed", "title": "backdoor"},
            {"host": "h2", "service": "nginx", "cve": None,
             "status": "unverified", "title": "x"},
        ]
        n = capture_lessons_from_findings(findings)
        self.assertEqual(n, 1)
        self.assertEqual(len(self.store.list_lessons()), 1)

    def test_lessons_search_tool(self):
        record_lesson_tool({"host_type": "nginx", "cve": "CVE-2021-23017", "note": "RCE"})
        out = lessons_search_tool({"host_type": "nginx"})
        self.assertIn("nginx", out)
        self.assertIn("CVE-2021-23017", out)

    def test_lessons_search_empty(self):
        self.assertIn("nenhuma", lessons_search_tool({"host_type": "xyz"}))

    def test_record_lesson_missing_host_type(self):
        self.assertIn("ERRO", record_lesson_tool({}))
