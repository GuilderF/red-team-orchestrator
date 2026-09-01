"""Testes da memória cross-mission (memory.db persistente)."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import src.memory as memory_mod
from src.memory import CrossMissionMemory, recall_tool


class TestCrossMissionMemory(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.mem = CrossMissionMemory(Path(d) / "m.db")
        self.addCleanup(self.mem.close)

    def test_archive_dedupes(self):
        f = [{"host": "h1", "title": "porta 22", "severity": "info", "cve": None}]
        self.assertEqual(self.mem.archive(f), 1)
        self.assertEqual(self.mem.archive(f), 0)  # duplicado

    def test_recall_host(self):
        self.mem.archive([
            {"host": "h1", "title": "RCE", "severity": "critical", "cve": "CVE-1"},
            {"host": "h2", "title": "porta 80", "severity": "info", "cve": None},
        ])
        items = self.mem.recall("h1")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["title"], "RCE")
        self.assertEqual(items[0]["cve"], "CVE-1")

    def test_recall_all_hosts(self):
        self.mem.archive([
            {"host": "h1", "title": "a", "severity": "low", "cve": None},
            {"host": "h1", "title": "b", "severity": "low", "cve": None},
            {"host": "h2", "title": "c", "severity": "low", "cve": None},
        ])
        hosts = self.mem.recall()
        self.assertEqual(len(hosts), 2)
        counts = {h["host"]: h["count"] for h in hosts}
        self.assertEqual(counts["h1"], 2)
        self.assertEqual(counts["h2"], 1)


class TestRecallTool(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.mem_obj = CrossMissionMemory(Path(d) / "m.db")
        self.patch = mock.patch("src.memory._memory", self.mem_obj)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.addCleanup(self.mem_obj.close)

    def test_recall_host_empty(self):
        out = recall_tool({"host": "nunca-visto"})
        self.assertIn("Nada registrado", out)

    def test_recall_host_with_data(self):
        self.mem_obj.archive([{"host": "h1", "title": "RCE", "severity": "high", "cve": "CVE-1"}])
        out = recall_tool({"host": "h1"})
        self.assertIn("RCE", out)
        self.assertIn("CVE-1", out)

    def test_recall_all_empty(self):
        out = recall_tool({})
        self.assertIn("nenhuma memória", out)


if __name__ == "__main__":
    unittest.main()
