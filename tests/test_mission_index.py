"""Testes do índice full-text sobre os logs de missão (mission_search)."""

import json
import tempfile
import unittest
from pathlib import Path

from src.mission_index import MissionIndex


class TestMissionIndex(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.logs = Path(self.tmp)
        (self.logs / "a.json").write_text(json.dumps({
            "objective": "enumerar portas em 192.168.15.25",
            "final": "encontrei postgresql na 5432",
            "report": "host VULNERÁVEL",
        }))
        (self.logs / "b.json").write_text(json.dumps({
            "objective": "auditar binário nginx",
            "final": "sem canary",
        }))

    def test_search_finds_mission(self):
        idx = MissionIndex(self.logs)
        hits = idx.search("postgresql")
        self.assertEqual(len(hits), 1)
        self.assertIn("192.168.15.25", hits[0]["objective"])

    def test_search_no_match(self):
        idx = MissionIndex(self.logs)
        self.assertEqual(idx.search("zzz_nao_existe"), [])

    def test_search_empty_query(self):
        idx = MissionIndex(self.logs)
        self.assertEqual(idx.search(""), [])

    def test_search_indexes_steps(self):
        # O termo aparece SÓ no tool_result (steps), não em objective/final/report.
        (self.logs / "c.json").write_text(json.dumps({
            "objective": "scan rede",
            "final": "concluído",
            "steps": [
                {"tool_calls": [{"name": "nmap_scan", "arguments": "target=10.0.0.99"}],
                 "tool_results": [{"name": "nmap_scan", "output": "porta 22 aberta banner OpenSSH"}]}
            ],
        }))
        idx = MissionIndex(self.logs)
        hits = idx.search("OpenSSH")
        self.assertEqual(len(hits), 1)
        self.assertIn("scan rede", hits[0]["objective"])


if __name__ == "__main__":
    unittest.main()
