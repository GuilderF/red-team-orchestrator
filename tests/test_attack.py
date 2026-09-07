"""Testes do attack graph / path scoring (attack_paths)."""

import tempfile
import unittest
from pathlib import Path

from src.findings import init_store
from src.gate import AuthorizationGate
from src.mitre import TACTICS, TECHNIQUES, map_finding, map_finding_atlas
from src.tools.attack import (
    ATTACK_GRAPH,
    attack_map_tool,
    attack_paths_tool,
    build_attack_tools,
    coverage_report_tool,
    record_technique_tool,
)
from src.tools.registry import ToolRegistry


class TestAttackPaths(unittest.TestCase):
    def test_returns_ranked_paths(self):
        out = attack_paths_tool({"finding_type": "sqli"})
        self.assertIn("SQLi", out)
        self.assertIn("0.8", out)  # score mais alto presente

    def test_scores_descending(self):
        out = attack_paths_tool({"finding_type": "rce"})
        lines = [l for l in out.splitlines() if l.strip().startswith("  [")]
        scores = [float(l.split("]")[0].strip(" [")) for l in lines]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_unknown_type(self):
        out = attack_paths_tool({"finding_type": "xyz"})
        self.assertIn("Sem cadeias conhecidas", out)
        self.assertIn("sqli", out)

    def test_missing_arg(self):
        self.assertIn("ERRO", attack_paths_tool({}))

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_attack_tools(reg)
        self.assertIn("attack_paths", reg.names())

    def test_graph_has_expected_chains(self):
        for k in ("sqli", "ssrf", "upload", "rce", "lfi", "credential"):
            self.assertIn(k, ATTACK_GRAPH)
            self.assertTrue(ATTACK_GRAPH[k])


class TestMitre(unittest.TestCase):
    def test_tactics_complete(self):
        self.assertEqual(len(TACTICS), 14)

    def test_map_sqli(self):
        m = map_finding("sqli")
        self.assertTrue(m)
        self.assertEqual(m[0]["id"], "T1190")
        self.assertEqual(m[0]["tactic"], "Initial Access")

    def test_map_brute_force(self):
        m = map_finding("brute_force")
        self.assertEqual(m[0]["id"], "T1110")
        self.assertEqual(m[0]["tactic"], "Credential Access")

    def test_techniques_valid(self):
        for tid, (name, tactic) in TECHNIQUES.items():
            self.assertTrue(tid.startswith("T"), tid)
            self.assertIn(tactic, TACTICS, tid)
            self.assertTrue(name.strip())

    def test_attack_map_tool_finding(self):
        out = attack_map_tool({"finding_type": "rce"})
        self.assertIn("T1190", out)
        self.assertIn("Execution", out)

    def test_attack_map_tool_technique(self):
        out = attack_map_tool({"technique": "T1110"})
        self.assertIn("Brute Force", out)

    def test_attack_map_tool_missing(self):
        self.assertIn("ERRO", attack_map_tool({}))


class TestAtlas(unittest.TestCase):
    def test_map_jailbreak(self):
        out = attack_map_tool({"finding_type": "jailbreak", "framework": "atlas"})
        self.assertIn("AML.T0054", out)
        self.assertIn("LLM Jailbreak", out)

    def test_atlas_technique_desc(self):
        out = attack_map_tool({"technique": "AML.T0051"})
        self.assertIn("Prompt Injection", out)

    def test_map_finding_atlas(self):
        m = map_finding_atlas("prompt_injection")
        self.assertEqual(m[0]["id"], "AML.T0051")
        self.assertEqual(m[0]["tactic"], "Initial Access")


class TestCoverage(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_record_and_report(self):
        record_technique_tool({"technique": "T1190", "note": "exploit app"})
        record_technique_tool({"technique": "T1110"})
        record_technique_tool({"technique": "AML.T0054"})
        out = coverage_report_tool({})
        self.assertIn("Initial Access", out)
        self.assertIn("T1190", out)
        self.assertIn("Credential Access", out)
        self.assertIn("T1110", out)
        self.assertIn("Execution", out)

    def test_coverage_empty(self):
        self.assertIn("nenhuma técnica", coverage_report_tool({}))

    def test_record_unknown(self):
        self.assertIn("desconhecida", record_technique_tool({"technique": "T9999"}))


if __name__ == "__main__":
    unittest.main()
