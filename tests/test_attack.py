"""Testes do attack graph / path scoring (attack_paths)."""

import unittest

from src.gate import AuthorizationGate
from src.tools.attack import ATTACK_GRAPH, attack_paths_tool, build_attack_tools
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


if __name__ == "__main__":
    unittest.main()
