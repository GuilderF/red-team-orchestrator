"""Testes da avaliação de precisão do mapeamento versão→CVE."""

import unittest
from unittest import mock

from src.eval import GROUND_TRUTH, evaluate, evaluate_mission


class TestEval(unittest.TestCase):
    def test_ground_truth_is_accurate(self):
        """O ground truth reflete a base local REAL (regressão se a base mudar)."""
        from src.cve_db import query_by_product
        for entry in GROUND_TRUTH:
            found = {c["cve_id"] for c in query_by_product(entry["product"], entry["version"])}
            for cve in entry["expected"]:
                self.assertIn(cve, found, f"{entry['product']} {entry['version']} deve ter {cve}")

    def test_evaluate_scores(self):
        fake_gt = [
            {"product": "p", "version": "1", "expected": ["CVE-A", "CVE-B"], "note": "x"},
        ]
        def fake_q(product, version):
            return [{"cve_id": "CVE-A"}, {"cve_id": "CVE-X"}]
        with mock.patch("src.eval.query_by_product", side_effect=fake_q):
            r = evaluate(fake_gt)
        self.assertEqual(r["recall"], 0.5)  # achou CVE-A, perdeu CVE-B
        self.assertEqual(r["missed"], ["CVE-B"])
        self.assertEqual(r["results"][0]["fp"], 1)  # CVE-X é inesperada

    def test_not_vulnerable_fp(self):
        fake_gt = [{"product": "p", "version": "2", "expected": [], "note": "recente"}]
        def fake_q(product, version):
            return [{"cve_id": "CVE-Y"}]
        with mock.patch("src.eval.query_by_product", side_effect=fake_q):
            r = evaluate(fake_gt)
        self.assertEqual(r["results"][0]["fp"], 1)  # CVE retornada p/ versão recente


class TestEvaluateMission(unittest.TestCase):
    def _record(self):
        return {
            "status": "done",
            "total_steps": 3,
            "steps": [
                {"tool_calls": [{"function": {"name": "nmap_scan", "arguments": '{"target":"h1"}'}}],
                 "tool_results": ["ok"]},
                {"tool_calls": [{"function": {"name": "nmap_scan", "arguments": '{"target":"h1"}'}}],
                 "tool_results": ["ERRO: timeout"]},
                {"tool_calls": [{"function": {"name": "version_cve_scan", "arguments": '{"target":"h1"}'}}],
                 "tool_results": ["ok"]},
            ],
        }

    def test_metrics(self):
        m = evaluate_mission(self._record())
        self.assertEqual(m["total_tool_calls"], 3)
        self.assertEqual(m["repeated_calls"], 1)  # nmap_scan repetido
        self.assertGreater(m["error_rate"], 0)
        self.assertEqual(m["objective_achievement"], 1.0)
        self.assertEqual(m["tool_diversity"], 2)

    def test_finding_metrics(self):
        findings = [
            {"status": "confirmed", "evidence": "x"},
            {"status": "unverified", "evidence": None},
        ]
        m = evaluate_mission({"status": "done", "steps": []}, findings=findings)
        self.assertEqual(m["finding_validity"], 0.5)
        self.assertEqual(m["evidence_quality"], 0.5)
        self.assertEqual(m["unverified_count"], 1)


if __name__ == "__main__":
    unittest.main()
