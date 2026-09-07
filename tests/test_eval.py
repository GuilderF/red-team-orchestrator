"""Testes da avaliação de precisão do mapeamento versão→CVE."""

import unittest
from unittest import mock

from src.eval import GROUND_TRUTH, evaluate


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


if __name__ == "__main__":
    unittest.main()
