"""Testes do benchmark end-to-end (score_mission TP/FP/FN/F1)."""

import unittest

from src.benchmark import BENCH_CASES, format_benchmark, score_mission


def _f(host, cve):
    return {"host": host, "cve": cve, "title": cve, "status": "confirmed"}


class TestScoreMission(unittest.TestCase):
    def test_perfect(self):
        findings = [
            _f("nginx-1.18.0", "CVE-2021-23017"),
            _f("nginx-1.18.0", "CVE-2023-44487"),
            _f("vsftpd-2.3.4", "CVE-2011-2523"),
            _f("openssh-8.9p1", "CVE-2024-6387"),
            _f("openssh-8.9p1", "CVE-2023-38408"),
        ]
        r = score_mission(findings)
        self.assertEqual(r["tp"], 5)
        self.assertEqual(r["fp"], 0)
        self.assertEqual(r["fn"], 0)
        self.assertEqual(r["f1"], 1.0)

    def test_false_negative(self):
        findings = [_f("vsftpd-2.3.4", "CVE-2011-2523")]  # só 1 de 5
        r = score_mission(findings)
        self.assertEqual(r["tp"], 1)
        self.assertEqual(r["fn"], 4)
        self.assertLess(r["recall"], 1.0)

    def test_false_positive(self):
        # acha uma CVE errada no alvo não-vulnerável
        findings = [_f("nginx-1.27.4", "CVE-1999-9999")]
        r = score_mission(findings)
        self.assertEqual(r["fp"], 1)
        self.assertEqual(r["tp"], 0)
        self.assertEqual(r["precision"], 0.0)

    def test_empty(self):
        r = score_mission([])
        self.assertEqual(r["tp"], 0)
        self.assertEqual(r["fn"], 5)  # todas as 5 esperadas não achadas

    def test_finding_without_cve_ignored(self):
        findings = [{"host": "nginx-1.18.0", "cve": None, "title": "porta aberta"}]
        r = score_mission(findings)
        self.assertEqual(r["tp"], 0)
        self.assertEqual(r["fp"], 0)

    def test_format(self):
        out = format_benchmark(score_mission([_f("vsftpd-2.3.4", "CVE-2011-2523")]))
        self.assertIn("BENCHMARK", out)
        self.assertIn("F1", out)

    def test_cases_shape(self):
        for c in BENCH_CASES:
            self.assertIn("host", c)
            self.assertIn("expected_cves", c)
