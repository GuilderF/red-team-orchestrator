"""Testes da tool variant_analyze."""

import unittest
from unittest import mock

from src.tools.variant import variant_analyze_tool


class TestVariantAnalyze(unittest.TestCase):
    def test_empty_cve(self):
        self.assertIn("ERRO", variant_analyze_tool({"cve": ""}))

    def test_returns_structured_analysis(self):
        with mock.patch("src.tools.variant.query_cve", return_value={
            "cve_id": "CVE-2024-3400", "severity": "CRITICAL", "cvss": 10.0,
            "description": "Command injection in the GlobalProtect feature",
        }):
            out = variant_analyze_tool({"cve": "CVE-2024-3400", "target": "binario"})
        self.assertIn("VARIANT ANALYSIS", out)
        self.assertIn("CVE-2024-3400", out)
        self.assertIn("Command injection", out)
        self.assertIn("binario", out)

    def test_cve_not_in_local_db(self):
        with mock.patch("src.tools.variant.query_cve", return_value=None):
            out = variant_analyze_tool({"cve": "CVE-2099-9999"})
        self.assertIn("nvd_search", out)  # orienta buscar na NVD


if __name__ == "__main__":
    unittest.main()
