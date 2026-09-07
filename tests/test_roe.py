"""Testes do ROE (prompt de engajamento)."""

import unittest

from src.roe import ROE_SYSTEM_PROMPT


class TestRoe(unittest.TestCase):
    def test_has_convergence_directive(self):
        self.assertIn("CONVERGÊNCIA", ROE_SYSTEM_PROMPT)
        self.assertIn("veredito", ROE_SYSTEM_PROMPT.lower())

    def test_references_deterministic_tools(self):
        for tool in ("auto_vuln_scan", "version_cve_scan", "fetch_exploit",
                     "privesc_enum", "credential_attack"):
            self.assertIn(tool, ROE_SYSTEM_PROMPT)

    def test_has_confidence_loop(self):
        for marker in ("KNOW", "THINK", "TEST", "VALIDATE", ">80%", "50-80%", "<50%"):
            self.assertIn(marker, ROE_SYSTEM_PROMPT)

    def test_plan_first_for_generic_objectives(self):
        for marker in ("GENÉRICO", "fases", "set_plan", "operator_note"):
            self.assertIn(marker, ROE_SYSTEM_PROMPT)


if __name__ == "__main__":
    unittest.main()
