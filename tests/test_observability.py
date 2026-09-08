"""Testes da observabilidade (custo/tokens por missão)."""

import unittest

from src.observability import estimate_cost, format_usage


class TestObservability(unittest.TestCase):
    def test_estimate_cost(self):
        usage = {"prompt_tokens": 500_000, "completion_tokens": 500_000}
        self.assertAlmostEqual(estimate_cost(usage, 0.5), 0.5)

    def test_estimate_cost_zero(self):
        self.assertEqual(estimate_cost({}), 0.0)

    def test_format_usage(self):
        out = format_usage({"prompt_tokens": 1000, "completion_tokens": 500}, 1.0)
        self.assertIn("1500 total", out)
        self.assertIn("$0.0015", out)
