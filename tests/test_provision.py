"""Testes do template start.sh (cap de reasoning) do provision_pod."""

import importlib.util
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _load_provision():
    spec = importlib.util.spec_from_file_location(
        "provision_pod", _ROOT / "scripts" / "provision_pod.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStartShReasoning(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_provision()

    def test_template_has_reasoning_flags(self):
        self.assertIn("--reasoning-budget", self.mod.START_SH)
        self.assertIn("--reasoning-budget-message", self.mod.START_SH)

    def test_format_includes_budget(self):
        sh = self.mod.START_SH % {
            "model_file": "m.gguf",
            "api_key": "k",
            "reasoning_budget": 1024,
            "reasoning_budget_msg": "Stop thinking now.",
            "ctx": 16384,
            "cache": "q4_0",
        }
        self.assertIn('REASONING_BUDGET="${REASONING_BUDGET:-1024}"', sh)
        self.assertIn('REASONING_BUDGET_MSG="Stop thinking now."', sh)
        self.assertIn('--reasoning-budget "$REASONING_BUDGET"', sh)
        self.assertIn("CTX=16384", sh)
        self.assertIn('-c "$CTX"', sh)
        self.assertIn("--cache-type-k q4_0 --cache-type-v q4_0", sh)


if __name__ == "__main__":
    unittest.main()
