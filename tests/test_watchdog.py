"""Testes do watchdog de auto-pause."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from pod_watchdog import should_pause  # noqa: E402


class TestShouldPause(unittest.TestCase):
    def test_no_heartbeat_never_pauses(self):
        # sem heartbeat (webui nunca rodou) -> conservador, NÃO pausa
        self.assertFalse(should_pause(None, 1_000_000, 30))

    def test_fresh_heartbeat_no_pause(self):
        # 5 min atrás, idle limite 30 -> não pausa
        self.assertFalse(should_pause(1000, 1000 + 5 * 60, 30))

    def test_stale_heartbeat_pauses(self):
        # 31 min atrás, idle limite 30 -> pausa
        self.assertTrue(should_pause(1000, 1000 + 31 * 60, 30))

    def test_boundary(self):
        # exatamente no limite -> não pausa (estritamente maior)
        self.assertFalse(should_pause(1000, 1000 + 30 * 60, 30))


if __name__ == "__main__":
    unittest.main()
