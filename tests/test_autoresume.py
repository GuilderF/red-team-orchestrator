"""Testes da decisão de auto-retomada (auto-resume)."""

import unittest

from src.gate import AuthorizationGate
from webui import AgentDriver, _should_auto_resume


class TestAutoResume(unittest.TestCase):
    def test_on_and_under_limit(self):
        self.assertTrue(_should_auto_resume(True, 0, 3))
        self.assertTrue(_should_auto_resume(True, 2, 3))

    def test_off(self):
        self.assertFalse(_should_auto_resume(False, 0, 3))

    def test_at_or_over_limit(self):
        self.assertFalse(_should_auto_resume(True, 3, 3))
        self.assertFalse(_should_auto_resume(True, 5, 3))


class TestEnsureRunning(unittest.TestCase):
    def _bare_driver(self):
        d = object.__new__(AgentDriver)
        d.gate = AuthorizationGate()
        return d

    def test_from_done_resumes(self):
        d = self._bare_driver()
        d.gate.declare_objective("x")
        d.gate.confirm_objective()
        d.gate.mark_done()
        d._ensure_running("y")
        self.assertTrue(d.gate.is_running)

    def test_already_running_is_noop(self):
        d = self._bare_driver()
        d.gate.declare_objective("x")
        d.gate.confirm_objective()
        d._ensure_running("y")
        self.assertTrue(d.gate.is_running)

    def test_from_idle_declares_and_confirms(self):
        d = self._bare_driver()
        d._ensure_running("objetivo")
        self.assertTrue(d.gate.is_running)
        self.assertEqual(d.gate.objective, "objetivo")


if __name__ == "__main__":
    unittest.main()
