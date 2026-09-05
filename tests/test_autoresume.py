"""Testes da decisão de auto-retomada (auto-resume)."""

import unittest

from webui import _should_auto_resume


class TestAutoResume(unittest.TestCase):
    def test_on_and_under_limit(self):
        self.assertTrue(_should_auto_resume(True, 0, 3))
        self.assertTrue(_should_auto_resume(True, 2, 3))

    def test_off(self):
        self.assertFalse(_should_auto_resume(False, 0, 3))

    def test_at_or_over_limit(self):
        self.assertFalse(_should_auto_resume(True, 3, 3))
        self.assertFalse(_should_auto_resume(True, 5, 3))


if __name__ == "__main__":
    unittest.main()
