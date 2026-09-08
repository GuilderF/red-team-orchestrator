"""Testes da compressão determinística de tool output."""

import unittest

from src.compress import compress_tool_output


class TestCompress(unittest.TestCase):
    def test_short_passthrough(self):
        self.assertEqual(compress_tool_output("hello", 100), "hello")

    def test_keeps_signal(self):
        big = "\n".join(f"banner line {i}" for i in range(500))
        big += "\nCVE-2024-6387 OpenSSH 8.9p1 vulnerable"
        out = compress_tool_output(big, 4000)
        self.assertIn("CVE-2024-6387", out)
        self.assertIn("8.9p1", out)
        self.assertIn("omitida", out)
        self.assertLess(len(out), len(big))

    def test_no_signal_head_tail(self):
        big = "\n".join(f"line {i}" for i in range(1000))
        out = compress_tool_output(big, 4000)
        self.assertIn("line 0", out)
        self.assertIn("line 999", out)
        self.assertIn("omitida", out)

    def test_under_limit_untouched(self):
        text = "CVE-2024-6387\n8.9p1\nopen 22/tcp"
        self.assertEqual(compress_tool_output(text, 200), text)
