"""Testes da memória do operador (operator.md)."""

import tempfile
import unittest
from pathlib import Path

from src.operator_memory import OperatorMemory


class TestOperatorMemory(unittest.TestCase):
    def test_read_write_roundtrip(self):
        mem = OperatorMemory(Path(tempfile.mkdtemp()) / "operator.md")
        mem.append("prefiro scans sem sudo por padrão")
        self.assertIn("prefiro scans sem sudo", mem.read())
        self.assertEqual(len(mem.entries()), 1)

    def test_read_missing_file(self):
        mem = OperatorMemory(Path(tempfile.mkdtemp()) / "nao_existe.md")
        self.assertEqual(mem.read(), "")

    def test_append_accumulates(self):
        mem = OperatorMemory(Path(tempfile.mkdtemp()) / "operator.md")
        mem.append("fato A")
        mem.append("fato B")
        self.assertEqual(len(mem.entries()), 2)


if __name__ == "__main__":
    unittest.main()
