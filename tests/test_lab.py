"""Testes da detecção do laboratório removível (pendrive ULTRONLAB)."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.lab import find_lab, lab_metadata


class TestFindLab(unittest.TestCase):
    def test_find_lab_via_config_mount_point(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".ultron-lab").write_text(json.dumps({"name": "ultron-lab"}), encoding="utf-8")
            with mock.patch("src.lab._DEFAULT_ROOTS", []), \
                 mock.patch("src.lab._media_subdirs", return_value=[]):
                root = find_lab({"lab": {"mount_point": d}})
            self.assertIsNotNone(root)
            self.assertEqual(str(root), d)

    def test_find_lab_none_when_no_marker(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("src.lab._DEFAULT_ROOTS", []), \
                 mock.patch("src.lab._media_subdirs", return_value=[]):
                root = find_lab({"lab": {"mount_point": d}})
            self.assertIsNone(root)

    def test_find_lab_default_roots_scanned(self):
        # Um marcador num diretório listado como default root deve ser achado sem config.
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".ultron-lab").write_text(json.dumps({"name": "ultron-lab"}), encoding="utf-8")
            with mock.patch("src.lab._DEFAULT_ROOTS", [Path(d)]), \
                 mock.patch("src.lab._media_subdirs", return_value=[]):
                root = find_lab()
            self.assertEqual(str(root), d)

    def test_lab_metadata_reads_marker(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".ultron-lab").write_text(json.dumps({"name": "x", "uuid": "u1"}), encoding="utf-8")
            meta = lab_metadata(Path(d))
            self.assertEqual(meta["name"], "x")
            self.assertEqual(meta["uuid"], "u1")

    def test_lab_metadata_empty_on_missing(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(lab_metadata(Path(d)), {})


if __name__ == "__main__":
    unittest.main()
