"""Testes dos playbooks (load/list/save)."""

import tempfile
import unittest
from pathlib import Path

from src.playbooks import Playbooks


class TestPlaybooks(unittest.TestCase):
    def test_list_and_load(self):
        d = Path(tempfile.mkdtemp())
        (d / "web-recon.md").write_text("# Web recon\n1. http_headers\n2. ffuf")
        pb = Playbooks(d)
        self.assertIn("web-recon", pb.list_names())
        self.assertIn("ffuf", pb.load("web-recon"))

    def test_load_missing(self):
        pb = Playbooks(Path(tempfile.mkdtemp()))
        self.assertIsNone(pb.load("nao-existe"))

    def test_save_creates(self):
        d = Path(tempfile.mkdtemp())
        pb = Playbooks(d)
        pb.save("novo", "# novo\nconteudo")
        self.assertIn("novo", pb.list_names())
        self.assertIn("conteudo", pb.load("novo"))

    def test_save_sanitizes_name(self):
        d = Path(tempfile.mkdtemp())
        pb = Playbooks(d)
        pb.save("../../etc/passwd", "x")
        # nome é sanitizado: nenhum caractere de path sobrevive
        self.assertIn("etcpasswd", pb.list_names())
        # e NADA é criado fora do diretório de playbooks
        self.assertEqual([p.name for p in d.iterdir()], ["etcpasswd.md"])


if __name__ == "__main__":
    unittest.main()
