"""Testes dos playbooks (load/list/save)."""

import tempfile
import unittest
from pathlib import Path

from src.playbooks import DEFAULT_PLAYBOOKS, Playbooks


class TestDefaultPlaybooks(unittest.TestCase):
    def test_has_seeds(self):
        self.assertEqual(set(DEFAULT_PLAYBOOKS), {
            "web-recon", "privesc-linux", "cve-chain", "vuln-research",
            "shodan-recon", "opencode-rce", "sqli-rce-lpe", "ssrf-cloud",
            "upload-rce", "cve-pivot", "lateral-smb", "persistence-linux",
            "ad-escalation",
        })
        for name, content in DEFAULT_PLAYBOOKS.items():
            self.assertTrue(content.strip(), f"{name} está vazio")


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
