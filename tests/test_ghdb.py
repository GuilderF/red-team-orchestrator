"""Testes das tools do Google Hacking Database (ghdb_search / ghdb_categories)."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.ghdb import (
    _load_entries,
    build_ghdb_tools,
    ghdb_categories_tool,
    ghdb_search_tool,
    parse_ghdb,
    search_entries,
)
from src.tools.registry import ToolRegistry

_FIXTURE_XML = """<?xml version="1.0" encoding="utf-8"?>
<ghdb>
 <entry>
  <id>1</id>
  <category>Files Containing Passwords</category>
  <shortDescription>BEGIN OPENSSH PRIVATE KEY</shortDescription>
  <textualDescription>exposes private keys on github</textualDescription>
  <query>site:github.com "BEGIN OPENSSH PRIVATE KEY"</query>
  <date>2024-08-23</date>
  <author>kstrawn0</author>
 </entry>
 <entry>
  <id>2</id>
  <category>Vulnerable Servers</category>
  <shortDescription>GlobalProtect Portal</shortDescription>
  <textualDescription></textualDescription>
  <query>inurl:"cgi-bin/koha"</query>
  <date>2024-07-04</date>
  <author>x</author>
 </entry>
 <entry>
  <id>3</id>
  <category>Files Containing Passwords</category>
  <shortDescription>sql backup with password</shortDescription>
  <textualDescription></textualDescription>
  <query>ext:sql "password" backup</query>
  <date>2024-01-01</date>
  <author>y</author>
 </entry>
</ghdb>
"""


def _entries(tmp_dir: str) -> list[dict]:
    path = os.path.join(tmp_dir, "ghdb.xml")
    with open(path, "w", encoding="utf-8") as f:
        f.write(_FIXTURE_XML)
    return parse_ghdb(path)


class TestParseGhdb(unittest.TestCase):
    def test_parses_entries(self):
        with tempfile.TemporaryDirectory() as d:
            entries = _entries(d)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["id"], "1")
        self.assertEqual(entries[0]["category"], "Files Containing Passwords")
        self.assertIn("BEGIN OPENSSH PRIVATE KEY", entries[0]["query"])
        self.assertEqual(entries[0]["author"], "kstrawn0")

    def test_empty_textual_description(self):
        with tempfile.TemporaryDirectory() as d:
            entries = _entries(d)
        self.assertEqual(entries[1]["textual"], "")


class TestSearchEntries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as d:
            cls.entries = _entries(d)

    def test_term_and_semantics(self):
        shown, total = search_entries(self.entries, query="openssh private")
        self.assertEqual(total, 1)  # só o 1º casa com AMBAS as palavras
        self.assertIn("BEGIN OPENSSH PRIVATE KEY", shown[0]["query"])

    def test_single_term(self):
        shown, total = search_entries(self.entries, query="github")
        self.assertEqual(total, 1)

    def test_and_no_overlap(self):
        shown, total = search_entries(self.entries, query="openssh portal")
        self.assertEqual(total, 0)  # nenhum dork contém as duas

    def test_category_filter(self):
        shown, total = search_entries(self.entries, category="Files Containing Passwords")
        self.assertEqual(total, 2)

    def test_category_case_insensitive(self):
        shown, total = search_entries(self.entries, category="files containing passwords")
        self.assertEqual(total, 2)

    def test_category_plus_terms(self):
        shown, total = search_entries(self.entries, query="sql",
                                      category="Files Containing Passwords")
        self.assertEqual(total, 1)
        self.assertIn("ext:sql", shown[0]["query"])

    def test_limit(self):
        shown, total = search_entries(self.entries, query="password", limit=1)
        self.assertEqual(len(shown), 1)
        self.assertEqual(total, 2)  # "password" casa em 2 dorks

    def test_no_match(self):
        shown, total = search_entries(self.entries, query="naoexiste")
        self.assertEqual(total, 0)
        self.assertEqual(shown, [])


class TestGhdbSearchTool(unittest.TestCase):
    def test_missing_args(self):
        self.assertIn("informe", ghdb_search_tool({}))

    def test_missing_file(self):
        with mock.patch("src.tools.ghdb._load_entries",
                        side_effect=FileNotFoundError("base ausente")):
            out = ghdb_search_tool({"query": "apache"})
        self.assertIn("ERRO", out)

    def test_load_entries_missing_file_hint(self):
        # O erro REAL do _load_entries deve ensinar a rodar o seed script.
        missing = Path(tempfile.gettempdir()) / "nao_existe_ghdb_12345.xml"
        with mock.patch("src.tools.ghdb.GHDB_XML", missing):
            with self.assertRaises(FileNotFoundError) as ctx:
                _load_entries()
        self.assertIn("seed_ghdb.py", str(ctx.exception))

    def test_success(self):
        with tempfile.TemporaryDirectory() as d:
            entries = _entries(d)
        with mock.patch("src.tools.ghdb._load_entries", return_value=entries):
            out = ghdb_search_tool({"query": "openssh private"})
        self.assertIn("1 dork(s)", out)
        self.assertIn("BEGIN OPENSSH PRIVATE KEY", out)
        self.assertIn("Files Containing Passwords", out)

    def test_no_match_message(self):
        with tempfile.TemporaryDirectory() as d:
            entries = _entries(d)
        with mock.patch("src.tools.ghdb._load_entries", return_value=entries):
            out = ghdb_search_tool({"query": "naoexiste"})
        self.assertIn("nenhum dork", out)


class TestGhdbCategoriesTool(unittest.TestCase):
    def test_lists_categories(self):
        with tempfile.TemporaryDirectory() as d:
            entries = _entries(d)
        with mock.patch("src.tools.ghdb._load_entries", return_value=entries):
            out = ghdb_categories_tool({})
        self.assertIn("Files Containing Passwords: 2", out)
        self.assertIn("Vulnerable Servers: 1", out)

    def test_missing_file(self):
        with mock.patch("src.tools.ghdb._load_entries",
                        side_effect=FileNotFoundError("base ausente")):
            out = ghdb_categories_tool({})
        self.assertIn("ERRO", out)


class TestGhdbToolsRegistered(unittest.TestCase):
    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_ghdb_tools(reg)
        self.assertIn("ghdb_search", reg.names())
        self.assertIn("ghdb_categories", reg.names())


if __name__ == "__main__":
    unittest.main()
