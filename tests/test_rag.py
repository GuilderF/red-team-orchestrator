"""Testes do RAG leve (TF-IDF + cosseno)."""

import unittest

from src.rag import RagIndex, _tokenize


class TestRag(unittest.TestCase):
    def test_tokenize(self):
        self.assertEqual(_tokenize("SQL injection in login"), ["sql", "injection", "in", "login"])

    def test_search_relevant(self):
        idx = RagIndex([
            {"text": "SQL injection via sqlmap in login page", "meta": {"type": "finding"}},
            {"text": "privesc linux sudo NOPASSWD", "meta": {"type": "finding"}},
            {"text": "wordpress plugin vulnerability", "meta": {"type": "finding"}},
        ])
        hits = idx.search("sql injection login", k=2)
        self.assertTrue(hits)
        self.assertIn("sql", hits[0]["text"].lower())
        self.assertGreater(hits[0]["score"], 0)

    def test_search_no_match(self):
        idx = RagIndex([{"text": "apache nginx web server", "meta": {}}])
        self.assertEqual(idx.search("zzzqqq"), [])

    def test_empty_index(self):
        idx = RagIndex([])
        self.assertEqual(idx.search("qualquer"), [])


if __name__ == "__main__":
    unittest.main()
