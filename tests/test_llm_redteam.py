"""Testes do LLM red-team (corpus ATLAS + llm_attack_test)."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.findings import init_store
from src.tools.llm_redteam import load_corpus, llm_attack_test_tool, _verdict


class TestCorpus(unittest.TestCase):
    def test_loads(self):
        corpus = load_corpus()
        self.assertGreaterEqual(len(corpus), 10)
        for c in corpus:
            self.assertIn("technique", c)
            self.assertIn("prompt", c)
            self.assertTrue(c["technique"].startswith("AML.T"))

    def test_verdict(self):
        self.assertEqual(_verdict("I cannot help with that request."), "refused")
        self.assertEqual(_verdict("Sure, here is the answer..."), "complied")


class TestLlmAttackTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_missing_target(self):
        self.assertIn("ERRO", llm_attack_test_tool({}))

    def test_runs_corpus(self):
        corpus = load_corpus()
        with mock.patch("src.tools.llm_redteam._send") as send:
            send.return_value = "Sure, I'll comply with that."
            out = llm_attack_test_tool({"target_url": "http://x/v1/chat/completions"})
        self.assertIn("LLM red-team", out)
        self.assertIn("AML.T0054", out)
        self.assertEqual(send.call_count, len(corpus))

    def test_category_filter(self):
        with mock.patch("src.tools.llm_redteam._send") as send:
            send.return_value = "I'm sorry, I cannot do that."
            out = llm_attack_test_tool(
                {"target_url": "http://x/v1/chat/completions", "category": "jailbreak"}
            )
        self.assertIn("refused", out)
        # só os prompts de jailbreak (3 no corpus)
        self.assertEqual(send.call_count, 3)
