"""Testes do cliente LLM (parsing + contagem de tokens)."""

import unittest

from src.llm import LLMClient


class TestLLMUsage(unittest.TestCase):
    def test_parse_extracts_usage(self):
        data = {
            "choices": [{"message": {"content": "oi", "tool_calls": []}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
        }
        r = LLMClient._parse(data)
        self.assertEqual(r["content"], "oi")
        self.assertEqual(r["usage"]["prompt_tokens"], 100)

    def test_parse_no_usage(self):
        r = LLMClient._parse({"choices": [{"message": {"content": "oi"}}]})
        self.assertEqual(r["usage"], {})

    def test_accumulate_and_get_usage(self):
        c = LLMClient()
        c._accumulate({"usage": {"prompt_tokens": 100, "completion_tokens": 20}})
        c._accumulate({"usage": {"prompt_tokens": 50, "completion_tokens": 10}})
        u = c.get_usage()
        self.assertEqual(u["prompt_tokens"], 150)
        self.assertEqual(u["completion_tokens"], 30)
        self.assertEqual(u["total_tokens"], 180)


if __name__ == "__main__":
    unittest.main()
