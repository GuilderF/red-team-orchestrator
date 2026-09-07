"""Testes do catálogo de modelos + recomendação por VRAM."""

import unittest

from src.model_catalog import CATALOG, get_model, render_suggestions, suggest_models


class TestModelCatalog(unittest.TestCase):
    def test_catalog_has_entries(self):
        self.assertGreaterEqual(len(CATALOG), 3)
        # todos têm campos obrigatórios
        for m in CATALOG:
            for k in ("id", "name", "url", "file", "size_gb", "min_vram_gb", "priority"):
                self.assertIn(k, m)

    def test_get_model(self):
        m = get_model("qwen3.6-35b-a3b")
        self.assertIsNotNone(m)
        self.assertEqual(m["file"], "Qwen3.6-35B-A3B-UD-Q4_K_M.gguf")
        self.assertIsNone(get_model("nao-existe"))

    def test_suggest_48gb(self):
        # 48GB cabe todos; ordem por prioridade (Qwen3-32B abliterado primeiro)
        sugg = suggest_models(48)
        self.assertEqual(sugg[0]["id"], "qwen3-32b-abliterated")
        self.assertGreaterEqual(len(sugg), 3)

    def test_qwen3_32b_abliterated(self):
        m = get_model("qwen3-32b-abliterated")
        assert m is not None
        self.assertEqual(m["min_vram_gb"], 24)
        self.assertEqual(m["priority"], 1)
        self.assertEqual(m["ctx"], 32768)

    def test_70b_ctx(self):
        m = get_model("llama-3.3-70b-abliterated")
        self.assertIsNotNone(m)
        self.assertEqual(m["ctx"], 32768)
        self.assertEqual(m["cache"], "q4_0")
        self.assertEqual(m["min_vram_gb"], 45)
        self.assertEqual(m["size_bytes"], 40347225152)

    def test_suggest_24gb(self):
        # 24GB: só os menores; qwen3.6 (27GB) NÃO cabe
        sugg = suggest_models(24)
        ids = [m["id"] for m in sugg]
        self.assertNotIn("qwen3.6-35b-a3b", ids)
        self.assertIn("glm-4.7-flash", ids)
        self.assertIn("qwen3-32b-abliterated", ids)

    def test_suggest_none_fits(self):
        self.assertEqual(suggest_models(16), [])
        self.assertIn("nenhum modelo", render_suggestions(16, []))


if __name__ == "__main__":
    unittest.main()
