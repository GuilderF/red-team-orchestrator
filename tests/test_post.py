"""Testes da tool privesc_enum (enumeração de vetores de privesc Linux)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.post import build_post_tools, privesc_enum_tool
from src.tools.registry import ToolRegistry


class TestPrivescEnum(unittest.TestCase):
    def test_records_privesc_findings(self):
        store = mock.Mock()
        store.add_finding.return_value = 1

        def fake_run(cmd):
            if "/etc/passwd" in cmd:
                return "GRAVAVEL"
            return ""

        with mock.patch("src.tools.post._run_check", side_effect=fake_run), \
             mock.patch("src.tools.post.get_store", return_value=store):
            res = privesc_enum_tool({"host": "alvo"})
        self.assertIn("privesc", res.lower())
        store.add_finding.assert_called_once()

    def test_no_findings(self):
        store = mock.Mock()
        with mock.patch("src.tools.post._run_check", return_value=""), \
             mock.patch("src.tools.post.get_store", return_value=store):
            res = privesc_enum_tool({})
        self.assertIn("nenhum vetor", res)
        store.add_finding.assert_not_called()


class TestPostToolsRegistered(unittest.TestCase):
    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_post_tools(reg)
        self.assertIn("privesc_enum", reg.names())


if __name__ == "__main__":
    unittest.main()
