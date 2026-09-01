"""Testes da tool list_tools (inventário do arsenal de cybersec)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.inventory import build_inventory_tools, list_tools_tool
from src.tools.registry import ToolRegistry


class TestListTools(unittest.TestCase):
    def test_returns_installed_grouped(self):
        installed = {"nmap", "sqlmap", "hydra"}
        with mock.patch(
            "src.tools.inventory.shutil.which",
            side_effect=lambda t: "/usr/bin/" + t if t in installed else None,
        ):
            out = list_tools_tool({})
        self.assertIn("nmap", out)
        self.assertIn("sqlmap", out)
        self.assertIn("hydra", out)
        # ferramenta do arsenal NÃO instalada não pode aparecer
        self.assertNotIn("rustscan", out)

    def test_filter_by_category(self):
        installed = {"nmap", "sqlmap", "hydra"}
        with mock.patch(
            "src.tools.inventory.shutil.which",
            side_effect=lambda t: "/usr/bin/" + t if t in installed else None,
        ):
            out = list_tools_tool({"category": "senhas"})
        self.assertIn("hydra", out)
        self.assertNotIn("nmap", out)

    def test_none_found(self):
        with mock.patch("src.tools.inventory.shutil.which", return_value=None):
            self.assertIn("nenhuma ferramenta", list_tools_tool({}))

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_inventory_tools(reg)
        self.assertIn("list_tools", reg.names())


if __name__ == "__main__":
    unittest.main()
