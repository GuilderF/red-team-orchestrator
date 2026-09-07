"""Testes das tools de gerenciamento do pod RunPod (deploy/status/stop/resume)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.pod import build_pod_tools, pod_balance_tool, pod_deploy_tool, pod_provision_tool, pod_status_tool
from src.tools.registry import ToolRegistry


class TestPodTools(unittest.TestCase):
    def _patch_graphql(self, response):
        return mock.patch("src.tools.pod._graphql", return_value=response)

    def test_status(self):
        with self._patch_graphql({"data": {"pod": {"desiredStatus": "RUNNING"}}}):
            self.assertIn("RUNNING", pod_status_tool({"pod_id": "p1"}))

    def test_status_missing_pod(self):
        self.assertIn("ERRO", pod_status_tool({}))

    def test_deploy(self):
        resp = {"data": {"podFindAndDeployOnDemand": {"id": "abc123", "machine": {"podHostId": "abc123-64410065"}}}}
        with self._patch_graphql(resp):
            out = pod_deploy_tool({})
        self.assertIn("abc123", out)
        self.assertIn("abc123-64410065", out)

    def test_deploy_error(self):
        with self._patch_graphql({"errors": [{"message": "sem GPU"}]}):
            out = pod_deploy_tool({})
        self.assertIn("ERRO", out)
        self.assertIn("sem GPU", out)

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_pod_tools(reg)
        for name in ("pod_status", "pod_deploy", "pod_stop", "pod_resume", "pod_balance"):
            self.assertIn(name, reg.names())

    def test_balance(self):
        resp = {"data": {"myself": {"clientBalance": 25.5, "currentSpendPerHr": 0.51, "spendLimit": 80}}}
        with self._patch_graphql(resp):
            out = pod_balance_tool({})
        self.assertIn("25.50", out)
        self.assertIn("0.51", out)
        self.assertIn("Autonomia", out)

    def test_provision_missing_ssh(self):
        self.assertIn("ERRO", pod_provision_tool({}))

    def test_provision_spawns_background(self):
        with mock.patch("subprocess.Popen") as popen, mock.patch("builtins.open", mock.mock_open()):
            out = pod_provision_tool({"ssh_user": "abc123-64410065"})
        self.assertIn("background", out)
        self.assertIn("qwen3-32b-abliterated", out)
        popen.assert_called_once()


if __name__ == "__main__":
    unittest.main()
