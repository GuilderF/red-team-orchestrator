"""Testa a descoberta do endpoint SSH TCP direto (podctl)."""

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import podctl  # noqa: E402


class TestSshEndpoint(unittest.TestCase):
    def test_extracts_tcp_ssh(self):
        fake = {"data": {"pod": {"runtime": {"ports": [
            {"ip": "64.247.206.212", "publicPort": 15706, "privatePort": 22, "isIpPublic": True, "type": "tcp"},
            {"ip": "100.65.35.27", "publicPort": 60256, "privatePort": 8888, "isIpPublic": False, "type": "http"},
        ]}}}}
        with mock.patch("podctl.graphql", return_value=fake):
            self.assertEqual(podctl.ssh_endpoint(), ("64.247.206.212", 15706))

    def test_no_tcp_returns_none(self):
        fake = {"data": {"pod": {"runtime": {"ports": []}}}}
        with mock.patch("podctl.graphql", return_value=fake):
            self.assertIsNone(podctl.ssh_endpoint())


if __name__ == "__main__":
    unittest.main()
