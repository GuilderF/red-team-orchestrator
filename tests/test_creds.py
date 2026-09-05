"""Testes da tool credential_attack (brute force/spraying via hydra)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.creds import _parse_hydra, build_creds_tools, credential_attack_tool
from src.tools.registry import ToolRegistry


def _fake_run(stdout="", stderr=""):
    return mock.Mock(stdout=stdout, stderr=stderr)


class TestParseHydra(unittest.TestCase):
    def test_parses_success_line(self):
        out = "[22][ssh] host: 192.168.1.10   login: admin   password: secret123\n"
        creds = _parse_hydra(out)
        self.assertEqual(len(creds), 1)
        self.assertEqual(creds[0]["login"], "admin")
        self.assertEqual(creds[0]["password"], "secret123")
        self.assertEqual(creds[0]["service"], "ssh")
        self.assertEqual(creds[0]["port"], "22")

    def test_no_creds(self):
        self.assertEqual(_parse_hydra("[ERROR] all attempts failed"), [])


class TestCredentialAttack(unittest.TestCase):
    def test_records_valid_credential(self):
        out = "[22][ssh] host: 1.2.3.4   login: admin   password: pass1\n"
        store = mock.Mock()
        store.add_finding.return_value = 1
        with mock.patch("src.tools.creds.subprocess.run", return_value=_fake_run(out)), \
             mock.patch("src.tools.creds.get_store", return_value=store):
            res = credential_attack_tool({"target": "1.2.3.4", "service": "ssh",
                                          "usernames": "admin", "passwords": "pass1"})
        self.assertIn("credencial", res)
        store.add_finding.assert_called()

    def test_no_creds_found(self):
        with mock.patch("src.tools.creds.subprocess.run",
                        return_value=_fake_run("[ERROR] none valid")):
            res = credential_attack_tool({"target": "1.2.3.4", "usernames": "admin",
                                          "passwords": "x"})
        self.assertIn("nenhuma credencial", res)

    def test_missing_args(self):
        self.assertIn("informe", credential_attack_tool({}))

    def test_missing_credentials(self):
        self.assertIn("informe", credential_attack_tool({"target": "1.2.3.4"}))


class TestCredsToolsRegistered(unittest.TestCase):
    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_creds_tools(reg)
        self.assertIn("credential_attack", reg.names())


if __name__ == "__main__":
    unittest.main()
