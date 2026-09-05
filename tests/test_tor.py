"""Testes do módulo de roteamento via Tor (torsocks/proxychains4)."""

import unittest
from unittest import mock

from src import tor


def _which_tor_torsocks(w: str):
    # simula tor + torsocks instalados (proxychains4 ausente)
    return "/usr/bin/" + w if w in ("tor", "torsocks") else None


class TestTor(unittest.TestCase):
    def tearDown(self):
        tor.set_tor_mode(False)

    def test_wrap_prefixes_wrapper(self):
        tor._tor_on = True
        tor._WRAPPER = "torsocks"
        self.assertEqual(tor._wrap_cmd(["nmap", "-sV"]), ["torsocks", "nmap", "-sV"])

    def test_wrap_skips_sudo_and_wrapper(self):
        tor._WRAPPER = "torsocks"
        self.assertEqual(tor._wrap_cmd(["sudo", "nmap"]), ["sudo", "nmap"])
        self.assertEqual(tor._wrap_cmd(["torsocks", "curl"]), ["torsocks", "curl"])

    def test_enable_and_disable(self):
        with mock.patch("src.tor.shutil.which", side_effect=_which_tor_torsocks):
            self.assertIn("ATIVADO", tor.set_tor_mode(True))
            self.assertTrue(tor.is_tor_on())
            self.assertIn("DESATIVADO", tor.set_tor_mode(False))
            self.assertFalse(tor.is_tor_on())

    def test_enable_missing_tor(self):
        with mock.patch("src.tor.shutil.which", return_value=None):
            self.assertIn("ERRO", tor.set_tor_mode(True))

    def test_enable_falls_back_to_proxychains(self):
        # tor + proxychains4 (sem torsocks) -> deve usar proxychains4
        def fake(w):
            return "/usr/bin/" + w if w in ("tor", "proxychains4") else None

        with mock.patch("src.tor.shutil.which", side_effect=fake):
            self.assertIn("proxychains4", tor.set_tor_mode(True))
            self.assertTrue(tor.is_tor_on())

    def test_patched_run_wraps(self):
        tor._tor_on = True
        tor._WRAPPER = "torsocks"
        with mock.patch("src.tor._orig_run",
                        return_value=mock.Mock(returncode=0, stdout="", stderr="")) as m:
            tor._patched_run(["nmap", "x"])
        m.assert_called_once_with(["torsocks", "nmap", "x"])

    def test_patched_run_passthrough_when_off(self):
        tor._tor_on = False
        with mock.patch("src.tor._orig_run",
                        return_value=mock.Mock(returncode=0, stdout="", stderr="")) as m:
            tor._patched_run(["nmap", "x"])
        m.assert_called_once_with(["nmap", "x"])


if __name__ == "__main__":
    unittest.main()
