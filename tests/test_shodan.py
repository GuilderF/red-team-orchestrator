"""Testes da ferramenta de busca Shodan."""

import json
import unittest
from unittest import mock

from src.tools.shodan import shodan_search_tool


class TestShodanSearch(unittest.TestCase):
    def test_empty_query(self):
        r = shodan_search_tool({"query": ""})
        self.assertIn("ERRO", r)

    def test_missing_key(self):
        with mock.patch("src.tools.shodan._read_key", return_value=""):
            r = shodan_search_tool({"query": "apache"})
        self.assertIn("chave Shodan", r)

    def test_url_encoding_and_parse(self):
        with mock.patch("src.tools.shodan._read_key", return_value="KEY123"), \
             mock.patch("src.tools.shodan.get_store"), \
             mock.patch("src.tools.shodan._get") as get:
            get.return_value = json.dumps({
                "total": 1,
                "matches": [{"ip_str": "1.2.3.4", "port": 80,
                             "product": "Apache httpd", "hostnames": ["ex.com"]}],
            })
            out = shodan_search_tool({"query": "apache 2.4.49", "limit": 5})
            url = get.call_args[0][0]
            # espaço vira %20 (URL-encoded) — não depende de aspas do shell
            self.assertIn("query=apache%202.4.49", url)
            self.assertIn("KEY123", url)
            self.assertIn("1.2.3.4:80", out)

    def test_http_error(self):
        import urllib.error
        with mock.patch("src.tools.shodan._read_key", return_value="KEY123"), \
             mock.patch("src.tools.shodan._get", side_effect=urllib.error.HTTPError(
                 "url", 401, "Unauthorized", {}, None)):
            r = shodan_search_tool({"query": "apache"})
        self.assertIn("ERRO Shodan HTTP 401", r)


if __name__ == "__main__":
    unittest.main()
