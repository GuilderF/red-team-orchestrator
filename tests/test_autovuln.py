"""Testes da tool auto_vuln_scan (nmap -sV + fingerprint→CVE + confirmação nuclei)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.autovuln import (
    _lookup_cves,
    auto_vuln_scan_tool,
    build_autovuln_tools,
    parse_nmap_services,
)
from src.tools.registry import ToolRegistry

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestParseNmapServices(unittest.TestCase):
    def test_parses_open_services(self):
        svcs = parse_nmap_services(NMAP_XML)
        self.assertEqual(len(svcs), 1)  # só a porta aberta
        self.assertEqual(svcs[0]["product"], "nginx")
        self.assertEqual(svcs[0]["version"], "1.18.0")
        self.assertEqual(svcs[0]["port"], "80")

    def test_no_services(self):
        self.assertEqual(parse_nmap_services("<nmaprun></nmaprun>"), [])


class TestAutoVulnScan(unittest.TestCase):
    def test_maps_and_confirms(self):
        rows = [{"cve_id": "CVE-2021-23017", "severity": "HIGH", "cvss": 7.7,
                 "description": "x", "match": "range", "range": "< 1.20.1"}]
        findings = [{"cve": "CVE-2021-23017", "name": "x", "severity": "high",
                     "template_id": "CVE-2021-23017", "host": "1.2.3.4", "matched_at": "u"}]
        with mock.patch("src.tools.autovuln.subprocess.run", return_value=mock.Mock(stdout=NMAP_XML, stderr="")), \
             mock.patch("src.tools.autovuln.query_by_product", return_value=rows), \
             mock.patch("src.tools.autovuln.run_nuclei", return_value=(findings, None)), \
             mock.patch("src.tools.autovuln.record_nuclei_findings", return_value=1):
            res = auto_vuln_scan_tool({"target": "1.2.3.4"})
        self.assertIn("nginx", res)
        self.assertIn("CVE-2021-23017", res)
        self.assertIn("CONFIRMADO", res)

    def test_no_services(self):
        with mock.patch("src.tools.autovuln.subprocess.run",
                        return_value=mock.Mock(stdout="<nmaprun></nmaprun>", stderr="")):
            res = auto_vuln_scan_tool({"target": "1.2.3.4"})
        self.assertIn("nenhum serviço", res)

    def test_missing_target(self):
        self.assertIn("informe", auto_vuln_scan_tool({}))

    def test_reports_exploit_for_confirmed_cve(self):
        rows = [{"cve_id": "CVE-2021-23017", "severity": "HIGH", "cvss": 7.7,
                 "description": "x", "match": "range", "range": "< 1.20.1"}]
        findings = [{"cve": "CVE-2021-23017", "name": "x", "severity": "high",
                     "template_id": "CVE-2021-23017", "host": "1.2.3.4", "matched_at": "u"}]
        exploit_rows = [{"EDB-ID": "49757", "Title": "vsftpd backdoor", "Type": "remote",
                         "Platform": "unix", "Path": "/tmp/49757.py"}]
        with mock.patch("src.tools.autovuln.subprocess.run",
                        return_value=mock.Mock(stdout=NMAP_XML, stderr="")), \
             mock.patch("src.tools.autovuln.query_by_product", return_value=rows), \
             mock.patch("src.tools.autovuln.run_nuclei", return_value=(findings, None)), \
             mock.patch("src.tools.autovuln.record_nuclei_findings", return_value=1), \
             mock.patch("src.tools.autovuln._searchsploit_for_cve", return_value=(exploit_rows, None)):
            res = auto_vuln_scan_tool({"target": "1.2.3.4"})
        self.assertIn("49757", res)
        self.assertIn("fetch_exploit", res)


class TestAutoVulnRegistered(unittest.TestCase):
    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_autovuln_tools(reg)
        self.assertIn("auto_vuln_scan", reg.names())


class TestLookupCves(unittest.TestCase):
    _ROW = {"cve_id": "CVE-2023-0001", "severity": "HIGH", "cvss": 7.0,
            "description": "", "match": "product", "range": ""}

    def test_product_match(self):
        with mock.patch("src.tools.autovuln.query_by_product", return_value=[dict(self._ROW)]):
            rows = _lookup_cves("postgresql", "postgresql", None)
        self.assertEqual(len(rows), 1)

    def test_falls_back_to_name(self):
        calls = []

        def fake_qp(product, version):
            calls.append(product)
            return [] if product == "PostgreSQL DB" else [dict(self._ROW)]

        with mock.patch("src.tools.autovuln.query_by_product", side_effect=fake_qp):
            rows = _lookup_cves("PostgreSQL DB", "postgresql", None)
        self.assertEqual(len(rows), 1)
        self.assertEqual(calls, ["PostgreSQL DB", "postgresql"])

    def test_falls_back_to_first_token(self):
        def fake_qp(product, version):
            return [] if product in ("FooBar Server", "foobar-server") else [dict(self._ROW)]

        with mock.patch("src.tools.autovuln.query_by_product", side_effect=fake_qp):
            rows = _lookup_cves("FooBar Server", "foobar-server", None)
        self.assertEqual(len(rows), 1)

    def test_no_match_returns_empty(self):
        with mock.patch("src.tools.autovuln.query_by_product", return_value=[]):
            self.assertEqual(_lookup_cves("Zzz", "zzz", None), [])


if __name__ == "__main__":
    unittest.main()
