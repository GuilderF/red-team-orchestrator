"""Testes das tools de rede: proteção contra range e registro do ping sweep."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.network import (
    _analyze_headers,
    _check_network_size,
    _format_cert,
    _hostname_matches,
    _parse_cert_time,
    _parse_ip_addr,
    _parse_masscan,
    _parse_mdns,
    _parse_ping_sweep,
    _parse_ssl_enum,
    _run,
    _split_host_port,
    build_network_tools,
    cert_check_tool,
    http_headers_tool,
    http_request_tool,
    mdns_discover_tool,
    nikto_tool,
    nmap_syn_tool,
    nmap_tool,
    tls_config_tool,
)
from src.tools.registry import ToolRegistry


class TestRangeProtection(unittest.TestCase):
    def test_nmap_scan_rejects_cidr(self):
        out = nmap_tool({"target": "192.168.1.0/24"})
        self.assertIn("ping_sweep", out)

    def test_nmap_syn_rejects_cidr(self):
        out = nmap_syn_tool({"target": "10.0.0.0/8"})
        self.assertIn("ping_sweep", out)

    def test_nmap_syn_rejects_dash_range(self):
        out = nmap_syn_tool({"target": "192.168.1.1-254"})
        self.assertIn("ping_sweep", out)


class TestPingSweepRegistered(unittest.TestCase):
    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_network_tools(reg)
        self.assertIn("nmap_ping_sweep", reg.names())


class TestPingSweepParsing(unittest.TestCase):
    def test_parses_live_hosts(self):
        out = (
            "# Nmap 7.94 scan initiated\n"
            "Host: 192.168.1.1 ()\tStatus: Up\n"
            "Host: 192.168.1.5 ()\tStatus: Up\n"
            "Host: 192.168.1.9 ()\tStatus: Down\n"
            "# Nmap done at X -- 256 IP addresses (2 hosts up) scanned in 2.51 seconds\n"
        )
        live, summary = _parse_ping_sweep(out)
        self.assertEqual(live, ["192.168.1.1", "192.168.1.5"])
        self.assertIn("scanned in", summary)

    def test_parses_host_with_name(self):
        out = "Host: 192.168.1.10 (router.local)\tStatus: Up\n"
        live, _ = _parse_ping_sweep(out)
        self.assertEqual(live, ["192.168.1.10"])

    def test_network_size_guard_blocks_large(self):
        self.assertIsNotNone(_check_network_size("10.0.0.0/8"))

    def test_network_size_guard_allows_small(self):
        self.assertIsNone(_check_network_size("192.168.1.0/24"))
        self.assertIsNone(_check_network_size("127.0.0.1"))


class TestMasscanParsing(unittest.TestCase):
    def test_parses_open_hosts(self):
        out = (
            "#masscan\n"
            "open tcp 80 192.168.18.1 1788099836\n"
            "open tcp 443 192.168.18.45 1788099837\n"
            "open tcp 22 192.168.18.45 1788099837\n"
            "# end\n"
        )
        live, portmap = _parse_masscan(out)
        self.assertEqual(live, ["192.168.18.1", "192.168.18.45"])
        self.assertEqual(portmap["192.168.18.45"], ["tcp/22", "tcp/443"])

    def test_ignores_non_open_and_comments(self):
        out = (
            "#masscan\n"
            "closed tcp 80 192.168.18.7 1788099836\n"
            "# end\n"
        )
        live, _ = _parse_masscan(out)
        self.assertEqual(live, [])

    def test_masscan_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_network_tools(reg)
        self.assertIn("masscan_discover", reg.names())
        self.assertIn("masscan_scan", reg.names())

    def test_masscan_scan_output(self):
        from unittest import mock
        from src.tools import network
        with mock.patch.object(network, "_run_masscan", return_value=(
            "open tcp 80 192.168.18.1 1\nopen tcp 443 192.168.18.1 1\n", ""
        )):
            out = network.masscan_scan_tool({"target": "192.168.18.1", "ports": "1-1000"})
        self.assertIn("192.168.18.1", out)
        self.assertIn("tcp/80", out)
        self.assertIn("tcp/443", out)


class TestLocalNetworkParsing(unittest.TestCase):
    def test_parses_interfaces(self):
        out = (
            "1: lo    inet 127.0.0.1/8 scope host lo\n"
            "2: wlan0    inet 192.168.18.45/24 brd 192.168.18.255 scope global wlan0\n"
        )
        nets = _parse_ip_addr(out)
        self.assertEqual(nets, [("wlan0", "192.168.18.45/24", "192.168.18.0/24")])

    def test_local_network_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_network_tools(reg)
        self.assertIn("local_network", reg.names())


class TestSynScanFlags(unittest.TestCase):
    def test_os_and_service_detection_flags(self):
        with mock.patch("src.tools.network._run_sudo", return_value="ok") as m:
            out = nmap_syn_tool(
                {"target": "127.0.0.1", "os_detection": True, "service_detection": True}
            )
        self.assertEqual(out, "ok")
        cmd = m.call_args[0][0]
        self.assertIn("-O", cmd)
        self.assertIn("-sV", cmd)

    def test_no_flags_by_default(self):
        with mock.patch("src.tools.network._run_sudo", return_value="ok") as m:
            nmap_syn_tool({"target": "127.0.0.1"})
        cmd = m.call_args[0][0]
        self.assertNotIn("-O", cmd)
        self.assertNotIn("-sV", cmd)


class TestNiktoGuard(unittest.TestCase):
    def test_rejects_non_web_port(self):
        out = nikto_tool({"target": "109.172.46.83:22"})
        self.assertIn("não é um", out)
        self.assertIn("22", out)

    def test_rejects_smb_port(self):
        out = nikto_tool({"target": "10.0.0.1:445"})
        self.assertIn("não é um", out)

    def test_allows_web_port(self):
        with mock.patch("src.tools.network._run", return_value="ok"):
            out = nikto_tool({"target": "127.0.0.1:443"})
        self.assertEqual(out, "ok")

    def test_allows_url(self):
        with mock.patch("src.tools.network._run", return_value="ok"):
            out = nikto_tool({"target": "http://127.0.0.1"})
        self.assertEqual(out, "ok")


class TestHttpHeaders(unittest.TestCase):
    def test_analyze_present_missing_disclosure(self):
        headers = {
            "strict-transport-security": "max-age=31536000",
            "server": "nginx",
            "x-powered-by": "PHP/8.1",
        }
        out = _analyze_headers("https://x", headers)
        self.assertIn("strict-transport-security", out)
        self.assertIn("server: nginx", out)  # disclosure
        self.assertIn("content-security-policy", out)  # ausente

    def test_no_security_headers(self):
        out = _analyze_headers("https://x", {"server": "nginx"})
        self.assertIn("nenhum cabeçalho de segurança", out)

    def test_tool_missing_url(self):
        self.assertIn("informe a 'url'", http_headers_tool({"url": ""}))

    def test_tool_prepends_https(self):
        with mock.patch("src.tools.network._fetch_headers",
                        return_value=({"server": "nginx"}, "")) as m:
            http_headers_tool({"url": "example.com"})
        self.assertEqual(m.call_args[0][0], "https://example.com")

    def test_tool_error_propagates(self):
        with mock.patch("src.tools.network._fetch_headers",
                        return_value=({}, "ERRO: timeout")):
            out = http_headers_tool({"url": "https://x"})
        self.assertIn("ERRO", out)

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_network_tools(reg)
        self.assertIn("http_headers", reg.names())


class TestTlsConfig(unittest.TestCase):
    SAMPLE = """
| ssl-enum-ciphers: 
|   TLSv1.0: 
|     ciphers: 
|       TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (ecdh_x25519) - A
|       TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C
|     warnings: 
|       64-bit block cipher 3DES vulnerable to SWEET32 attack
|   TLSv1.2: 
|     ciphers: 
|       TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (ecdh_x25519) - A
|_  least strength: C
"""

    def test_parse_protocols_legacy_weak(self):
        out = _parse_ssl_enum(self.SAMPLE, "host", "443")
        self.assertIn("TLSv1.0", out)
        self.assertIn("TLSv1.2", out)
        self.assertIn("Inseguros/legados: TLSv1.0", out)
        self.assertIn("TLS_RSA_WITH_3DES_EDE_CBC_SHA (grau C)", out)
        self.assertIn("SWEET32", out)

    def test_parse_no_protocols(self):
        out = _parse_ssl_enum("| ssl-enum-ciphers: \n|_  No ciphers", "h", "443")
        self.assertIn("Nenhum protocolo", out)

    def test_split_host_port(self):
        self.assertEqual(_split_host_port("host"), ("host", "443"))
        self.assertEqual(_split_host_port("host:8443"), ("host", "8443"))
        self.assertEqual(_split_host_port("https://host"), ("host", "443"))
        self.assertEqual(_split_host_port("http://host:8080/path"), ("host", "8080"))

    def test_tool_missing_target(self):
        self.assertIn("informe o target", tls_config_tool({"target": ""}))

    def test_tool_parses_output(self):
        fake = mock.Mock(stdout=self.SAMPLE, stderr="")
        with mock.patch("src.tools.network.subprocess.run", return_value=fake):
            out = tls_config_tool({"target": "host:443"})
        self.assertIn("Análise TLS", out)
        self.assertIn("TLSv1.0", out)

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_network_tools(reg)
        self.assertIn("tls_config", reg.names())


class TestCertCheck(unittest.TestCase):
    def test_format_cert_flags_issues(self):
        cert = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("commonName", "example.com"),),),
            "notBefore": "Jan  1 00:00:00 2000 GMT",
            "notAfter": "Jan  1 00:00:00 2001 GMT",
            "subjectAltName": (("DNS", "example.com"),),
        }
        out = _format_cert("otherhost.example", cert)
        self.assertIn("EXPIRADO", out)
        self.assertIn("auto-assinado", out)
        self.assertIn("não consta", out)

    def test_format_cert_clean(self):
        cert = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("commonName", "Let's Encrypt"),),),
            "notBefore": "Jan  1 00:00:00 2020 GMT",
            "notAfter": "Jan  1 00:00:00 2030 GMT",
            "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
        }
        out = _format_cert("example.com", cert)
        self.assertIn("(nenhum detectado)", out)

    def test_ip_skips_hostname_mismatch(self):
        cert = {
            "subject": ((("commonName", "dev11.p4.market"),),),
            "issuer": ((("commonName", "Let's Encrypt"),),),
            "notBefore": "Jan  1 00:00:00 2020 GMT",
            "notAfter": "Jan  1 00:00:00 2030 GMT",
            "subjectAltName": (("DNS", "dev11.p4.market"),),
        }
        out = _format_cert("62.217.180.87", cert)
        self.assertNotIn("não consta", out)

    def test_hostname_matches(self):
        self.assertTrue(_hostname_matches("foo.example.com", "*.example.com"))
        self.assertTrue(_hostname_matches("example.com", "example.com"))
        self.assertFalse(_hostname_matches("evil.com", "example.com"))

    def test_parse_cert_time(self):
        self.assertIsNotNone(_parse_cert_time("Jan  1 00:00:00 2024 GMT"))
        self.assertIsNone(_parse_cert_time("bogus"))

    def test_tool_missing_target(self):
        self.assertIn("informe o target", cert_check_tool({"target": ""}))

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_network_tools(reg)
        self.assertIn("cert_check", reg.names())


class TestRunRetry(unittest.TestCase):
    def test_retries_on_timeout(self):
        import subprocess as sp
        timeout_err = sp.TimeoutExpired(cmd="x", timeout=1)
        ok = mock.Mock(stdout="ok", stderr="")
        with mock.patch("src.tools.network.subprocess.run",
                        side_effect=[timeout_err, ok]) as m:
            out = _run(["curl"], timeout=1, retries=1)
        self.assertEqual(out, "ok")
        self.assertEqual(m.call_count, 2)

    def test_no_retry_by_default(self):
        import subprocess as sp
        timeout_err = sp.TimeoutExpired(cmd="x", timeout=1)
        with mock.patch("src.tools.network.subprocess.run", side_effect=timeout_err) as m:
            out = _run(["curl"], timeout=1)
        self.assertIn("timeout", out)
        self.assertEqual(m.call_count, 1)


class TestHttpRequest(unittest.TestCase):
    def test_builds_command_with_headers_and_data(self):
        with mock.patch("src.tools.network._run", return_value="ok") as m:
            out = http_request_tool({
                "url": "http://127.0.0.1/api",
                "method": "POST",
                "headers": {"Content-Type": "application/json"},
                "data": '{"a": 1}',
            })
        self.assertEqual(out, "ok")
        cmd = m.call_args[0][0]
        self.assertEqual(cmd[0], "curl")
        self.assertIn("POST", cmd)
        self.assertIn("Content-Type: application/json", cmd)
        self.assertIn("--data", cmd)
        self.assertIn("http://127.0.0.1/api", cmd)

    def test_missing_url(self):
        self.assertIn("informe a 'url'", http_request_tool({"url": ""}))

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_network_tools(reg)
        self.assertIn("http_request", reg.names())


class TestAllPortsScan(unittest.TestCase):
    def test_is_all_ports(self):
        from src.tools.network import _is_all_ports
        for p in ("all", "-", "*", "1-65535", "full", "0-65535"):
            self.assertTrue(_is_all_ports(p))
        for p in ("22,80,443", "", None, "8080", "1-1000"):
            self.assertFalse(_is_all_ports(p))

    def test_syn_all_ports_uses_pminus_and_minrate(self):
        with mock.patch("src.tools.network._run_sudo", return_value="ok") as m:
            nmap_syn_tool({"target": "127.0.0.1", "ports": "1-65535"})
        cmd = m.call_args[0][0]
        self.assertIn("-p-", cmd)
        self.assertIn("--min-rate", cmd)

    def test_connect_scan_specific_ports(self):
        with mock.patch("src.tools.network._run", return_value="ok") as m:
            nmap_tool({"target": "127.0.0.1", "ports": "22,80"})
        cmd = m.call_args[0][0]
        self.assertIn("-p", cmd)
        self.assertNotIn("-p-", cmd)


class TestMdns(unittest.TestCase):
    def test_parse_mdns(self):
        out = (
            "+;eth0;IPv4;iPhone;_apple-mobdev2._tcp;local\n"
            "=;eth0;IPv4;iPhone;_apple-mobdev2._tcp;local;iPhone.local;192.168.15.25;62078;\n"
            "=;eth0;IPv4;iPhone;_airplay._tcp;local;iPhone.local;192.168.15.25;7000;\n"
            "=;eth0;IPv4;Android;_android._tcp;local;android.local;192.168.15.30;1234;\n"
            "=;eth0;IPv4;Ignora;_x._tcp;local;x.local;fe80::1;1234;\n"
        )
        devs = _parse_mdns(out)
        by_ip = {d["ip"]: d for d in devs}
        self.assertEqual(len(devs), 2)
        self.assertIn("192.168.15.25", by_ip)
        self.assertIn("_airplay._tcp", by_ip["192.168.15.25"]["types"])

    def test_mdns_discover_tool(self):
        out = "=;eth0;IPv4;iPhone;_apple-mobdev2._tcp;local;iPhone.local;192.168.15.25;62078;\n"
        with mock.patch("src.tools.network.subprocess.run",
                        return_value=mock.Mock(stdout=out, stderr="")):
            res = mdns_discover_tool({})
        self.assertIn("192.168.15.25", res)
        self.assertIn("MÓVEL", res)

    def test_mdns_discover_empty(self):
        with mock.patch("src.tools.network.subprocess.run",
                        return_value=mock.Mock(stdout="", stderr="")):
            res = mdns_discover_tool({})
        self.assertIn("nenhum", res)


if __name__ == "__main__":
    unittest.main()
