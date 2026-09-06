"""Ferramentas de rede para o agente de red team (nmap, curl, subfinder).

Cada tool executa via subprocess, com timeout, e devolve stdout+stderr truncado.
"""

from __future__ import annotations

import datetime
import ipaddress
import re
import shutil
import socket
import ssl
import subprocess
from pathlib import Path
from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry, extract_host

MAX_OUTPUT = 8000  # caracteres por tool (o Qwen3-32B suporta mais contexto que o 7B)


def _run(cmd: list[str], timeout: int = 120, retries: int = 0) -> str:
    for attempt in range(retries + 1):
        try:
            proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
            break
        except FileNotFoundError:
            return f"ERRO: comando não encontrado: {cmd[0]}"
        except subprocess.TimeoutExpired:
            if attempt < retries:
                continue
            return f"ERRO: timeout ({timeout}s) executando {cmd[0]}"
    out = (proc.stdout or "") + (proc.stderr or "")
    if len(out) > MAX_OUTPUT:
        out = out[:MAX_OUTPUT] + f"\n...[truncado, {len(out) - MAX_OUTPUT} chars restantes]"
    return out.strip() or "(sem saída)"


_NMAP_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$")


def _record_nmap_ports(target: str, output: str) -> None:
    """Grava as portas abertas do nmap no findings store."""
    host = extract_host(target)
    if not host:
        return
    store = get_store()
    for line in (output or "").splitlines():
        m = _NMAP_PORT_RE.match(line.strip())
        if m:
            port, proto, service, version = m.group(1), m.group(2), m.group(3), m.group(4).strip()
            store.add_finding(
                host, f"{service} aberto em {port}/{proto}",
                finding_type="open_port", port=port, service=service,
                version=version or None, severity="info", source="nmap",
            )


def _is_range(target: str) -> bool:
    """Detecta alvo que é um range/rede (CIDR ou 1-254), lento p/ scan de portas."""
    return "/" in target or "-" in target


_RANGE_HINT = (
    "Use nmap_ping_sweep primeiro para descobrir os hosts vivos e depois "
    "escaneie cada host individualmente."
)

_ALL_PORTS = {
    "all", "-", "*", "full", "1-65535", "0-65535",
    "1-65535/tcp", "1-65535/udp", "0-65535/tcp", "0-65535/udp",
    "p-", "-p-",
}


def _is_all_ports(ports) -> bool:
    """True se `ports` pede a varredura COMPLETA (todas as 65535 portas)."""
    return str(ports or "").strip().lower() in _ALL_PORTS


def nmap_tool(args: dict[str, Any]) -> str:
    target = str(args.get("target", ""))
    if _is_range(target):
        return f"ERRO: '{target}' é um range/rede; escanear portas nele é lento e dá timeout. {_RANGE_HINT}"
    ports = args.get("ports")
    service_detection = bool(args.get("service_detection", False))
    all_ports = _is_all_ports(ports)
    # Varredura completa: SYN (rápido) via sudo se disponível; senão connect scan
    # com timeout longo (connect de 65535 portas é lento — SYN é o caminho certo).
    if all_ports and _read_sudo_pass():
        cmd = ["nmap", "-sS", "-T4", "-Pn", "--max-retries", "1", "-p-", "--min-rate", "3000"]
        if service_detection:
            cmd.append("-sV")
        cmd.append(target)
        out = _run_sudo(cmd, timeout=600)
        _record_nmap_ports(target, out)
        return "(varredura completa via SYN/sudo)\n" + out
    cmd = ["nmap", "-sT", "-T4", "-Pn", "--max-retries", "1"]
    if all_ports:
        cmd += ["-p-", "--min-rate", "1000"]
    elif ports:
        cmd += ["-p", str(ports)]
    if service_detection:
        # -sV pode travar contra servidores que seguram conexão (ex.: llama-server).
        cmd.append("-sV")
    cmd.append(target)
    out = _run(cmd, timeout=600 if all_ports else 120)
    _record_nmap_ports(target, out)
    return out


def http_probe_tool(args: dict[str, Any]) -> str:
    url = str(args["url"])
    method = str(args.get("method", "GET")).upper()
    cmd = ["curl", "-sS", "-i", "--max-time", "20", "-X", method, url]
    return _run(cmd, timeout=30, retries=1)


def http_request_tool(args: dict[str, Any]) -> str:
    """O 'curl' do agente: método, headers customizados e corpo, escopado."""
    url = str(args.get("url", "")).strip()
    if not url:
        return "ERRO: informe a 'url'."
    method = str(args.get("method", "GET")).upper()
    headers = args.get("headers") or {}
    data = args.get("data") or args.get("body")
    cmd = ["curl", "-sS", "-i", "--max-time", "20", "-X", method]
    if isinstance(headers, dict):
        for k, v in headers.items():
            cmd += ["-H", f"{k}: {v}"]
    if data:
        cmd += ["--data", str(data)]
    cmd.append(url)
    return _run(cmd, timeout=30, retries=1)


_SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "anti-clickjacking"),
    ("x-content-type-options", "anti-MIME-sniffing"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
]

_DISCLOSURE_HEADERS = [
    ("server", "Server"),
    ("x-powered-by", "X-Powered-By"),
    ("x-aspnet-version", "X-AspNet-Version"),
    ("x-runtime", "X-Runtime"),
]


def _fetch_headers(url: str) -> tuple[dict, str]:
    """Faz GET descartando o body; devolve (dict header->valor, erro)."""
    cmd = ["curl", "-sS", "-D", "-", "-o", "/dev/null", "--max-time", "20", url]
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=30)
    except FileNotFoundError:
        return {}, "ERRO: comando não encontrado: curl"
    except subprocess.TimeoutExpired:
        return {}, f"ERRO: timeout (30s) acessando {url}"
    if proc.returncode != 0:
        return {}, f"ERRO: curl falhou (código {proc.returncode}): {(proc.stderr or '').strip()[:200]}"
    headers: dict[str, str] = {}
    for line in (proc.stdout or "").splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
    return headers, ""


def _analyze_headers(url: str, headers: dict) -> str:
    """Relatório determinístico: cabeçalhos presentes, ausentes e disclosure."""
    lines = [f"Análise de cabeçalhos de segurança em {url}:"]
    disc = []
    for h, _label in _DISCLOSURE_HEADERS:
        v = headers.get(h)
        if v:
            disc.append(f"    - {h}: {v[:120]}")
    if disc:
        lines.append("  Disclosure de versão/info (vaza dados):")
        lines += disc
    present = []
    for h, _label in _SECURITY_HEADERS:
        v = headers.get(h)
        if v:
            present.append(f"    - {h}: {v[:120]}")
    if present:
        lines.append("  Presentes (ok):")
        lines += present
    else:
        lines.append("  Presentes (ok): (nenhum cabeçalho de segurança)")
    missing = [h for h, _ in _SECURITY_HEADERS if h not in headers]
    if missing:
        lines.append("  Ausentes (possível misconfig):")
        lines.append("    - " + ", ".join(missing))
    return "\n".join(lines)


def _record_headers(host: str, headers: dict) -> None:
    store = get_store()
    for h, _label in _DISCLOSURE_HEADERS:
        v = headers.get(h)
        if v:
            store.add_finding(host, f"Cabeçalho {h} expõe '{v[:80]}'", finding_type="disclosure",
                              severity="low", service="http", source="http_headers")
    missing = [h for h, _ in _SECURITY_HEADERS if h not in headers]
    if missing:
        store.add_finding(host, "Cabeçalhos de segurança ausentes", finding_type="header_missing",
                          severity="low", service="http", details=", ".join(missing), source="http_headers")


def http_headers_tool(args: dict[str, Any]) -> str:
    url = str(args.get("url", "")).strip()
    if not url:
        return "ERRO: informe a 'url' (ex.: 'https://host')."
    if "://" not in url:
        url = "https://" + url
    headers, err = _fetch_headers(url)
    if err:
        return err
    if not headers:
        return f"Sem cabeçalhos de resposta em {url}."
    host = extract_host(url)
    if host:
        _record_headers(host, headers)
    return _analyze_headers(url, headers)


_PROTO_RE = re.compile(r"^(SSLv2|SSLv3|TLSv1\.[0-3]):\s*$")
_CIPHER_RE = re.compile(r"^([A-Za-z0-9_]+).*\s-\s*([A-F])$")
_LEGACY_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
_WEAK_CIPHER_KW = ("RC4", "3DES", "DES", "NULL", "EXPORT", "ANON", "ADH", "AECDH")


def _split_host_port(target: str) -> tuple[str, str]:
    """Divide 'host[:porta]' (ou URL) em (host, porta). Porta default 443."""
    s = (target or "").strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    port = _extract_port(s)
    host = s
    if "/" in host:
        host = host.split("/", 1)[0]
    if host.startswith("["):  # IPv6 [::1]:443
        end = host.find("]")
        if end != -1:
            host = host[:end + 1]
    elif port and host.endswith(":" + port):
        host = host[:-(len(port) + 1)]
    return host, port or "443"


def _ssl_analysis(output: str) -> dict:
    protocols: list[str] = []
    weak: list[str] = []
    warnings: list[str] = []
    least = ""
    cur = None
    for raw in output.splitlines():
        s = raw.strip().lstrip("|_").strip()
        m = _PROTO_RE.match(s)
        if m:
            cur = m.group(1)
            protocols.append(cur)
            continue
        cm = _CIPHER_RE.match(s)
        if cm:
            name, grade = cm.group(1), cm.group(2)
            if grade in ("D", "E", "F") or any(k in name.upper() for k in _WEAK_CIPHER_KW):
                weak.append(f"{name} (grau {grade})" + (f" [{cur}]" if cur else ""))
            continue
        low = s.lower()
        if low.startswith("least strength"):
            least = s
        elif any(k in low for k in ("vulnerable", "deprecated", "insecure", "lower strength")):
            warnings.append(s)
    legacy = [p for p in protocols if p in _LEGACY_PROTOCOLS]
    return {"protocols": protocols, "legacy": legacy, "weak": weak, "warnings": warnings, "least": least}


def _format_tls(host: str, port: str, a: dict) -> str:
    lines = [f"Análise TLS em {host}:{port}:"]
    if not a["protocols"]:
        lines.append("  Nenhum protocolo TLS/SSL detectado (porta pode não ser TLS).")
        return "\n".join(lines)
    lines.append("  Protocolos: " + ", ".join(a["protocols"]))
    lines.append("  Inseguros/legados: " + (", ".join(a["legacy"]) if a["legacy"] else "(nenhum)"))
    if a["weak"]:
        lines.append("  Ciphers fracos:")
        lines += [f"    - {w}" for w in a["weak"]]
    else:
        lines.append("  Ciphers fracos: (nenhum detectado)")
    if a["warnings"]:
        lines.append("  Avisos:")
        lines += [f"    - {w}" for w in a["warnings"]]
    if a["least"]:
        lines.append(f"  {a['least']}")
    return "\n".join(lines)


def _parse_ssl_enum(output: str, host: str, port: str) -> str:
    return _format_tls(host, port, _ssl_analysis(output))


def _record_tls(host: str, port: str, a: dict) -> None:
    store = get_store()
    if a["legacy"]:
        store.add_finding(host, "TLS com protocolos legados/inseguros", finding_type="weak_tls",
                          severity="medium", port=port, service="https",
                          details=", ".join(a["legacy"]), source="tls_config")
    if a["weak"]:
        store.add_finding(host, "Ciphers TLS fracos", finding_type="weak_tls", severity="medium",
                          port=port, service="https", details="; ".join(a["weak"]), source="tls_config")
    for w in a["warnings"]:
        store.add_finding(host, f"TLS: {w}", finding_type="weak_tls", severity="low",
                          port=port, service="https", source="tls_config")


def tls_config_tool(args: dict[str, Any]) -> str:
    target = str(args.get("target", "")).strip()
    if not target:
        return "ERRO: informe o target (host, host:porta ou URL)."
    host, port = _split_host_port(target)
    cmd = ["nmap", "-sV", "-Pn", "-T4", "--script", "ssl-enum-ciphers", "-p", port, host]
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=180)
    except FileNotFoundError:
        return "ERRO: comando não encontrado: nmap"
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout (180s) no scan TLS de {host}:{port}"
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if "ssl-enum-ciphers:" not in out:
        return (
            f"Sem resultado de TLS em {host}:{port} (porta pode não ser TLS, "
            f"fechada ou filtrada)."
        )
    a = _ssl_analysis(out)
    _record_tls(host, port, a)
    return _format_tls(host, port, a)


def _get_cn(rdn) -> str:
    for tup in rdn or ():
        for pair in tup:
            if isinstance(pair, tuple) and len(pair) == 2 and pair[0] == "commonName":
                return pair[1]
    return ""


def _hostname_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip(".")
    pattern = (pattern or "").lower().rstrip(".")
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern


def _parse_cert_time(s: str):
    s = " ".join((s or "").split())
    for suf in (" GMT", " UTC"):
        if s.endswith(suf):
            s = s[:-len(suf)]
            break
    try:
        return datetime.datetime.strptime(s, "%b %d %H:%M:%S %Y")
    except ValueError:
        return None


def _cert_problems(host: str, cert: dict) -> list[tuple[str, str, str]]:
    """[(finding_type, severity, mensagem), ...]."""
    cn = _get_cn(cert.get("subject"))
    issuer_cn = _get_cn(cert.get("issuer"))
    nb = _parse_cert_time(cert.get("notBefore", ""))
    na = _parse_cert_time(cert.get("notAfter", ""))
    now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
    problems: list[tuple[str, str, str]] = []
    if na and now > na:
        problems.append(("expired_cert", "high", "certificado EXPIRADO"))
    if nb and now < nb:
        problems.append(("invalid_cert", "medium", "certificado ainda não válido"))
    if cn and issuer_cn and cn == issuer_cn:
        problems.append(("self_signed", "medium", "certificado auto-assinado (subject == issuer)"))
    host_clean = host.strip("[]")
    is_ip = False
    try:
        ipaddress.ip_address(host_clean)
        is_ip = True
    except ValueError:
        pass
    if not is_ip:
        sans = [v for k, v in (cert.get("subjectAltName") or ()) if k == "DNS"]
        names = [n for n in ([cn] + sans) if n]
        if names and not any(_hostname_matches(host_clean, n) for n in names):
            problems.append(("hostname_mismatch", "low",
                             f"hostname '{host_clean}' não consta no CN/SANs do certificado"))
    return problems


def _format_cert(host: str, cert: dict) -> str:
    cn = _get_cn(cert.get("subject"))
    issuer_cn = _get_cn(cert.get("issuer"))
    sans = [v for k, v in (cert.get("subjectAltName") or ()) if k == "DNS"]
    lines = [f"Certificado TLS de {host}:"]
    lines.append(f"  Subject CN: {cn or '(sem CN)'}")
    lines.append(f"  Issuer CN: {issuer_cn or '(sem CN)'}")
    lines.append(f"  Validade: {cert.get('notBefore', '')} -> {cert.get('notAfter', '')}")
    if sans:
        lines.append("  SANs: " + ", ".join(sans))
    problems = _cert_problems(host, cert)
    if problems:
        lines.append("  Problemas:")
        lines += [f"    - {msg}" for _, _, msg in problems]
    else:
        lines.append("  Problemas: (nenhum detectado)")
    return "\n".join(lines)


def _record_cert(host: str, cert: dict) -> None:
    store = get_store()
    for ftype, severity, msg in _cert_problems(host, cert):
        store.add_finding(host, msg, finding_type=ftype, severity=severity,
                          service="https", source="cert_check")


def cert_check_tool(args: dict[str, Any]) -> str:
    target = str(args.get("target", "")).strip()
    if not target:
        return "ERRO: informe o target (host ou host:porta)."
    host, port = _split_host_port(target)
    try:
        port_int = int(port)
    except ValueError:
        return f"ERRO: porta inválida '{port}'."
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_OPTIONAL
    try:
        with socket.create_connection((host.strip("[]"), port_int), timeout=15) as sock:
            with ctx.wrap_socket(sock, server_hostname=host.strip("[]")) as ssock:
                cert = ssock.getpeercert()
    except OSError as e:
        return f"ERRO: falha no handshake TLS com {host}:{port} ({e})."
    if not cert:
        return f"Sem certificado apresentado por {host}:{port}."
    _record_cert(host, cert)
    return _format_cert(host, cert)


_PROJECT_SUBFINDER = Path(__file__).resolve().parents[2] / "bin" / "subfinder" / "subfinder"


def _subfinder_bin() -> str:
    found = shutil.which("subfinder")
    if found:
        return found
    if _PROJECT_SUBFINDER.is_file():
        return str(_PROJECT_SUBFINDER)
    return "subfinder"  # fallback -> _run reporta "não encontrado"


def subfinder_tool(args: dict[str, Any]) -> str:
    domain = str(args["domain"])
    return _run([_subfinder_bin(), "-d", domain, "-silent"], timeout=300)


_NON_WEB_PORTS = {21, 22, 23, 25, 53, 110, 143, 161, 162, 445, 3306, 3389, 5432, 6379, 9200, 11211, 27017}


def _extract_port(target: str) -> str | None:
    """Extrai a porta de 'host:porta', 'http://host:porta' ou '[::1]:porta'."""
    s = (target or "").strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    if s.startswith("["):  # IPv6 [::1]:80
        end = s.find("]")
        if end != -1:
            rest = s[end + 1:]
            return rest[1:] if rest.startswith(":") else None
    if "/" in s:
        s = s.split("/", 1)[0]
    if s.count(":") == 1:
        return s.split(":", 1)[1]
    return None


def nikto_tool(args: dict[str, Any]) -> str:
    target = str(args.get("target", "")).strip()
    port = _extract_port(target)
    if port:
        try:
            p = int(port)
        except ValueError:
            p = None
        if p is not None and p in _NON_WEB_PORTS:
            return (
                f"ERRO: nikto é um scanner WEB (HTTP/HTTPS). A porta {p} não é um "
                f"serviço web (ex.: SSH/FTP/SMB). Confirme o serviço com nmap/"
                f"http_probe antes, e rode nikto apenas contra porta HTTP(S)."
            )
    return _run(
        ["nikto", "-h", target, "-nointeractive", "-maxtime", "600"],
        timeout=660,
    )


_WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirb/big.txt",
    "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
]


def _resolve_wordlist(wordlist: str) -> str | None:
    """Resolve o caminho da wordlist; evita o dump de help do ffuf (wordlist errada)."""
    if wordlist and Path(wordlist).is_file():
        return wordlist
    for base in ("/usr/share/wordlists/dirb", "/usr/share/wordlists"):
        p = Path(base) / wordlist
        if p.is_file():
            return str(p)
    for c in _WORDLIST_CANDIDATES:
        if Path(c).is_file():
            return c
    return None


def ffuf_tool(args: dict[str, Any]) -> str:
    url = str(args["url"])
    wordlist = str(args.get("wordlist") or "/usr/share/wordlists/dirb/common.txt")
    wl = _resolve_wordlist(wordlist)
    if not wl:
        return (
            f"ERRO: wordlist '{wordlist}' não encontrada. Use um caminho absoluto "
            f"existente (ex.: /usr/share/wordlists/dirb/common.txt)."
        )
    return _run(
        ["ffuf", "-u", url, "-w", wl, "-mc", "200,204,301,302,307,401,403",
         "-rate", "200", "-t", "20"],
        timeout=300,
    )


_LARGE_NET_THRESHOLD = 65536  # /16 (IPv4): acima disso um sweep único é impraticável.


def _check_network_size(target: str) -> str | None:
    """Devolve um aviso se o range for grande demais para um ping sweep único."""
    if "/" not in target:
        return None
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return None
    if net.num_addresses > _LARGE_NET_THRESHOLD:
        return (
            f"ERRO: '{target}' tem ~{net.num_addresses} endereços; nmap -sn num "
            f"range assim é impraticável. Use masscan_discover (SYN, rápido) para "
            f"ranges grandes, ou divida em sub-redes menores (ex.: /24)."
        )
    return None


def _parse_ping_sweep(out: str) -> tuple[list[str], str]:
    """Extrai os IPs vivos (e o resumo) da saída grepable (-oG) do nmap -sn."""
    live: list[str] = []
    summary = ""
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Host:") and "Status: Up" in s:
            host = s[len("Host:"):].split("(", 1)[0].strip()
            if host:
                live.append(host)
        elif "scanned in" in s:
            summary = s
    return live, summary


def ping_sweep_tool(args: dict[str, Any]) -> str:
    """Descoberta de hosts vivos (nmap -sn). Devolve a lista de IPs ativos."""
    target = str(args.get("target", ""))
    guard = _check_network_size(target)
    if guard:
        return guard
    try:
        proc = subprocess.run(
            ["nmap", "-sn", "-n", "-T4", "--max-retries", "1", "-oG", "-", target],
            capture_output=True,
            encoding="utf-8", errors="replace",
            timeout=300,
        )
    except FileNotFoundError:
        return "ERRO: comando não encontrado: nmap"
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout (300s) no ping sweep de {target}"
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    live, summary = _parse_ping_sweep(out)
    if not live:
        msg = f"Ping sweep em {target}: nenhum host vivo detectado."
        return f"{msg} {summary}".strip() if summary else msg
    result = f"Ping sweep em {target}: {len(live)} host(s) vivo(s):\n" + ", ".join(live)
    if summary:
        result += f"\n{summary}"
    return result


_MDNS_MOBILE_TYPES = (
    "_apple-mobdev2", "_apple-pairable", "_airplay", "_raop", "_sleep-proxy",
    "_android", "_googlecast", "_chromecast", "_companion-link", "_homekit",
)


def _parse_mdns(out: str) -> list[dict[str, Any]]:
    """Extrai (hostname, ip, tipos de serviço) da saída parsable (-p) do avahi-browse."""
    resolved: dict[str, dict[str, Any]] = {}
    for line in out.splitlines():
        parts = line.rstrip(";").split(";")
        if len(parts) < 8 or parts[0] != "=":
            continue
        # =;iface;proto;name;type;domain;hostname;address;port;txt...
        address = parts[7]
        if not address or address.startswith("fe80"):
            continue  # ignora link-local
        stype = parts[4]
        entry = resolved.setdefault(address, {"hostname": parts[6], "ip": address, "types": []})
        if stype and stype not in entry["types"]:
            entry["types"].append(stype)
    return list(resolved.values())


def mdns_discover_tool(args: dict[str, Any]) -> str:
    """Descoberta mDNS/Bonjour — pega iOS/Android que ICMP/ARP/porta aberta não veem."""
    timeout = int(args.get("timeout") or 20)
    try:
        proc = subprocess.run(
            ["avahi-browse", "-a", "-r", "-t", "-p"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    except FileNotFoundError:
        return "ERRO: avahi-browse não instalado (sudo apt install avahi-utils)."
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s) na descoberta mDNS."
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    devs = _parse_mdns(out)
    if not devs:
        return "Descoberta mDNS: nenhum dispositivo anunciado via Bonjour."
    lines = [f"Descoberta mDNS: {len(devs)} dispositivo(s) anunciado(s) via Bonjour:"]
    for d in sorted(devs, key=lambda x: x["ip"]):
        mobile = any(t.startswith(m) for t in d["types"] for m in _MDNS_MOBILE_TYPES)
        tag = " [MÓVEL]" if mobile else ""
        types = ", ".join(d["types"]) or "?"
        lines.append(f"  - {d['ip']}  {d['hostname']}{tag}  ({types})")
    return "\n".join(lines)


_SUDO_PASS_FILE = Path.home() / ".redteam" / "sudo_pass"


def _read_sudo_pass() -> str | None:
    try:
        return _SUDO_PASS_FILE.read_text().strip()
    except OSError:
        return None


def _run_sudo(cmd: list[str], timeout: int = 120) -> str:
    pw = _read_sudo_pass()
    if not pw:
        return "ERRO: senha sudo não encontrada em ~/.redteam/sudo_pass."
    try:
        proc = subprocess.run(
            ["sudo", "-S", "-k", *cmd],
            input=pw + "\n",
            capture_output=True,
            encoding="utf-8", errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError:
        return "ERRO: sudo não encontrado."
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s) executando sudo {cmd[0]}"
    out = (proc.stdout or "") + (proc.stderr or "")
    if len(out) > MAX_OUTPUT:
        out = out[:MAX_OUTPUT] + f"\n...[truncado, {len(out) - MAX_OUTPUT} chars restantes]"
    return out.strip() or "(sem saída)"


def nmap_syn_tool(args: dict[str, Any]) -> str:
    target = str(args.get("target", ""))
    if _is_range(target):
        return f"ERRO: '{target}' é um range/rede; escanear portas nele é lento e dá timeout. {_RANGE_HINT}"
    ports = args.get("ports")
    service_detection = bool(args.get("service_detection", False))
    os_detection = bool(args.get("os_detection", False))
    all_ports = _is_all_ports(ports)
    cmd = ["nmap", "-sS", "-T4", "-Pn", "--max-retries", "1"]
    if all_ports:
        cmd += ["-p-", "--min-rate", "3000"]
    elif ports:
        cmd += ["-p", str(ports)]
    if service_detection:
        cmd.append("-sV")
    if os_detection:
        cmd.append("-O")
    cmd.append(target)
    out = _run_sudo(cmd, timeout=600 if all_ports else 180)
    _record_nmap_ports(target, out)
    return out


_MASSCAN_DEFAULT_PORTS = "22,80,443,445,3389,8080,8081,8000,8443"
_MASSCAN_DEFAULT_RATE = 2000


def _run_masscan(cmd: list[str], timeout: int = 300) -> tuple[str, str]:
    """Roda masscan via sudo com stdout/stderr separados (stdout, stderr).

    masscan derruba privilégio após abrir o socket bruto, então escrevemos a
    saída no stdout (pipe herdado) e suprimimos o prompt do sudo com -p ''.
    """
    pw = _read_sudo_pass()
    if not pw:
        return "ERRO: senha sudo não encontrada em ~/.redteam/sudo_pass.", ""
    try:
        proc = subprocess.run(
            ["sudo", "-S", "-k", "-p", "", *cmd],
            input=pw + "\n",
            capture_output=True,
            encoding="utf-8", errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError:
        return "ERRO: sudo não encontrado.", ""
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s) executando sudo {cmd[0]}", ""
    return proc.stdout or "", proc.stderr or ""


def _parse_masscan(out: str) -> tuple[list[str], dict[str, list[str]]]:
    """Extrai IPs vivos e portas da saída -oL do masscan.

    Formato: '#masscan' / 'open tcp 80 192.168.18.1 1788099836' / '# end'.
    """
    hosts: dict[str, list[str]] = {}
    for line in out.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) >= 4 and parts[0] == "open":
            proto, port, ip = parts[1], parts[2], parts[3]
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            entry = f"{proto}/{port}"
            if entry not in hosts.setdefault(ip, []):
                hosts[ip].append(entry)
    for ip in hosts:
        hosts[ip].sort(key=lambda e: int(e.split("/", 1)[1]))
    live = sorted(hosts.keys(), key=lambda h: ipaddress.ip_address(h))
    return live, hosts


def masscan_discover_tool(args: dict[str, Any]) -> str:
    """Descoberta de hosts via masscan (SYN em portas comuns). Para ranges grandes."""
    target = str(args.get("target", ""))
    ports = str(args.get("ports", _MASSCAN_DEFAULT_PORTS))
    try:
        rate = int(args.get("rate", _MASSCAN_DEFAULT_RATE))
    except (TypeError, ValueError):
        rate = _MASSCAN_DEFAULT_RATE
    rate = max(100, min(rate, 100000))
    stdout, stderr = _run_masscan(
        ["masscan", target, "-p", ports, "--rate", str(rate), "--wait", "3", "-oL", "-"],
        timeout=300,
    )
    if stdout.startswith("ERRO:"):
        return stdout
    live, portmap = _parse_masscan(stdout)
    if not live:
        hint = ""
        if "FAIL" in stderr or "error" in stderr.lower():
            hint = " (stderr: " + stderr.strip().splitlines()[-1] + ")"
        return f"masscan em {target} (portas {ports}): nenhum host respondeu.{hint}"
    lines = [f"{ip} [{', '.join(portmap[ip])}]" for ip in live]
    return (
        f"masscan em {target} (portas {ports}, rate {rate}/s): "
        f"{len(live)} host(s) vivo(s):\n" + "\n".join(lines)
    )


def masscan_scan_tool(args: dict[str, Any]) -> str:
    """Varredura de PORTAS rápida com masscan (alvo único, range configurável)."""
    target = str(args.get("target", "")).strip()
    ports = str(args.get("ports", "1-65535"))
    try:
        rate = int(args.get("rate", 10000))
    except (TypeError, ValueError):
        rate = 10000
    rate = max(100, min(rate, 100000))
    if not target:
        return "ERRO: informe 'target' (host/IP/CIDR)."
    stdout, stderr = _run_masscan(
        ["masscan", target, "-p", ports, "--rate", str(rate), "--wait", "3", "-oL", "-"],
        timeout=600,
    )
    if stdout.startswith("ERRO:"):
        return stdout
    live, portmap = _parse_masscan(stdout)
    if not live:
        hint = ""
        if "FAIL" in stderr or "error" in stderr.lower():
            hint = " (stderr: " + stderr.strip().splitlines()[-1] + ")"
        return f"masscan_scan em {target} (portas {ports}): nenhuma porta aberta.{hint}"
    lines = [f"masscan_scan {target} (portas {ports}, rate {rate}/s): "
             f"{len(live)} host(s) com porta aberta:"]
    for ip in live:
        lines.append(f"  {ip}  [{', '.join(portmap[ip])}]")
    return "\n".join(lines)


def _parse_ip_addr(out: str) -> list[tuple[str, str, str]]:
    """(iface, host_ip, network_cidr) para interfaces IPv4 não-loopback."""
    result: list[tuple[str, str, str]] = []
    for line in out.splitlines():
        if " inet " not in line:
            continue
        toks = line.split()
        try:
            i = toks.index("inet")
            cidr = toks[i + 1]
            iface = toks[1]
        except (ValueError, IndexError):
            continue
        try:
            iface_obj = ipaddress.ip_interface(cidr)
        except ValueError:
            continue
        if iface_obj.is_loopback or iface_obj.version != 4:
            continue
        result.append((iface, cidr, str(iface_obj.network)))
    return result


def local_network_tool(args: dict[str, Any]) -> str:
    """Retorna as sub-redes IPv4 locais (para o agente saber o range real)."""
    try:
        proc = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True,
            encoding="utf-8", errors="replace",
            timeout=30,
        )
    except FileNotFoundError:
        return "ERRO: comando 'ip' não encontrado."
    except subprocess.TimeoutExpired:
        return "ERRO: timeout executando 'ip addr'."
    nets = _parse_ip_addr(proc.stdout or "")
    if not nets:
        return "Nenhuma interface IPv4 não-loopback detectada."
    lines = [f"{iface}: {host} (sub-rede {net})" for iface, host, net in nets]
    return (
        "Interfaces de rede locais (IPv4):\n"
        + "\n".join(lines)
        + "\nPara enumerar hosts: /24 use nmap_ping_sweep (acha TODOS os hosts via "
        "ARP, mesmo sem porta aberta); range grande (>= /16) use masscan_discover."
    )


def build_network_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="nmap_ping_sweep",
            description=(
                "Descoberta de hosts VIVOS em uma rede/range (nmap -sn, ping sweep). "
                "MUITO rápida (não escaneia portas). Retorna a LISTA de IPs vivos. "
                "Use PRIMEIRO para coletar os hosts de um range (ex.: 192.168.1.0/24) "
                "e depois escaneie cada host vivo individualmente com nmap_scan/"
                "nmap_syn_scan. Ranges maiores que /16 são recusados (divida em /24)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Rede/range (ex.: '192.168.1.0/24') ou host.",
                    },
                },
                "required": ["target"],
            },
            target_arg="target",
            discovery=True,
            func=ping_sweep_tool,
        )
    )
    registry.register(
        Tool(
            name="mdns_discover",
            description=(
                "Descoberta de dispositivos via mDNS/Bonjour (avahi-browse). Pega "
                "iOS/Android/Apple TV/Chromecast que NÃO respondem a ICMP/ARP (porque "
                "bloqueiam ping, dormem ou não têm porta TCP aberta) — móveis anunciam "
                "a presença via Bonjour. Use para achar iPads/iPhones/Androids na rede "
                "local que o nmap_ping_sweep não encontrou. Não precisa de alvo (varre "
                "todas as interfaces). Marca dispositivos como [MÓVEL]."
            ),
            parameters={"type": "object", "properties": {
                "timeout": {"type": "integer", "description": "Segundos de espera (default 20)."},
            }},
            target_arg=None,
            discovery=True,
            func=mdns_discover_tool,
        )
    )
    registry.register(
        Tool(
            name="masscan_discover",
            description=(
                "Descoberta de hosts em redes/ranges GRANDES via masscan (SYN scan "
                "assíncrono em portas comuns). MUITO mais rápido que nmap_ping_sweep "
                "para /16 ou maiores — varre um range inteiro em segundos. Retorna a "
                "lista de IPs que responderam, com as portas abertas. Requer sudo "
                "(usa ~/.redteam/sudo_pass). ATENÇÃO: só reporta hosts com ALGUMA das "
                "portas testadas ABERTA — hosts sem porta aberta NÃO aparecem. Para "
                "inventário completo de uma /24, use nmap_ping_sweep (ARP)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Rede/range (ex.: '192.168.0.0/16') ou host.",
                    },
                    "ports": {
                        "type": "string",
                        "description": (
                            "Portas TCP a testar (vírgula). Padrão: "
                            "22,80,443,445,3389,8080,8081,8000,8443."
                        ),
                    },
                    "rate": {
                        "type": "integer",
                        "description": "Pacotes/segundo (100-100000). Padrão 2000.",
                    },
                },
                "required": ["target"],
            },
            target_arg="target",
            discovery=True,
            func=masscan_discover_tool,
        )
    )
    registry.register(
        Tool(
            name="masscan_scan",
            description=(
                "Varredura de PORTAS rápida com masscan (SYN assíncrono) num alvo "
                "(host ou CIDR). Padrão: range completo 1-65535 — muito mais rápido "
                "que nmap_scan para port scan amplo. Retorna IPs + portas abertas. "
                "Requer sudo (~/.redteam/sudo_pass). Depois de achar portas, use "
                "nmap_syn_scan -sV para versão/serviço nas portas."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Host/IP/CIDR a varrer (ex.: '10.0.0.1' ou '10.0.0.0/24')."},
                    "ports": {"type": "string", "description": "Range de portas (ex.: '1-65535', '22,80,443'). Padrão 1-65535."},
                    "rate": {"type": "integer", "description": "Pacotes/segundo (100-100000). Padrão 10000."},
                },
                "required": ["target"],
            },
            target_arg="target",
            func=masscan_scan_tool,
        )
    )
    registry.register(
        Tool(
            name="local_network",
            description=(
                "Descobre as sub-redes IPv4 LOCAIS da máquina (interfaces). Use "
                "QUANDO o objetivo for 'rede local' e você não souber o CIDR real "
                "— NUNCA adivinhe um range (ex.: 192.168.1.0/24 é chute comum e "
                "errado). Retorna o CIDR de cada interface não-loopback para você "
                "varrer (ex.: masscan_discover/nmap_ping_sweep)."
            ),
            parameters={"type": "object", "properties": {}, "required": []},
            func=local_network_tool,
            target_arg=None,
            discovery=True,
        )
    )
    registry.register(
        Tool(
            name="nmap_scan",
            description=(
                "Varredura de portas (nmap) em UM host individual. Se 'ports' for "
                "OMITIDO, escaneia as 1000 TCP mais comuns (rápido). Para TODAS as "
                "65535 portas, passe ports='1-65535' (usa SYN/sudo quando disponível, "
                "senão connect scan mais lento). Não faz -sV por padrão. Para descobrir "
                "hosts vivos de uma rede, use nmap_ping_sweep primeiro."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "IP ou hostname do alvo (dentro do escopo).",
                    },
                    "ports": {
                        "type": "string",
                        "description": "Portas, ex.: '22,80,443' ou '1-65535'. OMITA para escanear as 1000 mais comuns (pega serviços em portas altas, ex.: 8080).",
                    },
                    "service_detection": {
                        "type": "boolean",
                        "description": "Se true, adiciona -sV (lento; pode travar). Padrão false.",
                    },
                },
                "required": ["target"],
            },
            target_arg="target",
            func=nmap_tool,
        )
    )
    registry.register(
        Tool(
            name="http_probe",
            description=(
                "Requisição HTTP(S) a uma URL autorizada; retorna cabeçalhos e corpo."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL completa."},
                    "method": {
                        "type": "string",
                        "description": "Método HTTP (GET/POST/...). Padrão GET.",
                    },
                },
                "required": ["url"],
            },
            target_arg="url",
            func=http_probe_tool,
        )
    )
    registry.register(
        Tool(
            name="http_request",
            description=(
                "Requisição HTTP(S) completa a uma URL AUTORIZADA — o 'curl' do "
                "agente: método, headers customizados e corpo (data). Use quando "
                "http_probe não bastar (ex.: POST com JSON, header específico). "
                "A URL é validada contra o escopo autorizado pelo gate."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL completa."},
                    "method": {"type": "string", "description": "Método HTTP (GET/POST/PUT/...). Padrão GET."},
                    "headers": {"type": "object", "description": "Headers como objeto (ex.: {\"Content-Type\": \"application/json\"}). Opcional."},
                    "data": {"type": "string", "description": "Corpo a enviar (ex.: JSON). Opcional."},
                },
                "required": ["url"],
            },
            target_arg="url",
            func=http_request_tool,
        )
    )
    registry.register(
        Tool(
            name="http_headers",
            description=(
                "Analisa os cabeçalhos de segurança de uma URL: HSTS, CSP, "
                "X-Frame-Options, X-Content-Type-Options, Referrer-Policy, "
                "Permissions-Policy, e detecta disclosure de versão (Server, "
                "X-Powered-By). Use contra um serviço web AUTORIZADO para achar "
                "misconfiguração (headers ausentes, vazamento de versão). Devolve "
                "análise determinística — só reporta o que os cabeçalhos mostram."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL do serviço web (ex.: 'https://host' ou 'http://host:8080').",
                    },
                },
                "required": ["url"],
            },
            target_arg="url",
            func=http_headers_tool,
        )
    )
    registry.register(
        Tool(
            name="tls_config",
            description=(
                "Analisa a configuração TLS/SSL de um host:porta via nmap "
                "ssl-enum-ciphers. Devolve os protocolos suportados (flagando "
                "legados/inseguros como SSLv3, TLSv1.0, TLSv1.1), ciphers fracos "
                "(RC4/3DES/NULL/anon ou grau D-F) e avisos do nmap. Use contra um "
                "serviço TLS AUTORIZADO para achar misconfiguração de TLS. Só "
                "reporta o que o script retorna."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Host, host:porta ou URL (ex.: 'host' ou 'host:8443'; padrão porta 443).",
                    },
                },
                "required": ["target"],
            },
            target_arg="target",
            func=tls_config_tool,
        )
    )
    registry.register(
        Tool(
            name="cert_check",
            description=(
                "Verifica o certificado TLS/SSL de um host:porta (via stdlib, sem "
                "ferramenta externa): validade (expirado / ainda não válido), se é "
                "auto-assinado e se o hostname consta no CN/SANs. Devolve também o "
                "CN, issuer e SANs. Use contra um serviço TLS AUTORIZADO. Só reporta "
                "o que o certificado mostra."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Host ou host:porta (ex.: 'host' ou 'host:8443'; padrão 443).",
                    },
                },
                "required": ["target"],
            },
            target_arg="target",
            func=cert_check_tool,
        )
    )
    registry.register(
        Tool(
            name="subfinder_enum",
            description="Enumera subdomínios de um domínio autorizado via subfinder.",
            parameters={
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domínio a enumerar."},
                },
                "required": ["domain"],
            },
            target_arg="domain",
            func=subfinder_tool,
        )
    )
    registry.register(
        Tool(
            name="nikto_scan",
            description="Scan de segurança web (nikto) contra um host/porta autorizado.",
            parameters={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Host ou host:porta (ex.: http://127.0.0.1:8080).",
                    },
                },
                "required": ["target"],
            },
            target_arg="target",
            func=nikto_tool,
        )
    )
    registry.register(
        Tool(
            name="ffuf_fuzz",
            description=(
                "Fuzzing de diretórios/rotas (ffuf) em uma URL autorizada "
                "(use FUZZ como placeholder do path)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL com placeholder FUZZ, ex.: http://127.0.0.1/FUZZ",
                    },
                    "wordlist": {
                        "type": "string",
                        "description": "Caminho da wordlist. Padrão: dirb common.txt.",
                    },
                },
                "required": ["url"],
            },
            target_arg="url",
            func=ffuf_tool,
        )
    )
    registry.register(
        Tool(
            name="nmap_syn_scan",
            description=(
                "Varredura SYN (stealth) de portas via nmap -sS (requer root/sudo). "
                "Use em UM host individual. Para TODAS as 65535 portas use "
                "ports='1-65535' (rápido, com --min-rate). Para descobrir hosts vivos "
                "primeiro, use nmap_ping_sweep. Suporta -sV (service_detection) e -O "
                "(os_detection) para identificar serviços e SISTEMA OPERACIONAL — use "
                "quando o objetivo pedir serviços/SO. Se 'ports' for OMITIDO, escaneia "
                "as 1000 portas TCP mais comuns."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "IP ou hostname do alvo (dentro do escopo).",
                    },
                    "ports": {
                        "type": "string",
                        "description": "Portas, ex.: '22,80,443' ou '1-65535'. OMITA para escanear as 1000 mais comuns.",
                    },
                    "service_detection": {
                        "type": "boolean",
                        "description": "Se true, adiciona -sV (detecção de versão de serviço). Padrão false.",
                    },
                    "os_detection": {
                        "type": "boolean",
                        "description": "Se true, adiciona -O (detecção de SO; requer root). Padrão false.",
                    },
                },
                "required": ["target"],
            },
            target_arg="target",
            func=nmap_syn_tool,
        )
    )
