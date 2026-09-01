"""Batch de scans determinísticos em paralelo (threads).

O loop ReAct roda UM passo por vez, mas a fase de execução massiva — escanear
N hosts com a MESMA tool determinística (nmap, tls, cert, headers, ...) — é
I/O-bound e ganha muito ao paralelizar. Esta tool expõe isso ao modelo: em vez
de chamar `nmap_scan` N vezes (uma por host), ele chama `scan_hosts` UMA vez
com a lista completa.

As tools subjacentes continuam gravando achados automaticamente na findings
store (nmap grava portas abertas; tls/cert/headers gravam suas análises), então
o relatório final sai da base — não do resumo compacto devolvido aqui.

Segurança: só escaneia as tools do WHITELIST abaixo (determinísticas, sem raw
socket/sudo). nmap_syn_scan e masscan ficam DE FORA (sudo/raw socket).
"""

from __future__ import annotations

import re
from typing import Any, Callable

from src.parallel import scan_hosts_parallel
from src.tools.network import (
    cert_check_tool,
    http_headers_tool,
    http_probe_tool,
    nikto_tool,
    nmap_tool,
    subfinder_tool,
    tls_config_tool,
)
from src.tools.registry import Tool, ToolRegistry

# Máximo de hosts por chamada (proteção de contexto/CPU).
MAX_HOSTS = 64
# Máximo de caracteres da resposta agregada (mantém o contexto do modelo enxuto).
MAX_OUTPUT = 8000
# Caracteres por host no agregado (resumo curto, não o scan completo).
_PER_HOST_CHARS = 260

# scan -> (função da tool, tipo de argumento do host, rótulo).
# kind: "target" (host/ip direto), "url" (precisa de scheme://), "domain".
_SCANS: dict[str, dict[str, Any]] = {
    "nmap_scan": {"func": nmap_tool, "kind": "target", "label": "nmap"},
    "tls_config": {"func": tls_config_tool, "kind": "target", "label": "tls"},
    "cert_check": {"func": cert_check_tool, "kind": "target", "label": "cert"},
    "nikto_scan": {"func": nikto_tool, "kind": "target", "label": "nikto"},
    "subfinder_enum": {"func": subfinder_tool, "kind": "domain", "label": "subfinder"},
    "http_headers": {"func": http_headers_tool, "kind": "url", "label": "headers"},
    "http_probe": {"func": http_probe_tool, "kind": "url", "label": "probe"},
}

_OPEN_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)")


def _parse_hosts(raw: Any) -> list[str]:
    """Aceita lista (JSON) ou string separada por vírgula/espaço/quebra. Deduplica."""
    if isinstance(raw, (list, tuple)):
        tokens = [str(h).strip() for h in raw]
    else:
        tokens = [t for t in re.split(r"[,\s]+", str(raw or "").strip()) if t]
    seen: set[str] = set()
    out: list[str] = []
    for h in tokens:
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def _build_host_args(scan: str, host: str, params: dict[str, Any]) -> dict[str, Any]:
    kind = _SCANS[scan]["kind"]
    if kind == "target":
        a: dict[str, Any] = {"target": host}
        if scan == "nmap_scan":
            if params.get("ports"):
                a["ports"] = params["ports"]
            if params.get("service_detection"):
                a["service_detection"] = True
        return a
    if kind == "domain":
        return {"domain": host}
    scheme = str(params.get("scheme") or "http")
    return {"url": f"{scheme}://{host}"}


def _nmap_open_ports(out: str) -> list[str]:
    ports: list[str] = []
    for line in (out or "").splitlines():
        m = _OPEN_RE.match(line.strip())
        if m:
            ports.append(f"{m.group(1)}/{m.group(2)}/{m.group(3)}")
    return ports


def _digest(scan: str, out: str) -> str:
    """Resumo curto (1 linha) do resultado de um host."""
    out = (out or "").strip()
    if scan == "nmap_scan":
        ports = _nmap_open_ports(out)
        if ports:
            return f"{len(ports)} porta(s): " + ", ".join(ports)
        return "(sem porta aberta detectada)"
    if not out:
        return "(sem saída)"
    if out.startswith("ERRO"):
        return out[: _PER_HOST_CHARS]
    first = next((l for l in out.splitlines() if l.strip()), out)
    return first[:_PER_HOST_CHARS]


def scan_hosts_tool(args: dict[str, Any]) -> str:
    hosts = _parse_hosts(args.get("hosts"))
    if not hosts:
        return "ERRO: informe 'hosts' (lista ou string separada por vírgula)."
    scan = str(args.get("scan") or "nmap_scan").strip()
    if scan not in _SCANS:
        return (
            f"ERRO: scan desconhecido '{scan}'. Opções: "
            + ", ".join(_SCANS)
        )
    if len(hosts) > MAX_HOSTS:
        return f"ERRO: no máximo {MAX_HOSTS} hosts por chamada ({len(hosts)} informados)."

    entry = _SCANS[scan]
    func: Callable[[dict[str, Any]], str] = entry["func"]
    label = entry["label"]

    def run_one(host: str) -> str:
        return func(_build_host_args(scan, host, args))

    results = scan_hosts_parallel(hosts, run_one, max_workers=4)

    lines = [f"scan_hosts ({scan}) em {len(hosts)} host(s):"]
    for host in hosts:
        lines.append(f"  [{host}] {_digest(scan, results.get(host, ''))}")
    lines.append(
        "Detalhes completos gravados na base de achados (consulte com report_findings/list_findings)."
    )
    return "\n".join(lines)


def build_batch_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="scan_hosts",
            description=(
                "Escaneia VÁRIOS hosts em PARALELO com a MESMA tool determinística "
                "(nmap_scan, tls_config, cert_check, nikto_scan, subfinder_enum, "
                "http_headers, http_probe). Use em missões multi-host em vez de "
                "chamar a tool individual N vezes — é muito mais rápido e consome "
                "menos passos. Devolve um RESUMO compacto (1 linha por host); os "
                "detalhes ficam na base de achados. 'hosts' pode ser lista JSON ou "
                "string separada por vírgula. 'scan' default nmap_scan. Para scans "
                "web (http_headers/http_probe) informe 'scheme' (http/https, default "
                "http). Para nmap_scan aceita 'ports' e 'service_detection'. NÃO "
                "cobre nmap_syn_scan/masscan (sudo/raw socket) — esses seguem "
                "individuais."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "hosts": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Lista de hosts/IPs a escanear (ex.: ['192.168.1.10','192.168.1.11']).",
                    },
                    "scan": {
                        "type": "string",
                        "enum": list(_SCANS.keys()),
                        "description": "Qual scan rodar em cada host. Default nmap_scan.",
                    },
                    "ports": {
                        "type": "string",
                        "description": "Portas (só nmap_scan). Ex.: '22,80,443'. Opcional.",
                    },
                    "service_detection": {
                        "type": "boolean",
                        "description": "Se true, -sV no nmap_scan (lento). Opcional.",
                    },
                    "scheme": {
                        "type": "string",
                        "description": "http/https para scans web (http_headers/http_probe). Default http.",
                    },
                },
                "required": ["hosts"],
            },
            target_arg=None,
            func=scan_hosts_tool,
        )
    )
