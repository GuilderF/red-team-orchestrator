"""Ferramentas OSINT/DNS: amass (subdomínios), dnsrecon e theHarvester."""

from __future__ import annotations

import re
import subprocess
from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry

_MAX_OUTPUT = 8000


def _run(cmd: list[str], timeout: int = 900) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
        return (proc.stdout or "") + (proc.stderr or "")
    except FileNotFoundError:
        return f"ERRO: comando não encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s) executando {cmd[0]}"


def amass_enum_tool(args: dict[str, Any]) -> str:
    """Enumera subdomínios via amass (passivo)."""
    domain = str(args.get("domain") or "").strip()
    if not domain:
        return "ERRO: informe 'domain'."
    out = _run(["amass", "enum", "-passive", "-d", domain], timeout=900)
    if out.startswith("ERRO:"):
        return out
    subs = sorted(set(re.findall(r"\b([a-z0-9._-]+\.%s)\b" % re.escape(domain), out)))
    get_store().add_finding(
        domain, f"amass: {len(subs)} subdomínio(s)",
        finding_type="subdomain", service="dns", severity="info",
        details=", ".join(subs[:30]), source="amass",
    )
    return f"amass {domain}: {len(subs)} subdomínio(s).\n" + "\n".join(f"  - {s}" for s in subs[:30])


def dnsrecon_enum_tool(args: dict[str, Any]) -> str:
    """Enumera registros DNS via dnsrecon."""
    domain = str(args.get("domain") or "").strip()
    if not domain:
        return "ERRO: informe 'domain'."
    out = _run(["dnsrecon", "-d", domain], timeout=900)
    if out.startswith("ERRO:"):
        return out
    return f"dnsrecon {domain}:\n{out[:_MAX_OUTPUT]}"


def harvest_tool(args: dict[str, Any]) -> str:
    """Coleta OSINT (emails/hosts) via theHarvester."""
    domain = str(args.get("domain") or "").strip()
    source = str(args.get("source") or "all").strip()
    if not domain:
        return "ERRO: informe 'domain'."
    out = _run(["theHarvester", "-d", domain, "-b", source], timeout=900)
    if out.startswith("ERRO:"):
        return out
    emails = sorted(set(re.findall(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", out)))
    hosts = sorted(set(re.findall(r"\b([a-z0-9.-]+\.%s)\b" % re.escape(domain), out)))
    if emails:
        get_store().add_finding(
            domain, f"theHarvester: {len(emails)} e-mail(s)",
            finding_type="osint", service="dns", severity="info",
            details=", ".join(emails[:30]), source="theHarvester",
        )
    return (f"theHarvester {domain} (fonte {source}): {len(emails)} email(s), "
            f"{len(hosts)} host(s).\n" + "\n".join(f"  - {e}" for e in emails[:20]))


def build_osint_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="amass_enum",
            description=(
                "Enumera subdomínios de um domínio AUTORIZADO via amass (modo passivo). "
                "Grava os subdomínios na base. Use para mapear a superfície externa "
                "antes de escanear cada subdomínio."
            ),
            parameters={
                "type": "object",
                "properties": {"domain": {"type": "string", "description": "Domínio alvo."}},
                "required": ["domain"],
            },
            target_arg="domain",
            func=amass_enum_tool,
        )
    )
    registry.register(
        Tool(
            name="dnsrecon_enum",
            description=(
                "Enumera registros DNS (A, MX, NS, TXT, SOA, zone transfer) via dnsrecon. "
                "Use para entender a infraestrutura DNS do alvo."
            ),
            parameters={
                "type": "object",
                "properties": {"domain": {"type": "string", "description": "Domínio alvo."}},
                "required": ["domain"],
            },
            target_arg="domain",
            func=dnsrecon_enum_tool,
        )
    )
    registry.register(
        Tool(
            name="harvest",
            description=(
                "Coleta OSINT via theHarvester: e-mails e hosts associados a um domínio "
                "a partir de fontes públicas (google, bing, hunter, etc.). Grava e-mails "
                "na base. 'source' opcional (default all)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domínio alvo."},
                    "source": {"type": "string", "description": "Fonte (google, bing, hunter... default all)."},
                },
                "required": ["domain"],
            },
            target_arg="domain",
            func=harvest_tool,
        )
    )
