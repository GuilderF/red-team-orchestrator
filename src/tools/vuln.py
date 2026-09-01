"""Ferramentas de análise de vulnerabilidades (nuclei, searchsploit/CVE).

A detecção é determinística: as tools rodam scanners/buscas reais e devolvem
fatos. O LLM só orquestra e reporta — nunca inventa CVEs. O mapping de versão
de serviço (nmap -sV) -> CVE é CANDIDATO, e só vira achado após confirmação
(por nuclei ou prova), conforme a regra 7 do RoE.
"""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any

from src.tools.registry import Tool, ToolRegistry

MAX_OUTPUT = 8000  # caracteres por tool no contexto

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _run(cmd: list[str], timeout: int = 300, max_out: int = MAX_OUTPUT) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        return f"ERRO: comando não encontrado: {cmd[0]} (instale/configure antes de usar)."
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s) executando {cmd[0]}"
    out = (proc.stdout or "") + (proc.stderr or "")
    if len(out) > max_out:
        out = out[:max_out] + f"\n...[truncado, {len(out) - max_out} chars restantes]"
    return out.strip() or "(sem saída)"


def nuclei_tool(args: dict[str, Any]) -> str:
    """Roda nuclei (templates YAML com CVEs/misconfigs) contra um host/URL."""
    target = str(args.get("target", "")).strip()
    if not target:
        return "ERRO: informe o target (host, host:porta ou URL)."
    severity = str(args.get("severity", "")).strip() or "low,medium,high,critical"
    tags = str(args.get("tags", "")).strip()
    cmd = [
        "nuclei", "-u", target, "-severity", severity, "-silent", "-nc", "-duc",
        "-c", "25", "-rl", "150", "-timeout", "10", "-retries", "1",
    ]
    if tags:
        cmd += ["-tags", tags]
    return _run(cmd, timeout=600)


def _format_searchsploit(raw_json: str, query: str) -> str:
    """Converte o JSON do searchsploit em resumo legível e limitado."""
    try:
        data = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return ""
    results = data.get("RESULTS_EXPLOIT") or []
    if not results:
        return f"searchsploit '{query}': nenhum resultado."
    lines = [f"searchsploit '{query}' — {len(results)} resultado(s):"]
    for r in results[:30]:
        cve = (r.get("CVE") or "").strip()
        title = (r.get("Title") or "").strip()
        edb = (r.get("EDB-ID") or "").strip()
        typ = (r.get("Type") or "").strip()
        platform = (r.get("Platform") or "").strip()
        head = f"  -{(' [' + cve + ']') if cve else ''} {title}"
        meta = ", ".join(x for x in (f"EDB {edb}" if edb else "", typ, platform) if x)
        if meta:
            head += f" ({meta})"
        lines.append(head)
    return "\n".join(lines)


def search_cve_tool(args: dict[str, Any]) -> str:
    """Consulta CVEs/exploits no Exploit-DB local (searchsploit)."""
    query = str(args.get("query", "")).strip()
    if not query:
        return "ERRO: informe a consulta (produto, versão ou CVE-ID)."
    if _CVE_RE.search(query):
        cmd = ["searchsploit", "--cve", query, "-j"]
    else:
        cmd = ["searchsploit", "-t", query, "-j"]
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    except FileNotFoundError:
        return "ERRO: comando não encontrado: searchsploit (instale o pacote exploitdb)."
    except subprocess.TimeoutExpired:
        return "ERRO: timeout (60s) executando searchsploit"
    formatted = _format_searchsploit((proc.stdout or "").strip(), query)
    if formatted:
        return formatted
    raw = ((proc.stdout or "") + (proc.stderr or "")).strip() or "(sem saída)"
    return raw[:MAX_OUTPUT] + ("..." if len(raw) > MAX_OUTPUT else "")


def build_vuln_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="nuclei_scan",
            description=(
                "Scanner de vulnerabilidades baseado em templates (nuclei). Roda "
                "templates da comunidade (CVEs conhecidas e misconfigs) contra UM "
                "host/URL. Use DEPOIS do nmap_syn_scan/-sV para CONFIRMAR "
                "vulnerabilidades reais no alvo. Devolve achados com severidade e "
                "CVE (quando a template tem). Só reporta o que a template casou — "
                "nunca invente CVE. Se nuclei não estiver instalado, avise o operador."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Host, host:porta ou URL (ex.: '192.168.1.10' ou 'https://exemplo.com').",
                    },
                    "severity": {
                        "type": "string",
                        "description": "Severidades a testar (vírgula). Padrão: low,medium,high,critical.",
                    },
                    "tags": {
                        "type": "string",
                        "description": "Filtro por tags de template (ex.: 'cve' ou 'rce'). Opcional.",
                    },
                },
                "required": ["target"],
            },
            target_arg="target",
            func=nuclei_tool,
        )
    )
    registry.register(
        Tool(
            name="search_cve",
            description=(
                "Consulta CVEs/exploits conhecidos no Exploit-DB LOCAL (searchsploit). "
                "Passe um produto+versão (ex.: 'nginx 1.18.0') ou um CVE-ID "
                "(ex.: 'CVE-2024-1234'). Devolve exploits/CVEs associados REAIS. Use "
                "para mapear as versões que o nmap -sV encontrou em CVEs CANDIDATOS — "
                "não confirme sem verificar (ex.: com nuclei_scan)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Produto+versão (ex.: 'nginx 1.18.0') ou CVE-ID (ex.: 'CVE-2024-1234').",
                    },
                },
                "required": ["query"],
            },
            target_arg=None,
            func=search_cve_tool,
        )
    )
