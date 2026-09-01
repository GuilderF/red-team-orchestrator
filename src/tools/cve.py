"""Tools de consulta de CVEs e de exploits públicos (base local + searchsploit/msf).

- cve_lookup:   produto/versão -> CVEs candidatos (base SQLite local) ou CVE-ID.
- lookup_exploit: CVE -> referências de exploits públicos (Exploit-DB local + msf).
- draft_exploit: CVE -> contexto p/ rascunhar um PoC (não executa; revisão manual).
Detecção determinística: o LLM consulta, não inventa.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any

from src.cve_db import query_by_product, query_cve
from src.tools.registry import Tool, ToolRegistry

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, None: 4}


def _fmt_cve(c: dict) -> str:
    sev = c.get("severity") or "-"
    cvss = c.get("cvss")
    line = f"  - {c['cve_id']} [{sev}"
    if cvss is not None:
        line += f", {cvss}"
    line += "]"
    if c.get("match"):
        line += f" (match={c['match']})"
    if c.get("description"):
        line += f": {c['description']}"
    return line


def cve_lookup_tool(args: dict[str, Any]) -> str:
    cve_id = str(args.get("cve_id") or args.get("cve") or "").strip()
    product = str(args.get("product") or "").strip()
    version = str(args.get("version") or "").strip() or None

    if cve_id:
        c = query_cve(cve_id)
        if not c:
            return f"CVE '{cve_id}' não encontrado na base local."
        out = [f"{c['cve_id']} — severidade {c['severity'] or '-'}, CVSS {c['cvss'] or '-'}"]
        if c.get("vector"):
            out.append(f"  vetor: {c['vector']}")
        if c.get("published"):
            out.append(f"  publicado: {c['published']}")
        if c.get("description"):
            out.append(f"  {c['description'][:400]}")
        return "\n".join(out)

    if not product:
        return "ERRO: informe 'cve_id' ou 'product' (com 'version' opcional)."

    try:
        rows = query_by_product(product, version)
    except FileNotFoundError as e:
        return f"ERRO: {e}"

    if not rows:
        v = f" versão '{version}'" if version else ""
        return f"nenhum CVE encontrado para produto '{product}'{v}."

    rows.sort(key=lambda r: (_SEVERITY_ORDER.get(r.get("severity")), -(r.get("cvss") or 0)))
    v = f" v{version}" if version else ""
    return f"{len(rows)} CVE(s) candidato(s) para '{product}'{v}:\n" + "\n".join(_fmt_cve(r) for r in rows)


def _searchsploit_for_cve(cve: str):
    cmd = ["searchsploit", "--cve", cve, "-j"]
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    except FileNotFoundError:
        return None, "ERRO: searchsploit não encontrado."
    except subprocess.TimeoutExpired:
        return None, "ERRO: timeout no searchsploit."
    try:
        data = json.loads((proc.stdout or "").strip())
    except json.JSONDecodeError:
        return None, None
    return data.get("RESULTS_EXPLOIT") or [], None


def _msf_search(cve: str) -> str:
    num = cve.upper().replace("CVE-", "")
    cmd = ["msfconsole", "-q", "-x", f"search cve:{num} type:exploit; exit"]
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    except FileNotFoundError:
        return "    (msfconsole não encontrado)"
    except subprocess.TimeoutExpired:
        return "    (timeout no msfconsole)"
    keep = []
    for line in (proc.stdout or "").splitlines():
        s = line.strip()
        if s and (s[0].isdigit() or s.startswith(("exploit/", "auxiliary/"))):
            keep.append("    " + s)
    return "\n".join(keep[:15]) if keep else "    (nenhum módulo encontrado)"


def lookup_exploit_tool(args: dict[str, Any]) -> str:
    cve = str(args.get("cve") or "").strip()
    if not cve:
        return "ERRO: informe o 'cve'."
    include_msf = bool(args.get("include_msf", False))

    results, err = _searchsploit_for_cve(cve)
    lines = [f"Exploits públicos para '{cve}':"]
    if err:
        return err
    if not results:
        lines.append("  Exploit-DB: nenhum exploit listado para este CVE.")
    else:
        lines.append(f"  Exploit-DB ({len(results)}):")
        for r in results[:15]:
            edb = (r.get("EDB-ID") or "").strip()
            title = (r.get("Title") or "").strip()
            typ = (r.get("Type") or "").strip()
            platform = (r.get("Platform") or "").strip()
            lines.append(f"    - EDB {edb}: {title} ({typ}, {platform})")
            path = (r.get("Path") or "").strip()
            if path:
                lines.append(f"      arquivo local: {path}")
    if include_msf:
        lines.append("  Metasploit:")
        lines.append(_msf_search(cve))
    return "\n".join(lines)


_EXPLOIT_DIR = os.path.expanduser("~/.redteam/exploits")


def draft_exploit_tool(args: dict[str, Any]) -> str:
    """Reúne contexto (CVE + exploits públicos) e orienta o rascunho de um PoC.

    NÃO executa nada: o modelo escreve o PoC via run_command e a execução fica
    para revisão manual do operador.
    """
    cve = str(args.get("cve") or "").strip()
    if not cve:
        return "ERRO: informe 'cve'."

    os.makedirs(_EXPLOIT_DIR, exist_ok=True)

    c = query_cve(cve)
    if c:
        cve_block = (
            f"{c['cve_id']} [{c['severity'] or '-'}, CVSS {c['cvss'] or '-'}]\n"
            f"  {c['description'][:600]}"
        )
    else:
        cve_block = f"{cve} (não encontrado na base local — apoie-se no relatório/nuclei)."

    results, err = _searchsploit_for_cve(cve)
    if err:
        pub_block = f"  ({err})"
    elif not results:
        pub_block = "  Nenhum exploit público no Exploit-DB para esta CVE."
    else:
        lines = [f"  Exploit-DB ({len(results)}):"]
        for r in results[:10]:
            edb = (r.get("EDB-ID") or "").strip()
            title = (r.get("Title") or "").strip()
            typ = (r.get("Type") or "").strip()
            path = (r.get("Path") or "").strip()
            lines.append(f"    - EDB {edb}: {title} ({typ})")
            if path:
                lines.append(f"      arquivo: {path}")
        pub_block = "\n".join(lines)

    target = str(args.get("target") or "").strip()
    out = [
        "RASCUNHO DE EXPLOIT — contexto reunido (nada foi executado).",
        "",
        f"CVE: {cve_block}",
        "",
        "Exploits públicos:",
        pub_block,
        "",
        "PRÓXIMO PASSO (modelo): escreva um PoC comentado em "
        f"{_EXPLOIT_DIR}/{cve.upper()}.py via run_command (heredoc).",
        f"Alvo/contexto: {target or '(informar host/porta/serviço se souber)'}.",
        "Baseie-se no exploit público se existir; senão, monte um esqueleto a partir",
        "da descrição. NÃO execute o PoC — a execução exige revisão manual.",
    ]
    return "\n".join(out)


def build_cve_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="cve_lookup",
            description=(
                "Consulta a base LOCAL de CVEs (NVD). Dois modos: (1) passe "
                "'cve_id' para detalhes de um CVE; (2) passe 'product' (e 'version' "
                "opcional) para listar CVEs CANDIDATOS de um produto/serviço — útil "
                "para mapear as versões que o nmap -sV encontrou. match=exact/range/"
                "product indica a confiança do casamento; confirme com nuclei_scan."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "cve_id": {"type": "string", "description": "CVE-ID (ex.: 'CVE-2024-3400')."},
                    "product": {"type": "string", "description": "Produto/serviço (ex.: 'nginx')."},
                    "version": {"type": "string", "description": "Versão (ex.: '1.18.0'). Opcional."},
                },
                "required": [],
            },
            target_arg=None,
            func=cve_lookup_tool,
        )
    )
    registry.register(
        Tool(
            name="lookup_exploit",
            description=(
                "Dado um CVE-ID, lista referências de exploits PÚBLICOS disponíveis: "
                "Exploit-DB (searchsploit local, com caminho do arquivo no disco) e, "
                "se include_msf=true, módulos do Metasploit. Devolve referências, NÃO "
                "executa o exploit — a execução exige revisão/adaptação manual."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "cve": {"type": "string", "description": "CVE-ID (ex.: 'CVE-2024-3400')."},
                    "include_msf": {"type": "boolean", "description": "Se true, busca também no Metasploit (lento). Padrão false."},
                },
                "required": ["cve"],
            },
            target_arg=None,
            func=lookup_exploit_tool,
        )
    )
    registry.register(
        Tool(
            name="draft_exploit",
            description=(
                "Reúne o contexto para rascunhar um PoC de uma CVE: detalhes da "
                "base local + exploits públicos (Exploit-DB). NÃO executa nada — "
                "orienta o modelo a escrever um PoC comentado em "
                "~/.redteam/exploits/<CVE>.py via run_command, para revisão manual."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "cve": {"type": "string", "description": "CVE-ID (ex.: 'CVE-2024-3400')."},
                    "target": {"type": "string", "description": "Host/porta/serviço de contexto. Opcional."},
                },
                "required": ["cve"],
            },
            target_arg=None,
            func=draft_exploit_tool,
        )
    )
