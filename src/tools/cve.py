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
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from src.subagent import run_subagent

from src.cve_db import query_by_product, query_cve
from src.tools.registry import Tool, ToolRegistry
from src.tools.vuln import record_nuclei_findings, run_nuclei

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, None: 4}


def _fmt_cve(c: dict) -> str:
    sev = c.get("severity") or "-"
    cvss = c.get("cvss")
    line = f"  - {c['cve_id']} [{sev}"
    if cvss is not None:
        line += f", {cvss}"
    line += "]"
    if c.get("range"):
        line += f" (afeta {c['range']})"
    if c.get("match"):
        line += f" match={c['match']}"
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
    # Remove CVEs antigos sem severidade/CVSS quando há suficientes com score
    # (reduz ruído e foca no que importa).
    scored = [r for r in rows if r.get("severity") and r.get("cvss")]
    if len(scored) >= 5:
        rows = scored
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


_EXPLOITDB_BASE = "/usr/share/exploitdb/exploits"


def _edb_path(edb_id: str) -> str | None:
    """Caminho absoluto do exploit no Exploit-DB local (via EDB-ID), ou None.

    Usa `find` na base local (o `searchsploit -p` trava tentando copiar pro
    clipboard). O arquivo tem o EDB-ID como nome (ex.: 49757.py).
    """
    if not os.path.isdir(_EXPLOITDB_BASE):
        return None
    try:
        proc = subprocess.run(
            ["find", _EXPLOITDB_BASE, "-name", f"{edb_id}.*"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=60,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    out = (proc.stdout or "").strip()
    return out.splitlines()[0] if out else None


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
            if edb:
                lines.append(f"      → use fetch_exploit(edb_id=\"{edb}\") para ler/espelhar o fonte")
    if include_msf:
        lines.append("  Metasploit:")
        lines.append(_msf_search(cve))
    return "\n".join(lines)


_EXPLOIT_DIR = os.path.expanduser("~/.redteam/exploits")


def fetch_exploit_tool(args: dict[str, Any]) -> str:
    """Espelha e devolve o fonte de um exploit público (Exploit-DB local).

    Aceita 'edb_id' ou 'cve' (resolve para o 1º EDB-ID). Espelha o arquivo para
    ~/.redteam/exploits/ e devolve o fonte para o modelo ler/adaptar. NÃO executa.
    """
    edb = str(args.get("edb_id") or "").strip()
    cve = str(args.get("cve") or "").strip()
    if not edb and cve:
        results, err = _searchsploit_for_cve(cve)
        if err:
            return err
        if not results:
            return f"{cve}: nenhum exploit no Exploit-DB."
        first = results[0]
        edb = (first.get("EDB-ID") or "").strip()
        path = (first.get("Path") or "").strip() or _edb_path(edb)
    elif edb:
        path = _edb_path(edb)
    else:
        return "ERRO: informe 'edb_id' ou 'cve'."
    if not path:
        return f"EDB {edb}: arquivo não encontrado no Exploit-DB local."
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            src = f.read()
    except OSError as e:
        return f"ERRO: não li o arquivo {path}: {e}"
    os.makedirs(_EXPLOIT_DIR, exist_ok=True)
    dest = os.path.join(_EXPLOIT_DIR, f"edb{edb}_{os.path.basename(path)}")
    try:
        with open(dest, "w", encoding="utf-8") as f:
            f.write(src)
    except OSError:
        dest = "(falha ao espelhar)"
    head = src[:6000]
    return f"Exploit EDB {edb} espelhado em {dest} ({len(src)} chars). Fonte:\n{head}"


def _write_skeleton(poc_path: str, cve: str, cve_block: str, pub_block: str) -> None:
    skeleton = (
        f"#!/usr/bin/env python3\n"
        f"# PoC esqueleto para {cve.upper()} — GERADO por draft_exploit (nada foi executado).\n"
        f"# CVE: {cve_block}\n"
        f"# Exploits públicos: {pub_block}\n"
        f"#\n"
        f"# TODO: implemente a lógica do exploit.\n"
        f"import sys\n\n\n"
        f"def main():\n"
        f"    target = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'\n"
        f"    print(f'[!] PoC {cve.upper()} — implementar lógica')\n\n\n"
        f"if __name__ == '__main__':\n"
        f"    main()\n"
    )
    with open(poc_path, "w", encoding="utf-8") as f:
        f.write(skeleton)


def draft_exploit_tool(args: dict[str, Any], ctx: dict[str, Any] | None = None) -> str:
    """Reúne contexto (CVE + exploits) e GERA o PoC REAL via o coder (se disponível).

    NÃO executa nada: escreve o PoC em ~/.redteam/exploits/<CVE>.py. Com o coder
    configurado, o código REAL do exploit é gerado por um sub-agente coder; sem
    coder, cai pro esqueleto comentado.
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
    poc_path = os.path.join(_EXPLOIT_DIR, f"{cve.upper()}.py")

    # Gera o PoC REAL via o coder (sub-agente), se disponível.
    if ctx and ctx.get("coder_llm"):
        objective = (
            f"Escreva o PoC Python COMPLETO e funcional para {cve.upper()} em {poc_path}.\n\n"
            f"CVE:\n{cve_block}\n\nExploits públicos de referência:\n{pub_block}\n\n"
            f"Alvo: {target or '(informe o host/porta real se souber)'}.\n"
            "Use write_file para gravar o script: código REAL do exploit (conecta no alvo, "
            "envia o payload, demonstra o efeito), auto-contido, recebendo o alvo como argv[1]. "
            "Se houver exploit público, adapte-o ao contexto. NÃO execute o PoC — só escreva. "
            "Responda um resumo curto do que escreveu."
        )
        try:
            final, status, _ = run_subagent(
                ctx["coder_llm"], ctx["registry"], ctx["gate"], objective,
                ["write_file", "run_command"], max_steps=20,
                system_prompt=(
                    "Você é um especialista em escrever exploits/PoCs em Python. "
                    "Gere o CÓDIGO REAL do exploit (não esqueleto), completo e correto.\n\n"
                    "TAREFA:\n{objective}"
                ),
            )
            note = f"PoC gerado pelo coder (status={status}) em {poc_path}:\n{final}"
        except Exception as e:  # noqa: BLE001
            _write_skeleton(poc_path, cve, cve_block, pub_block)
            note = f"(coder falhou: {e}) — esqueleto gravado em {poc_path}."
    else:
        _write_skeleton(poc_path, cve, cve_block, pub_block)
        note = f"Esqueleto de PoC gravado em {poc_path} (sem coder — complete a lógica)."

    out = [
        f"RASCUNHO DE EXPLOIT para {cve.upper()} (nada foi executado).",
        "",
        f"CVE: {cve_block}",
        "",
        "Exploits públicos:",
        pub_block,
        "",
        note,
    ]
    return "\n".join(out)


def confirm_cve_tool(args: dict[str, Any]) -> str:
    """Confirma UMA CVE específica num alvo via nuclei (-id) e grava o achado."""
    cve = str(args.get("cve") or "").strip().upper()
    target = str(args.get("target") or "").strip()
    if not cve:
        return "ERRO: informe 'cve' (ex.: 'CVE-2021-23017')."
    if not target:
        return "ERRO: informe 'target' (host/URL)."
    if not _CVE_RE.fullmatch(cve):
        return f"ERRO: '{cve}' não é um CVE-ID válido."
    findings, err = run_nuclei(target, ids=cve)
    if err:
        return err
    if not findings:
        return f"{cve}: NÃO confirmado — nuclei não tem template para este CVE ou não casou no alvo."
    recorded = record_nuclei_findings(findings)
    lines = [f"{cve}: CONFIRMADO — {len(findings)} achado(s), {recorded} gravado(s) na base:"]
    for f in findings:
        lines.append(f"  - [{f['severity'].upper()}] {f['name'] or f['template_id']} :: {f['matched_at']}")
    return "\n".join(lines)


def version_cve_scan_tool(args: dict[str, Any]) -> str:
    """Versão+produto -> CVEs candidatos -> confirmação via nuclei, em 1 chamada."""
    target = str(args.get("target") or "").strip()
    product = str(args.get("product") or "").strip()
    version = str(args.get("version") or "").strip() or None
    limit = int(args.get("limit", 15) or 15)
    if not target:
        return "ERRO: informe 'target' (host/URL)."
    if not product:
        return "ERRO: informe 'product' (ex.: 'mysql', 'nginx')."
    try:
        rows = query_by_product(product, version)
    except FileNotFoundError as e:
        return f"ERRO: {e}"
    if not rows:
        v = f" v{version}" if version else ""
        return f"Nenhum CVE candidato para '{product}'{v} na base — nada a confirmar."
    rows.sort(key=lambda r: (_SEVERITY_ORDER.get(r.get("severity")), -(r.get("cvss") or 0)))
    top = rows[:limit]
    ids = ",".join(r["cve_id"] for r in top)
    findings, err = run_nuclei(target, ids=ids)
    confirmed = {f.get("cve") for f in (findings or []) if f.get("cve")}
    recorded = record_nuclei_findings(findings) if findings else 0
    v = f" v{version}" if version else ""
    lines = [f"{len(rows)} CVE(s) candidato(s) para '{product}'{v}; testei {len(top)} via nuclei no alvo:"]
    for r in top:
        sev = r.get("severity") or "-"
        tag = "CONFIRMADO" if r["cve_id"] in confirmed else "candidato"
        rng = f" afeta {r['range']}" if r.get("range") else ""
        lines.append(f"  - [{tag}] {r['cve_id']} [{sev}]{rng}: {r.get('description', '')[:70]}")
    lines.append(
        f"{recorded} achado(s) CONFIRMADO(s) gravado(s) na base. Os 'candidato' "
        f"podem ser aplicáveis mas não têm template nuclei para confirmar."
    )
    if err:
        lines.append(f"(confirmação via nuclei indisponível: {err})")
    return "\n".join(lines)


def nvd_search_tool(args: dict[str, Any]) -> str:
    """Busca CVEs recentes AO VIVO na NVD (complementa a base local, que é snapshot)."""
    query = str(args.get("query") or "").strip()
    limit = int(args.get("limit") or 10)
    if not query:
        return "ERRO: informe 'query' (ex.: 'nginx', 'log4j', 'wordpress')."
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?"
           f"keywordSearch={urllib.parse.quote(query)}&resultsPerPage={limit}")
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return f"ERRO NVD HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}"
    except Exception as e:  # noqa: BLE001
        return f"ERRO ao consultar a NVD: {e}"

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return f"nvd_search '{query}': nenhuma CVE encontrada."
    # ordena por data de publicação (mais recente primeiro)
    vulns.sort(key=lambda v: (v.get("cve", {}).get("published") or ""), reverse=True)
    lines = [f"nvd_search '{query}': {len(vulns)} CVE(s) (mais recentes primeiro):"]
    for v in vulns:
        cve = v.get("cve", {})
        cid = cve.get("id", "?")
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")[:180]
                break
        sev, score = "-", None
        for m in (cve.get("metrics") or {}).get("cvssMetricV31", []):
            cd = m.get("cvssData", {})
            score = cd.get("baseScore")
            sev = cd.get("baseSeverity") or "-"
            break
        lines.append(f"  - {cid} [{sev}, {score}] {desc}")
    return "\n".join(lines)


def build_cve_tools(registry: ToolRegistry, coder_llm: Any | None = None, gate: Any | None = None) -> None:
    """Registra as tools de CVE. `coder_llm`/`gate` (opcionais) habilitam o
    draft_exploit a gerar o PoC REAL via sub-agente coder (senão, cai pro esqueleto)."""
    ctx = {"coder_llm": coder_llm, "gate": gate, "registry": registry}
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
            name="confirm_cve",
            description=(
                "Confirma UMA CVE específica num alvo rodando nuclei com a template "
                "dessa CVE (-id). Devolve CONFIRMADO/NÃO confirmado e grava o achado "
                "na base se confirmar. Use para validar um CVE candidato do cve_lookup."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "cve": {"type": "string", "description": "CVE-ID (ex.: 'CVE-2021-23017')."},
                    "target": {"type": "string", "description": "Host/URL do alvo."},
                },
                "required": ["cve", "target"],
            },
            target_arg="target",
            func=confirm_cve_tool,
        )
    )
    registry.register(
        Tool(
            name="version_cve_scan",
            description=(
                "Dado produto+versão de um serviço (ex.: do nmap -sV), lista os CVEs "
                "conhecidos da base local E os CONFIRMA no alvo via nuclei (-id) numa "
                "única chamada. Use DEPOIS de detectar a versão para associar e "
                "confirmar vulnerabilidades conhecidas de forma determinística. "
                "Candidatos sem template nuclei ficam marcados como 'candidato'."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Host/URL do alvo."},
                    "product": {"type": "string", "description": "Produto/serviço (ex.: 'mysql')."},
                    "version": {"type": "string", "description": "Versão (ex.: '5.7.42'). Opcional."},
                    "limit": {"type": "integer", "description": "Máx. de CVEs a testar via nuclei (padrão 15)."},
                },
                "required": ["target", "product"],
            },
            target_arg="target",
            func=version_cve_scan_tool,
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
            name="fetch_exploit",
            description=(
                "Espelha e devolve o FONTE de um exploit público do Exploit-DB local. "
                "Aceita 'edb_id' ou 'cve' (resolve para o 1º EDB-ID). Copia o arquivo "
                "para ~/.redteam/exploits/ e devolve o código para o modelo ler/adaptar. "
                "NÃO executa nada."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "edb_id": {"type": "string", "description": "EDB-ID do exploit (ex.: '49757')."},
                    "cve": {"type": "string", "description": "CVE-ID (ex.: 'CVE-2011-2523'). Alternativa ao edb_id."},
                },
            },
            target_arg=None,
            func=fetch_exploit_tool,
        )
    )
    registry.register(
        Tool(
            name="draft_exploit",
            description=(
                "Reúne o contexto para rascunhar um PoC de uma CVE: detalhes da "
                "base local + exploits públicos (Exploit-DB), e GERA um esqueleto de "
                "PoC comentado em ~/.redteam/exploits/<CVE>.py para o modelo completar. "
                "NÃO executa nada — a execução exige revisão manual."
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
            func=lambda a: draft_exploit_tool(a, ctx),
        )
    )
    registry.register(
        Tool(
            name="nvd_search",
            description=(
                "Busca CVEs RECENTES ao vivo na NVD (NIST) por palavra-chave/produto — "
                "complementa o cve_lookup (base local, snapshot). Use para achar "
                "vulnerabilidades NOVAS de um produto que ainda não estão na base local. "
                "Devolve CVE-ID + severidade + descrição. Não confirma no alvo — depois "
                "valide com confirm_cve/nuclei."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Palavra-chave/produto (ex.: 'nginx', 'log4j')."},
                    "limit": {"type": "integer", "description": "Máx. de CVEs (default 10)."},
                },
                "required": ["query"],
            },
            target_arg=None,
            func=nvd_search_tool,
        )
    )
