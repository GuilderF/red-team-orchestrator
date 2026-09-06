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

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry, extract_host

MAX_OUTPUT = 8000  # caracteres por tool no contexto

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

_VALID_SEVERITIES = {"critical", "high", "medium", "low"}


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


def parse_nuclei_jsonl(out: str) -> list[dict] | None:
    """Parse a saída `-jsonl` do nuclei.

    Devolve uma lista de achados estruturados, ou None se a saída NÃO for JSON
    (ex.: erro/aviso do nuclei, build sem suporte a -jsonl). Saída vazia => [].
    """
    out = (out or "").strip()
    if not out:
        return []
    findings: list[dict] = []
    parsed_any = False
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            j = json.loads(line)
        except json.JSONDecodeError:
            continue
        parsed_any = True
        info = j.get("info") or {}
        severity = str(info.get("severity") or "info").lower()
        cls = info.get("classification") or {}
        cve = None
        for key in ("cve-id", "cve-ids"):
            v = cls.get(key)
            if isinstance(v, list) and v:
                cve = str(v[0])
                break
            if isinstance(v, str) and v:
                cve = v
                break
        matched = str(j.get("matched-at") or "")
        host = str(j.get("host") or "") or extract_host(matched)
        findings.append(
            {
                "template_id": str(j.get("template-id") or ""),
                "name": str(info.get("name") or ""),
                "severity": severity,
                "cve": cve,
                "host": host,
                "matched_at": matched,
                "tags": info.get("tags") or [],
            }
        )
    if not parsed_any:
        return None
    return findings


def record_nuclei_findings(findings: list[dict]) -> int:
    """Grava os achados do nuclei na base (findings store). Devolve quantos gravou."""
    store = get_store()
    recorded = 0
    for f in findings:
        sev = f["severity"] if f["severity"] in _VALID_SEVERITIES else "info"
        title = f["name"] or f["template_id"] or "achado nuclei"
        host = f["host"] or "unknown"
        fid = store.add_finding(
            host, title,
            finding_type="nuclei", severity=sev, cve=f["cve"],
            details=f["matched_at"], source="nuclei",
        )
        if fid is not None:
            recorded += 1
    return recorded


def _format_nuclei(findings: list[dict], recorded: int) -> str:
    if not findings:
        return "(nuclei: nenhuma template casou — nenhum achado)"
    lines = [f"nuclei: {len(findings)} achado(s) — {recorded} gravado(s) na base:"]
    for f in findings:
        sev = f["severity"].upper()
        cve = f" ({f['cve']})" if f["cve"] else ""
        host = f" [{f['host']}]" if f["host"] else ""
        lines.append(f"  - {sev}{cve}{host} {f['name'] or f['template_id']} :: {f['matched_at']}")
    return "\n".join(lines)


def run_nuclei(
    target: str,
    *,
    ids: str | None = None,
    tags: str | None = None,
    severity: str = "low,medium,high,critical",
) -> tuple[list[dict] | None, str | None]:
    """Roda nuclei (-jsonl) e devolve (findings, None) ou (None, erro cru).

    `ids` = templates específicos (ex.: "CVE-2021-23017,CVE-2022-41741");
    `tags` = filtro por tags. Ambos opcionais. Devolve [] se nenhuma template
    casou, None+erro se o nuclei não existe/timeout/saída não-JSON.
    """
    cmd = [
        "nuclei", "-u", target, "-severity", severity, "-jsonl", "-nc", "-duc",
        "-c", "25", "-rl", "150", "-timeout", "10", "-retries", "1",
    ]
    if tags:
        cmd += ["-tags", tags]
    if ids:
        cmd += ["-id", ids]
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=600)
    except FileNotFoundError:
        return None, "ERRO: comando não encontrado: nuclei (instale antes de usar)."
    except subprocess.TimeoutExpired:
        return None, "ERRO: timeout (600s) executando nuclei"
    out = (proc.stdout or "").strip()
    findings = parse_nuclei_jsonl(out)
    if findings is None:
        # Saída não-JSON (aviso/erro): devolve o texto cru + stderr.
        raw = ((out + "\n" + (proc.stderr or "")).strip()) or "(sem saída)"
        if len(raw) > MAX_OUTPUT:
            raw = raw[:MAX_OUTPUT] + f"\n...[truncado, {len(raw) - MAX_OUTPUT} chars restantes]"
        return None, raw
    return findings, None


def nuclei_tool(args: dict[str, Any]) -> str:
    """Roda nuclei (-jsonl) contra um host/URL e grava os achados na base.

    Usa -jsonl para parsing DETERMINÍSTICO: cada achado vira um finding
    estruturado (severidade + CVE + host), e o relatório final sai da base sem
    depender de o modelo lembrar de chamar record_finding. Se a saída não for
    JSON (erro do nuclei), devolve o texto cru.
    """
    target = str(args.get("target", "")).strip()
    if not target:
        return "ERRO: informe o target (host, host:porta ou URL)."
    severity = str(args.get("severity", "")).strip() or "low,medium,high,critical"
    tags = str(args.get("tags", "")).strip()
    findings, err = run_nuclei(target, tags=tags, severity=severity)
    if err:
        return err
    recorded = record_nuclei_findings(findings or [])
    return _format_nuclei(findings or [], recorded)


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


def _parse_sqlmap(out: str) -> list[tuple[str, str]]:
    """Extrai (parâmetro, tipo) das injeções que o sqlmap detectou."""
    low = out.lower()
    if not ("identified the following injection point" in low or "is vulnerable" in low):
        return []
    params = re.findall(r"Parameter:\s*([\w\[\].-]+)", out)
    types = re.findall(r"Type:\s*([\w /-]+)", out)
    if not params:
        return [("?", "injeção SQL")]
    return [(p, types[i].strip() if i < len(types) else "?") for i, p in enumerate(params)]


def sqli_tool(args: dict[str, Any]) -> str:
    """Roda sqlmap (--batch) contra uma URL e grava as SQLi detectadas na base."""
    url = str(args.get("url") or "").strip()
    if not url:
        return "ERRO: informe 'url' (ex.: 'http://alvo/pagina?id=1')."
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    level = int(args.get("level", 1) or 1)
    risk = int(args.get("risk", 1) or 1)
    cmd = ["sqlmap", "-u", url, "--batch", "--flush-session",
           "--level", str(level), "--risk", str(risk)]
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=900)
    except FileNotFoundError:
        return "ERRO: comando não encontrado: sqlmap (instale antes de usar)."
    except subprocess.TimeoutExpired:
        return "ERRO: timeout (900s) executando sqlmap"
    out = (proc.stdout or "") + (proc.stderr or "")
    vulns = _parse_sqlmap(out)
    if not vulns:
        return f"sqlmap: nenhuma injeção SQL detectada em {url}."
    store = get_store()
    host = extract_host(url)
    recorded = 0
    for param, typ in vulns:
        fid = store.add_finding(
            host, f"SQL injection em '{param}'",
            finding_type="sqli", service="http", severity="high",
            details=f"tipo: {typ}; alvo: {url}", source="sqlmap",
        )
        if fid is not None:
            recorded += 1
    lines = [f"sqlmap: {len(vulns)} parâmetro(s) injetável(is) — {recorded} gravado(s) na base:"]
    for param, typ in vulns:
        lines.append(f"  - parâmetro '{param}' ({typ})")
    return "\n".join(lines)


def _parse_commix(out: str) -> list[str]:
    """Linhas da saída do commix que CONFIRMAM injeção de comando.

    Indicadores POSITIVOS apenas — o gotcha do sqlmap se repete no commix: a
    negativa "...do not appear to be injectable" contém "appear to be injectable"
    (sem 's') e "...might not be injectable" difere de "...might be injectable"
    só por um 'not'. Por isso NUNCA casar "injectable" por substring. Usamos as
    frases positivas exatas que o commix imprime ao detectar:
      - "appears to be injectable" (checks.py: identificou parâmetro vulnerável)
      - "might be injectable" (controller.py: heuristic basic / code injection)
      - "possible OS:" (heuristic basic com OS inferido)
    """
    markers = ("appears to be injectable", "might be injectable", "possible os:")
    return [ln.strip() for ln in out.splitlines() if any(m in ln.lower() for m in markers)]


def commix_tool(args: dict[str, Any]) -> str:
    """Roda commix (--batch) contra uma URL e grava command injection na base.

    Detecção apenas (--batch --flush-session): confirma se o parâmetro é
    injetável e grava um achado determinístico na findings store — NÃO abre
    shell remoto nem faz deploy. `data` testa POST; `cookie` testa via cookie.
    """
    url = str(args.get("url") or "").strip()
    if not url:
        return "ERRO: informe 'url' (ex.: 'http://alvo/pagina.php?cmd=id')."
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    cmd = ["commix", "--url", url, "--batch", "--flush-session"]
    data = str(args.get("data", "")).strip()
    if data:
        cmd += ["--data", data]
    cookie = str(args.get("cookie", "")).strip()
    if cookie:
        cmd += ["--cookie", cookie]
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=900)
    except FileNotFoundError:
        return "ERRO: comando não encontrado: commix (instale antes de usar)."
    except subprocess.TimeoutExpired:
        return "ERRO: timeout (900s) executando commix"
    out = (proc.stdout or "") + (proc.stderr or "")
    lines = _parse_commix(out)
    if not lines:
        return f"commix: nenhuma injeção de comando detectada em {url}."
    host = extract_host(url)
    store = get_store()
    param = ""
    m = re.search(r"parameter\s+['\"]([^'\"]+)['\"]", out, re.IGNORECASE)
    if m:
        param = f" em '{m.group(1)}'"
    details = "; ".join(lines[:4])
    if len(details) > 500:
        details = details[:500] + "..."
    fid = store.add_finding(
        host, "Command injection (commix)",
        finding_type="command_injection", service="http", severity="critical",
        details=f"alvo: {url}; {details}", source="commix",
    )
    recorded = 1 if fid is not None else 0
    head = (
        f"commix: injeção de comando DETECTADA{param} em {url} — "
        f"{recorded} gravada na base."
    )
    return head + "\n" + "\n".join(f"  - {ln}" for ln in lines[:4])


def build_vuln_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="nuclei_scan",
            description=(
                "Scanner de vulnerabilidades baseado em templates (nuclei). Roda "
                "templates da comunidade (CVEs conhecidas e misconfigs) contra UM "
                "host/URL. Use DEPOIS do nmap_syn_scan/-sV para CONFIRMAR "
                "vulnerabilidades reais no alvo. Os achados são gravados "
                "AUTOMATICAMENTE na base (severidade + CVE + host) — não precisa "
                "chamar record_finding. Só reporta o que a template casou — "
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
            name="sqli_scan",
            description=(
                "Detecção ATIVA de injeção SQL via sqlmap (--batch) contra uma URL "
                "com parâmetro (ex.: 'http://alvo/pagina?id=1'). Cobre o vetor de "
                "injeção SQL que scanners passivos/mapeamento de CVE não pegam. "
                "Os resultados são gravados automaticamente na base. Ajuste "
                "'level'/'risk' (padrão 1) para controlar a agressividade."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL com parâmetro (ex.: 'http://alvo/pagina?id=1')."},
                    "level": {"type": "integer", "description": "Nível do sqlmap (1-5, padrão 1)."},
                    "risk": {"type": "integer", "description": "Risco do sqlmap (1-3, padrão 1)."},
                },
                "required": ["url"],
            },
            target_arg="url",
            func=sqli_tool,
        )
    )
    registry.register(
        Tool(
            name="commix_scan",
            description=(
                "Detecção ATIVA de injeção de comando via commix (--batch) contra "
                "uma URL com parâmetro (ex.: 'http://alvo/pagina.php?cmd=id'). Cobre "
                "o vetor de command injection que scanners passivos/mapeamento de CVE "
                "não pegam. Os resultados são gravados automaticamente na base. Use "
                "'data' para testar POST e 'cookie' para testar via cookie. Detecção "
                "apenas — NÃO abre shell remoto nem faz deploy de payload."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL com parâmetro injetável (ex.: 'http://alvo/pagina.php?cmd=id').",
                    },
                    "data": {
                        "type": "string",
                        "description": "Dados POST (ex.: 'cmd=id&x=1'). Opcional.",
                    },
                    "cookie": {
                        "type": "string",
                        "description": "Cookie de sessão (ex.: 'PHPSESSID=abc'). Opcional.",
                    },
                },
                "required": ["url"],
            },
            target_arg="url",
            func=commix_tool,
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
