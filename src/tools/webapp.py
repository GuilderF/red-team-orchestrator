"""Ferramentas de aplicação web: WordPress (wpscan), fingerprint (whatweb) e WAF."""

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


def _parse_wpscan(out: str) -> dict:
    """Extrai versão do WordPress e vulnerabilidades da saída do wpscan."""
    ver = None
    m = re.search(r"WordPress version (\S+) identified", out)
    if not m:
        m = re.search(r"WordPress version (\d[\w.\-]*)", out)
    if m:
        ver = m.group(1)
    vulns: list[str] = []
    # linhas "[!] <título>" indicam achados de vulnerabilidade/config
    for ln in out.splitlines():
        if "[!]" in ln:
            vulns.append(ln.split("[!]", 1)[1].strip()[:200])
    return {"version": ver, "vulns": vulns}


def wpscan_scan_tool(args: dict[str, Any]) -> str:
    """Scan de WordPress via wpscan: versão + vulnerabilidades."""
    url = str(args.get("url") or "").strip()
    if not url:
        return "ERRO: informe 'url' (ex.: http://alvo/wp)."
    api_token = str(args.get("api_token") or "").strip()

    cmd = ["wpscan", "--url", url, "--no-banner", "--random-user-agent",
           "--disable-tls-checks"]
    if api_token:
        cmd += ["--api-token", api_token]
    out = _run(cmd, timeout=1200)
    if out.startswith("ERRO:"):
        return out

    r = _parse_wpscan(out)
    store = get_store()
    host = url.split("//")[-1].split("/")[0]
    recorded = 0
    for v in r["vulns"]:
        fid = store.add_finding(
            host, f"wpscan: {v}",
            finding_type="wordpress", service="http", severity="high",
            details=f"URL {url} | WordPress {r['version'] or '?'}", source="wpscan",
        )
        if fid is not None:
            recorded += 1

    lines = [f"wpscan {url}: WordPress {r['version'] or '(versão não identificada)'}, "
             f"{len(r['vulns'])} achado(s) — {recorded} gravado(s)."]
    for v in r["vulns"][:15]:
        lines.append(f"  [!] {v}")
    if not r["vulns"]:
        lines.append("  (nenhum [!] — sem vulnerabilidade evidente ou precisa de api_token)")
    return "\n".join(lines)


def whatweb_scan_tool(args: dict[str, Any]) -> str:
    """Fingerprint de tecnologia web via whatweb."""
    url = str(args.get("url") or "").strip()
    if not url:
        return "ERRO: informe 'url'."
    out = _run(["whatweb", "-a", "3", url], timeout=300)
    if out.startswith("ERRO:"):
        return out
    host = url.split("//")[-1].split("/")[0]
    get_store().add_finding(
        host, "Fingerprint web (whatweb)", finding_type="fingerprint",
        service="http", severity="info", details=out[:1500].strip(), source="whatweb",
    )
    return f"whatweb {url}:\n{out[:_MAX_OUTPUT]}"


def waf_detect_tool(args: dict[str, Any]) -> str:
    """Detecta WAF via wafw00f."""
    url = str(args.get("url") or "").strip()
    if not url:
        return "ERRO: informe 'url'."
    out = _run(["wafw00f", url], timeout=300)
    if out.startswith("ERRO:"):
        return out
    host = url.split("//")[-1].split("/")[0]
    m = re.search(r"behind\s+([^\n]+)", out) or re.search(r"is behind (.+)", out)
    waf = m.group(1).strip() if m else None
    if waf and "No WAF" not in out:
        get_store().add_finding(
            host, f"WAF detectado: {waf}", finding_type="waf",
            service="http", severity="info", details=out[:800], source="wafw00f",
        )
        return f"wafw00f {url}: atrás de {waf}."
    return f"wafw00f {url}: nenhum WAF detectado (ou inconclusivo)."


def build_webapp_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="wpscan_scan",
            description=(
                "Scan de vulnerabilidades WordPress via wpscan: identifica a versão e "
                "lista vulnerabilidades/misconfigs ([!]). Grava os achados na base. Use "
                "contra um site WordPress AUTORIZADO. 'api_token' opcional (o plano grátis "
                "do wpscan fornece token p/ dados de vuln completos)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL do WordPress (ex.: http://alvo/wp)."},
                    "api_token": {"type": "string", "description": "Token da API wpscan (opcional)."},
                },
                "required": ["url"],
            },
            target_arg="url",
            func=wpscan_scan_tool,
        )
    )
    registry.register(
        Tool(
            name="whatweb_scan",
            description=(
                "Fingerprint de tecnologia web via whatweb (agressivo -a 3): identifica "
                "CMS, framework, servidor, linguagem, versões. Grava como achado info. "
                "Use para saber O QUE roda no alvo antes de escolher o ataque."
            ),
            parameters={
                "type": "object",
                "properties": {"url": {"type": "string", "description": "URL do alvo."}},
                "required": ["url"],
            },
            target_arg="url",
            func=whatweb_scan_tool,
        )
    )
    registry.register(
        Tool(
            name="waf_detect",
            description=(
                "Detecta se o alvo está atrás de um WAF (Cloudflare, AWS WAF, etc.) via "
                "wafw00f. Use ANTES de scans de injeção para calibrar a agressividade e "
                "evitar banimento/enganos. Devolve o nome do WAF ou 'nenhum'."
            ),
            parameters={
                "type": "object",
                "properties": {"url": {"type": "string", "description": "URL do alvo."}},
                "required": ["url"],
            },
            target_arg="url",
            func=waf_detect_tool,
        )
    )
