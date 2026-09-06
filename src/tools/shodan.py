"""Busca Shodan (OSINT) via API oficial — usando urllib direto (sem shell/curl).

Motivação: o agente tentava usar `curl` com a URL SEM ASPAS e o `&query=` era
cortado pelo shell (operador de background) → a busca ia sem query e o Shodan
devolvia "Empty search query". Usar urllib elimina o problema de quoting.
A chave fica em ~/.redteam/shodan_token (não aparece em comandos nem logs).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry

_KEY_FILE = Path.home() / ".redteam" / "shodan_token"
_UA = {"User-Agent": "curl/8.0"}


def _read_key() -> str:
    try:
        return _KEY_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _get(url: str, timeout: int = 60) -> str:
    req = urllib.request.Request(url, headers=_UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


def shodan_search_tool(args: dict[str, Any]) -> str:
    """Busca hosts no Shodan por query (OSINT) e devolve IPs/portas/banners."""
    query = str(args.get("query") or "").strip()
    limit = int(args.get("limit") or 10)
    if not query:
        return "ERRO: informe 'query' (ex.: 'apache 2.4.49', 'port:23 country:br')."
    key = _read_key()
    if not key:
        return f"ERRO: chave Shodan não encontrada em {_KEY_FILE}. Salve a chave lá antes de usar."

    url = f"https://api.shodan.io/shodan/host/search?key={key}&query={urllib.parse.quote(query)}"
    try:
        body = _get(url)
    except urllib.error.HTTPError as e:
        return f"ERRO Shodan HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}"
    except Exception as e:  # noqa: BLE001
        return f"ERRO ao consultar Shodan: {e}"

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return f"ERRO: resposta Shodan inválida: {body[:200]}"
    if "error" in data:
        return f"ERRO Shodan: {data['error']}"

    matches = data.get("matches", [])[:limit]
    if not matches:
        return f"shodan_search '{query}': nenhum host encontrado."

    store = get_store()
    lines = [f"shodan_search '{query}': {len(matches)} host(s) (total {data.get('total', '?')}):"]
    for m in matches:
        ip = m.get("ip_str", "?")
        port = m.get("port", "?")
        product = m.get("product") or (m.get("http") or {}).get("title") or ""
        hostname = (m.get("hostnames") or ["?"])[0]
        lines.append(f"  - {ip}:{port}  {product}  ({hostname})")
        store.add_finding(
            ip, f"Shodan: {product or 'host'} na porta {port}",
            finding_type="shodan", service=str(port), severity="info",
            details=f"query '{query}' | hostname {hostname}", source="shodan",
        )
    return "\n".join(lines)


def build_shodan_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="shodan_search",
            description=(
                "Busca hosts na internet via Shodan (OSINT) e devolve IPs/portas/banners. "
                "NÃO use linguagem natural (não é Google): use a sintaxe de filtros do Shodan "
                "'filtro:valor' (sem espaço). Ex.: 'product:Apache' (software), 'port:3389' "
                "(porta), 'country:br' (país, código de 2 letras), 'os:\"Windows Server\"' "
                "(S.O.), 'org:\"Amazon.com\"' (organização), 'net:192.168.0.0/24' (rede), "
                "'hostname:example.com', 'version:2.4.49'. Combine: 'product:Apache country:br'. "
                "Valores com espaço vão entre ASPAS. Por padrão só o banner (data) é buscado — "
                "para campos específicos use filtros: http.title:, http.status:, http.waf:, "
                "ssl:, ssl.version:, ssh.type:, etc. O filtro 'vuln:' NÃO está disponível no "
                "plano atual. Grava os hosts como achados info na base."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Query Shodan com filtros (ex.: 'product:Apache country:br', 'port:3389', 'http.title:\"login\"')."},
                    "limit": {"type": "integer", "description": "Máx. de hosts a devolver (default 10)."},
                },
                "required": ["query"],
            },
            target_arg=None,
            func=shodan_search_tool,
        )
    )
