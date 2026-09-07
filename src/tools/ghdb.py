"""Google Hacking Database (GHDB) — busca de dorks (queries de busca) do Exploit-DB.

O GHDB é um índice categorizado de "Google dorks": queries de busca que revelam
informação sensível exposta na internet (arquivos de senha, painéis admin,
câmeras, backups, etc.). Fonte oficial (OffSec, GPL-2+):
https://gitlab.com/exploit-database/exploitdb/-/raw/main/ghdb.xml

A base é um SNAPSHOT local em ~/.redteam/ghdb.xml (baixada por
scripts/seed_ghdb.py) — a tool só consulta o XML local, NÃO faz requisição a
terceiros. OSINT passivo: os dorks retornados são colados no Google/buscador
pelo OPERADOR, nunca executados pelo agente.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any

from src.tools.registry import Tool, ToolRegistry

GHDB_XML = Path.home() / ".redteam" / "ghdb.xml"

_ENTRIES_CACHE: list[dict] | None = None


def _text(entry: ET.Element, tag: str) -> str:
    child = entry.find(tag)
    return (child.text or "").strip() if child is not None else ""


def parse_ghdb(path: Path | str) -> list[dict]:
    """Parseia o ghdb.xml e devolve uma lista de dorks (um dict por entrada)."""
    tree = ET.parse(str(path))
    out: list[dict] = []
    for e in tree.getroot().findall("entry"):
        out.append({
            "id": _text(e, "id"),
            "category": _text(e, "category"),
            "query": _text(e, "query"),
            "short": _text(e, "shortDescription"),
            "textual": _text(e, "textualDescription"),
            "edb": _text(e, "edb"),
            "date": _text(e, "date"),
            "author": _text(e, "author"),
        })
    return out


def _load_entries() -> list[dict]:
    global _ENTRIES_CACHE
    if _ENTRIES_CACHE is None:
        if not GHDB_XML.is_file():
            raise FileNotFoundError(
                f"Base GHDB não encontrada: {GHDB_XML}. Rode "
                f"'python3 scripts/seed_ghdb.py' primeiro."
            )
        _ENTRIES_CACHE = parse_ghdb(GHDB_XML)
    return _ENTRIES_CACHE


def _searchable(e: dict) -> str:
    """Texto combinado (dork + descrições + categoria) onde os termos casam."""
    return " ".join(
        filter(None, (e["query"], e["short"], e["textual"], e["category"]))
    ).lower()


def search_entries(entries: list[dict], query: str = "", category: str = "",
                   limit: int = 10) -> tuple[list[dict], int]:
    """Filtra `entries` por categoria (exata) e termos (AND). Devolve (mostrados, total)."""
    terms = [t.lower() for t in (query or "").split() if t]
    cat = (category or "").strip().lower()
    matches: list[dict] = []
    for e in entries:
        if cat and e["category"].lower() != cat:
            continue
        if terms:
            text = _searchable(e)
            if not all(t in text for t in terms):
                continue
        matches.append(e)
    limit = max(1, min(int(limit or 10), 100))
    return matches[:limit], len(matches)


def ghdb_search_tool(args: dict[str, Any]) -> str:
    """Busca dorks no GHDB local por termos e/ou categoria."""
    query = str(args.get("query") or "").strip()
    category = str(args.get("category") or "").strip()
    limit = int(args.get("limit") or 10)
    if not query and not category:
        return "ERRO: informe 'query' e/ou 'category'."

    try:
        entries = _load_entries()
    except FileNotFoundError as e:
        return f"ERRO: {e}"

    shown, total = search_entries(entries, query, category, limit)
    if not total:
        return (f"ghdb_search: nenhum dork encontrado "
                f"(query='{query}', category='{category}').")
    lines = [f"ghdb_search: {total} dork(s) encontrado(s) (mostrando {len(shown)}):"]
    for e in shown:
        line = f"  - [{e['category']}] {e['query']}"
        # textualDescription é a explicação rica; shortDescription costuma repetir
        # o próprio dork. Mostra só se acrescentar algo diferente do query.
        cand = (e["textual"] or e["short"]).strip()
        if cand and cand.lower() != e["query"].lower():
            line += f"  — {cand[:90]}"
        lines.append(line)
    if total > len(shown):
        lines.append(f"  ... {total - len(shown)} a mais. Refine com mais termos, "
                     f"'category' ou 'limit' maior.")
    return "\n".join(lines)


def ghdb_categories_tool(args: dict[str, Any]) -> str:
    """Lista as categorias do GHDB com contagem de dorks."""
    try:
        entries = _load_entries()
    except FileNotFoundError as e:
        return f"ERRO: {e}"
    counts = Counter(e["category"] for e in entries)
    lines = [f"GHDB: {len(entries)} dorks em {len(counts)} categorias:"]
    for cat, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower())):
        lines.append(f"  - {cat}: {n}")
    return "\n".join(lines)


def build_ghdb_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="ghdb_search",
            description=(
                "Busca dorks no Google Hacking Database (GHDB) oficial do "
                "Exploit-DB/OffSec (base local em ~/.redteam/ghdb.xml). 'query' = "
                "termos a casar no dork (várias palavras = TODAS devem aparecer); "
                "'category' = filtro por categoria exata (veja ghdb_categories). "
                "Devolve queries de busca do Google que revelam info sensível "
                "(senhas, painéis admin, backups, câmeras, arquivos expostos) para "
                "um alvo/tecnologia. OSINT PASSIVO: os dorks são colados no buscador "
                "pelo OPERADOR — a tool só consulta o XML local e NÃO faz requisição "
                "a terceiros. NÃO grava achados (não há host específico)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Termos a casar no dork (ex.: 'wordpress', 'backup sql'). AND entre termos."},
                    "category": {"type": "string", "description": "Categoria exata (ex.: 'Files Containing Passwords'). Use ghdb_categories para listar."},
                    "limit": {"type": "integer", "description": "Máx. de dorks a devolver (default 10, máx 100)."},
                },
                "required": [],
            },
            target_arg=None,
            func=ghdb_search_tool,
        )
    )
    registry.register(
        Tool(
            name="ghdb_categories",
            description=(
                "Lista as categorias do Google Hacking Database (GHDB) local com a "
                "contagem de dorks de cada uma. Use para escolher a 'category' certa "
                "no ghdb_search (ex.: 'Files Containing Passwords', 'Vulnerable "
                "Servers', 'Sensitive Directories')."
            ),
            parameters={"type": "object", "properties": {}},
            target_arg=None,
            func=ghdb_categories_tool,
        )
    )
