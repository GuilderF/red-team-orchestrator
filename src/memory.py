"""Memória cross-mission: arquivo persistente de alvos/achados entre missões.

Enquanto o findings store (findings.db) é zerado a cada objetivo, esta memória
(memory.db) ACUMULA os achados de todas as missões. Permite ao agente responder
"o que já sei sobre este host de missões passadas" via tool `recall`, e evita
re-trabalho em engajamentos recorrentes.
"""

from __future__ import annotations

import datetime
import sqlite3
from pathlib import Path
from typing import Any

from src.findings import get_store
from src.mission_index import get_index
from src.operator_memory import get_operator_memory
from src.tools.registry import Tool, ToolRegistry

DEFAULT_PATH = Path.home() / ".redteam" / "memory.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    host TEXT PRIMARY KEY,
    last_seen TEXT
);
CREATE TABLE IF NOT EXISTS archive (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT,
    cve TEXT,
    finding_type TEXT,
    recorded_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_archive_host ON archive(host);
"""


class CrossMissionMemory:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path or DEFAULT_PATH)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def archive(self, findings: list[dict]) -> int:
        """Arquiva achados (deduplicando). Devolve quantos novos foram gravados."""
        ts = datetime.datetime.now(datetime.UTC).isoformat()
        n = 0
        for f in findings:
            host = (f.get("host") or "").strip()
            title = (f.get("title") or "").strip()
            if not host or not title:
                continue
            dup = self._conn.execute(
                "SELECT id FROM archive WHERE host = ? AND title = ? "
                "AND COALESCE(cve,'') = COALESCE(?,'')",
                (host, title, f.get("cve") or ""),
            ).fetchone()
            if dup:
                continue
            self._conn.execute(
                "INSERT INTO archive (host, title, severity, cve, finding_type, recorded_at) "
                "VALUES (?,?,?,?,?,?)",
                (host, title, f.get("severity"), f.get("cve"), f.get("finding_type"), ts),
            )
            n += 1
            self._conn.execute(
                "INSERT INTO hosts (host, last_seen) VALUES (?, ?) "
                "ON CONFLICT(host) DO UPDATE SET last_seen = excluded.last_seen",
                (host, ts),
            )
        self._conn.commit()
        return n

    def recall(self, host: str | None = None) -> list[dict]:
        """Achados de um host (ou resumo de todos os hosts, se host=None)."""
        if host:
            rows = self._conn.execute(
                "SELECT host, title, severity, cve, finding_type, recorded_at "
                "FROM archive WHERE host = ? ORDER BY recorded_at DESC LIMIT 50",
                (host,),
            ).fetchall()
            return [
                dict(zip(["host", "title", "severity", "cve", "finding_type", "recorded_at"], r))
                for r in rows
            ]
        rows = self._conn.execute(
            "SELECT host, COUNT(*) AS c, MAX(recorded_at) AS t FROM archive "
            "GROUP BY host ORDER BY t DESC LIMIT 100"
        ).fetchall()
        return [{"host": r[0], "count": r[1], "last_seen": r[2]} for r in rows]

    def close(self) -> None:
        self._conn.close()
        global _memory
        if _memory is self:
            _memory = None


_memory: CrossMissionMemory | None = None


def get_memory() -> CrossMissionMemory:
    global _memory
    if _memory is None:
        _memory = CrossMissionMemory()
    return _memory


def archive_current_findings() -> int:
    """Arquiva os achados da missão atual na memória cross-mission. Devolve nº gravado."""
    return get_memory().archive(get_store().list_findings())


def recall_tool(args: dict[str, Any]) -> str:
    host = str(args.get("host", "")).strip()
    mem = get_memory()
    if host:
        items = mem.recall(host)
        if not items:
            return f"Nada registrado em missões anteriores para '{host}'."
        lines = [f"Memória de missões anteriores para '{host}' — {len(items)} registro(s):"]
        for it in items:
            sev = f"[{it['severity']}]" if it.get("severity") else ""
            cve = f" ({it['cve']})" if it.get("cve") else ""
            lines.append(f"  - {sev}{cve} {it['title']}")
        return "\n".join(lines)
    hosts = mem.recall()
    if not hosts:
        return "(nenhuma memória de missões anteriores)"
    lines = [f"{len(hosts)} host(s) já analisado(s) em missões anteriores:"]
    for h in hosts:
        lines.append(f"  - {h['host']} ({h['count']} achado(s))")
    return "\n".join(lines)


def mission_search_tool(args: dict[str, Any]) -> str:
    """Busca full-text nas missões passadas (objective/final/report)."""
    query = str(args.get("query", "")).strip()
    if not query:
        return "ERRO: informe 'query' para buscar nas missões passadas."
    hits = get_index().search(query)
    if not hits:
        return f"Nenhuma missão passada menciona '{query}'."
    lines = [f"{len(hits)} missão(ões) passada(s) menciona(m) '{query}':"]
    for i, h in enumerate(hits, 1):
        obj = (h["objective"] or "").strip()[:120]
        snippet = ((h["final"] or h["report"] or "").strip())[:200]
        lines.append(f"{i}. {obj}")
        if snippet:
            lines.append(f"   {snippet}")
    return "\n".join(lines)


def operator_memory_tool(args: dict[str, Any]) -> str:
    """Lê a memória do operador (fatos/preferências persistentes)."""
    mem = get_operator_memory()
    content = mem.read().strip()
    if not content:
        return "(memória do operador vazia — use operator_note para registrar fatos/preferências)"
    return "Memória do operador (fatos/preferências persistentes):\n" + content


def operator_note_tool(args: dict[str, Any]) -> str:
    """Registra um fato/preferência na memória do operador (append-only)."""
    note = str(args.get("note", "")).strip()
    if not note:
        return "ERRO: informe 'note' para registrar."
    block = get_operator_memory().append(note)
    return f"Registrado na memória do operador: {block.strip()}"


def build_memory_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="recall",
            description=(
                "Consulta a MEMÓRIA de missões anteriores (cross-mission): o que já "
                "foi achado sobre um host em engajamentos passados. Passe 'host' para "
                "detalhes de um alvo, ou omita para listar todos os hosts já analisados. "
                "Use para não re-trabalhar alvos recorrentes."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Host/IP a consultar. Opcional (omitir = listar todos)."},
                },
                "required": [],
            },
            target_arg=None,
            func=recall_tool,
        )
    )
    registry.register(
        Tool(
            name="mission_search",
            description=(
                "Busca full-text nas missões PASSADAS (objective/resposta/relatório). "
                "Passe 'query' (ex.: 'postgresql', '192.168.15.25', 'sqli') para achar "
                "engajamentos anteriores que mencionam o termo. Use para não repetir "
                "trabalho e reaproveitar o que já foi descoberto."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Termo a buscar nas missões passadas."},
                },
                "required": ["query"],
            },
            target_arg=None,
            func=mission_search_tool,
        )
    )
    registry.register(
        Tool(
            name="operator_memory",
            description=(
                "Lê a memória PERSISTENTE do operador (fatos do ambiente e preferências "
                "acumulados entre missões). Consulte no início de um engajamento para "
                "respeitar preferências e não repetir lições já aprendidas."
            ),
            parameters={"type": "object", "properties": {}},
            target_arg=None,
            func=operator_memory_tool,
        )
    )
    registry.register(
        Tool(
            name="operator_note",
            description=(
                "Registra um fato/preferência/lição na memória PERSISTENTE do operador "
                "(append-only). Use ao final de um engajamento para guardar o que aprendeu "
                "(ex.: 'o alvo X usa WAF', 'preferir scan sem sudo')."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "note": {"type": "string", "description": "Fato/preferência/lição a registrar."},
                },
                "required": ["note"],
            },
            target_arg=None,
            func=operator_note_tool,
        )
    )
