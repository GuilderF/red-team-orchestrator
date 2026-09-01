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
