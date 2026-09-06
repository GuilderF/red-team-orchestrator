"""Índice full-text (FTS5) sobre os logs de missão (logs/missions/*.json).

Permite ao agente buscar missões passadas por palavra-chave (o "session_search"
do Ultron): "já analisei este host?", "o que descobri sobre X?". O índice é
reconstruído em memória a cada consulta (barato para o volume local).
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from src.mission_log import DEFAULT_LOG_DIR


class MissionIndex:
    """Índice FTS5 em memória sobre os logs de missão."""

    def __init__(self, logs_dir: Path | str | None = None):
        self.logs_dir = Path(logs_dir or DEFAULT_LOG_DIR)
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.execute(
            "CREATE VIRTUAL TABLE missions USING fts5("
            "objective, final, report, details)"
        )
        self._reindex()

    @staticmethod
    def _flatten_steps(steps: list) -> str:
        """Achata os passos (tool calls + resultados) em texto pesquisável."""
        parts: list[str] = []
        for s in (steps or []):
            for tc in (s.get("tool_calls") or []):
                parts.append(str(tc.get("name") or ""))
                args = str(tc.get("arguments") or "")
                if args:
                    parts.append(args[:400])
            for tr in (s.get("tool_results") or []):
                parts.append(str(tr.get("name") or ""))
                out = str(tr.get("output") or "")
                if out:
                    parts.append(out[:800])
        return " ".join(parts)

    def _reindex(self) -> None:
        self._conn.execute("DELETE FROM missions")
        for f in sorted(self.logs_dir.glob("*.json")):
            try:
                d = json.loads(f.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            self._conn.execute(
                "INSERT INTO missions(objective, final, report, details) VALUES (?, ?, ?, ?)",
                (
                    str(d.get("objective") or ""),
                    str(d.get("final") or ""),
                    str(d.get("report") or ""),
                    self._flatten_steps(d.get("steps")),
                ),
            )

    def search(self, query: str, limit: int = 10) -> list[dict]:
        """Devolve [{objective, final, report}] casando com a query, ou []."""
        if not query.strip():
            return []
        try:
            rows = self._conn.execute(
                "SELECT objective, final, report FROM missions "
                "WHERE missions MATCH ? LIMIT ?",
                (query, limit),
            ).fetchall()
        except sqlite3.OperationalError:
            # Query com sintaxe FTS5 inválida (ex.: só pontuação/operadores).
            return []
        return [
            {"objective": r[0], "final": r[1], "report": r[2]} for r in rows
        ]


_index: MissionIndex | None = None


def get_index() -> MissionIndex:
    global _index
    if _index is None:
        _index = MissionIndex()
    return _index
