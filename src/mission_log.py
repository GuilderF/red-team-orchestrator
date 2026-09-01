"""Log de missão: trace estruturado (JSON) de cada execução do agente.

Serve para avaliar o desempenho do modelo — quantos passos até concluir, o que
ele raciocinou, quais tools chamou (e se repetiu/errou), os resultados, os erros
e a fidelidade do relatório final. Cada missão gera um arquivo JSON em
logs/missions/ (o diretório default), parseável com jq/scripts para análise.

A gravação é defensiva: falha de escrita NUNCA derruba a missão.
"""

from __future__ import annotations

import datetime
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_LOG_DIR = Path(__file__).resolve().parents[1] / "logs" / "missions"


def _slug(objective: str, max_len: int = 40) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "_", (objective or "").strip().lower()).strip("_")
    return s[:max_len] or "missao"


class MissionLogger:
    """Acumula o trace de uma missão e grava um JSON ao final."""

    def __init__(
        self,
        model: str = "",
        config: dict[str, Any] | None = None,
        log_dir: Path | str | None = None,
    ) -> None:
        self.model = model
        self.config = config or {}
        self.log_dir = Path(log_dir or DEFAULT_LOG_DIR)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.objective = ""
        self.started_at = ""
        self.steps: list[dict[str, Any]] = []
        self.final = ""
        self.errors: list[str] = []

    def start(self, objective: str) -> None:
        self.objective = (objective or "").strip()
        self.started_at = datetime.datetime.now(datetime.UTC).isoformat()
        self.steps = []
        self.final = ""
        self.errors = []

    def step(
        self,
        n: int,
        reasoning: str,
        tool_calls: list[dict[str, Any]],
        tool_results: list[dict[str, Any]],
    ) -> None:
        self.steps.append(
            {
                "step": n,
                "reasoning": reasoning,
                "tool_calls": tool_calls,
                "tool_results": tool_results,
            }
        )

    def set_final(self, content: str) -> None:
        self.final = content

    def add_error(self, msg: str) -> None:
        self.errors.append(msg)

    def finish(self, status: str, total_steps: int, report: str = "") -> Path | None:
        """Grava o JSON do trace e devolve o caminho (None em caso de falha)."""
        finished_at = datetime.datetime.now(datetime.UTC).isoformat()
        record = {
            "objective": self.objective,
            "model": self.model,
            "config": self.config,
            "started_at": self.started_at,
            "finished_at": finished_at,
            "status": status,
            "total_steps": total_steps,
            "steps": self.steps,
            "final": self.final,
            "report": report,
            "errors": self.errors,
        }
        ts = datetime.datetime.now(datetime.UTC).strftime("%Y%m%d_%H%M%S_%f")
        path = self.log_dir / f"{ts}_{_slug(self.objective)}.json"
        try:
            path.write_text(
                json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError:
            return None
        return path
