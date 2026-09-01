"""Checkpoint de missão: persistência do estado do orquestrador em JSON.

Permite retomar uma missão interrompida (max_steps, erro, reinício do processo)
sem perder o histórico e o resumo do contexto. O arquivo é sobrescrito a cada
missão; a base de achados (findings.db) continua sendo a fonte de verdade dos
resultados — o checkpoint só preserva a CONVERSA (histórico + resumo).
"""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_PATH = Path.home() / ".redteam" / "checkpoint.json"


def save_checkpoint(state: dict, path: str | Path | None = None) -> Path:
    """Grava `state` (serializável em JSON) no checkpoint. Devolve o caminho."""
    p = Path(path or DEFAULT_PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    return p


def load_checkpoint(path: str | Path | None = None) -> dict | None:
    """Carrega o checkpoint; None se ausente/corrompido."""
    p = Path(path or DEFAULT_PATH)
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def clear_checkpoint(path: str | Path | None = None) -> None:
    """Remove o checkpoint (missão concluída; não há mais o que retomar)."""
    Path(path or DEFAULT_PATH).unlink(missing_ok=True)
