"""Memória do operador: fatos/preferências persistentes entre sessões.

Análogo ao USER.md/MEMORY.md do Hermes: o agente LÊ no início do engajamento
(fatos do ambiente, preferências do operador) e ESCREVE lições/fatos ao final.
Arquivo markdown em ~/.redteam/operator.md, append-only com timestamp.
"""

from __future__ import annotations

import datetime
from pathlib import Path

DEFAULT_PATH = Path.home() / ".redteam" / "operator.md"


class OperatorMemory:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path or DEFAULT_PATH)

    def read(self) -> str:
        try:
            return self.path.read_text(encoding="utf-8")
        except OSError:
            return ""

    def entries(self) -> list[str]:
        """Devolve as entradas (linhas '## ...') em ordem."""
        return [ln for ln in self.read().splitlines() if ln.startswith("## ")]

    def append(self, note: str) -> str:
        ts = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M")
        block = f"## {ts} — {note.strip()}\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(block)
        return block


_mem: OperatorMemory | None = None


def get_operator_memory() -> OperatorMemory:
    global _mem
    if _mem is None:
        _mem = OperatorMemory()
    return _mem
