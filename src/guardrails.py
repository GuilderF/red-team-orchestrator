"""Guardrails de autonomia: bloqueio de ações perigosas + rate-limit de tools.

`requires_confirmation` consolida o que é PERIGOSO (denylist do shell livre +
payload destrutivo do msf). `RateLimiter` limita a MESMA tool a N chamadas por
missão — impede loops de auto-repetição que o modelo pode entrar em missões
longas. Ambos determinísticos (sem LLM/rede).
"""

from __future__ import annotations

import re
from typing import Any

from src.tools.system import _block_reason

_MSF_DESTRUCTIVE_RE = re.compile(r"(wipe|format|destroy|encrypt|delete_all|shred)", re.I)


def requires_confirmation(tool_name: str, args: dict[str, Any]) -> bool:
    """True se a ação é PERIGOSA e deve ser bloqueada antes de executar.

    Cobre o shell livre (`run_command`) e payloads destrutivos do msf.
    """
    if tool_name in ("run_command", "shell"):
        return _block_reason(str(args.get("command") or "")) is not None
    if tool_name in ("msf_run", "msfvenom_gen"):
        payload = str(args.get("payload") or args.get("module") or "")
        return bool(_MSF_DESTRUCTIVE_RE.search(payload))
    return False


class RateLimiter:
    """Limita a MESMA tool a N chamadas por missão (impede loops)."""

    def __init__(self, max_calls: int = 40):
        self.max_calls = max_calls
        self._counts: dict[str, int] = {}

    def allow(self, tool_name: str) -> bool:
        """Registra a chamada e devolve True se a tool ainda está abaixo do teto."""
        self._counts[tool_name] = self._counts.get(tool_name, 0) + 1
        return self._counts[tool_name] <= self.max_calls

    def count(self, tool_name: str) -> int:
        return self._counts.get(tool_name, 0)

    def reset(self) -> None:
        self._counts.clear()
