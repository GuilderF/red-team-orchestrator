"""Pausa o pod quando o agente está INATIVO (heartbeat antigo), protegendo o crédito.

O webui escreve ~/.redteam/heartbeat a cada atividade (missão/tool). Se o último
sinal é mais antigo que IDLE_MIN minutos, o pod é pausado via podctl down.

Uso (cron a cada 10 min):
  python3 scripts/pod_watchdog.py [idle_min]     # default 30 min

Seguro: sem heartbeat (webui nunca rodou) NÃO pausa. O resume é feito por
podctl up (que tenta de novo se não houver GPU disponível).
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

HEARTBEAT = Path.home() / ".redteam" / "heartbeat"
REPO = Path(__file__).resolve().parents[1]


def should_pause(heartbeat_mtime: float | None, now: float, idle_min: int) -> bool:
    """True se o heartbeat está ausente e antigo o bastante para pausar.

    heartbeat_mtime None = arquivo não existe -> NÃO pausa (conservador: o webui
    pode ainda não ter rodado; pausar um pod recém-provisionado seria errado).
    """
    if heartbeat_mtime is None:
        return False
    return (now - heartbeat_mtime) > idle_min * 60


def main() -> None:
    idle_min = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    mtime = HEARTBEAT.stat().st_mtime if HEARTBEAT.exists() else None
    if not should_pause(mtime, time.time(), idle_min):
        if mtime is None:
            print("sem heartbeat — webui nunca rodou; não pausando (conservador).")
        else:
            age = int((time.time() - mtime) // 60)
            print(f"ativo (último sinal há {age} min).")
        return
    assert mtime is not None  # should_pause()==True implica heartbeat existe
    age = int((time.time() - mtime) // 60)
    print(f"inativo há {age} min — pausando o pod.")
    subprocess.run([sys.executable, str(REPO / "scripts" / "podctl.py"), "down"])


if __name__ == "__main__":
    main()
