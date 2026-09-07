"""Pausa o pod quando NADA está rodando (heartbeat ausente ou antigo), protegendo o crédito.

O webui escreve ~/.redteam/heartbeat a cada atividade (missão/tool). Se não há sinal
recente — heartbeat AUSENTE (nunca rodou) ou mais antigo que IDLE_MIN minutos — o pod
é pausado, INDEPENDENTE de o webui estar aberto ou não.

O provision_pod.py escreve um heartbeat ao final, dando uma janela de IDLE_MIN pra você
começar a usar um pod recém-criado.

Agende no cron:  */10 * * * * cd ~/redteam-orchestrator && python3 scripts/pod_watchdog.py 30
"""

import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HEARTBEAT = Path.home() / ".redteam" / "heartbeat"


def should_pause(mtime: float | None, now: float, idle_min: float) -> bool:
    """True se o pod deve ser pausado (sem heartbeat OU inativo há > idle_min min)."""
    if mtime is None:
        return True
    return (now - mtime) > idle_min * 60


def main() -> None:
    idle_min = float(sys.argv[1]) if len(sys.argv) > 1 else 30.0
    now = time.time()
    mtime = HEARTBEAT.stat().st_mtime if HEARTBEAT.exists() else None

    if should_pause(mtime, now, idle_min):
        if mtime is None:
            print("sem heartbeat (nada rodou) — pausando o pod.")
        else:
            print(f"inativo há {int((now - mtime) // 60)} min — pausando o pod.")
        subprocess.run([sys.executable, str(REPO / "scripts" / "podctl.py"), "down"])
        return

    assert mtime is not None
    print(f"ativo — última atividade há {int((now - mtime) // 60)} min; mantendo o pod.")


if __name__ == "__main__":
    main()
