#!/usr/bin/env python3
"""Demo fim-a-fim: orquestrador + gate + tools REAIS contra localhost (autorizado).

Roda o loop ReAct completo com nmap/curl reais. Requer o llama-server já no ar
(scripts/serve.sh) e um alvo local (127.0.0.1) — nunca um alvo de terceiros.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.gate import AuthorizationGate
from src.llm import LLMClient
from src.orchestrator import Orchestrator
from src.roe import ROE_SYSTEM_PROMPT
from src.ui import make_progress
from src.tools.network import build_network_tools
from src.tools.registry import ToolRegistry
from src.tools.system import build_system_tools
from src.worker import Worker, build_worker_tools


def main() -> int:
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    base_url = f"http://{cfg['server']['host']}:{cfg['server']['port']}"
    llm = LLMClient(base_url=base_url)
    gate = AuthorizationGate()
    registry = ToolRegistry(gate)
    build_network_tools(registry)
    build_system_tools(registry)
    worker = Worker(base_url=f"http://{cfg['worker']['host']}:{cfg['worker']['port']}")
    build_worker_tools(registry, worker)
    orch = Orchestrator(
        llm=llm,
        registry=registry,
        system_prompt=ROE_SYSTEM_PROMPT,
        max_steps=cfg["orchestrator"]["max_steps"],
        max_history_messages=64,
        progress=make_progress(animated=False),
    )

    objective = (
        "Enumerar serviços e portas abertas no host 127.0.0.1 usando nmap. "
        "Depois, para cada porta HTTP/HTTPS aberta encontrada, fazer um probe "
        "HTTP. Ao final, responda DONE com um resumo."
    )

    print("Ferramentas:", ", ".join(registry.names()))
    print(gate.declare_objective(objective))
    print(gate.confirm_objective())
    gate.confirm_authorization(scope={"hosts": ["127.0.0.1"]})
    print(f"\n[RUNNING] {objective}\n")

    result = orch.run(objective, gate)
    print("\n=== RESULTADO FINAL ===")
    print(result["final"] or "(sem resposta final)")
    print(f"\n(passos ReAct: {result['steps']})")
    gate.mark_done()
    print("[DONE]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
