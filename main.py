#!/usr/bin/env python3
"""CLI do agente orquestrador de red team.

Fluxo: objetivo -> confirmação do objetivo -> RUNNING.
Nenhuma ferramenta executa antes de o gate chegar a RUNNING (garantido no código).
Uso: python3 main.py [--model <id>]   (ex.: --model glm-4.7-flash)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from src.gate import AuthorizationGate, GateError
from src.llm import LLMClient, LLMError
from src.orchestrator import Orchestrator
from src.roe import ROE_SYSTEM_PROMPT
from src.findings import get_store
from src.mission_log import MissionLogger
from src.targets import build_targets_tools, looks_like_file, parse_hosts_input
from src.ui import make_progress
from src.tools.network import build_network_tools
from src.tools.batch import build_batch_tools
from src.tools.registry import ToolRegistry
from src.tools.system import build_system_tools
from src.tools.cve import build_cve_tools
from src.tools.creds import build_creds_tools
from src.tools.autovuln import build_autovuln_tools
from src.tools.findings import build_findings_tools
from src.tools.inventory import build_inventory_tools
from src.tools.models import build_model_tools
from src.tools.msf import build_msf_tools
from src.tools.vuln import build_vuln_tools
from src.tools.evidence import build_evidence_tools
from src.tools.plan import build_plan_tools
from src.tools.post import build_post_tools
from src.memory import archive_current_findings, build_memory_tools
from src.playbooks import build_playbooks_tools
from src.tools.windows import build_windows_tools
from src.tools.webapp import build_webapp_tools
from src.tools.crack import build_crack_tools
from src.tools.osint import build_osint_tools
from src.tools.shodan import build_shodan_tools
from src.tools.ghdb import build_ghdb_tools
from src.tools.exploit import build_exploit_tools
from src.tools.attack import build_attack_tools
from src.tools.pod import build_pod_tools
from src.tools.llm_redteam import build_llm_redteam_tools
from src.lessons import build_lessons_tools
from src.tools.variant import build_variant_tools
from src.subagent import build_agent_tools
from src.rag import build_rag_tools
from src.worker import Worker, build_worker_tools
from src.lab import find_lab
from src.tools.research import build_lab_tools, build_research_tools
from src.tools.fuzz import build_fuzz_tools

SCRIPT_DIR = Path(__file__).resolve().parent


def load_config() -> dict:
    cfg_path = Path(__file__).resolve().parent / "config.json"
    return json.loads(cfg_path.read_text(encoding="utf-8"))


def yes_no(prompt: str) -> bool:
    while True:
        ans = input(prompt + " [s/N] ").strip().lower()
        if ans in ("s", "sim", "y", "yes"):
            return True
        if ans in ("n", "nao", "não", "no", ""):
            return False
        print("Responda 's' ou 'n'.")


def switch_model(cfg: dict, model_id: str) -> bool:
    """Troca o modelo ativo no pod (via SSH) e atualiza o config.json."""
    models = cfg.get("models") or {}
    if model_id not in models:
        print(f"Modelo '{model_id}' desconhecido. Disponíveis: {', '.join(models)}")
        return False
    pod = cfg.get("pod") or {}
    ssh_user = pod.get("ssh_user", "xxq4lpungkm6wk-644116a0")
    ssh_key = os.path.expanduser(pod.get("ssh_key", "~/.ssh/id_ed25519"))
    path = models[model_id]
    print(f"Trocando para {model_id} ({path}) ...")
    cmd = [
        "ssh", "-tt", "-o", "StrictHostKeyChecking=accept-new", "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=15", "-i", ssh_key, f"{ssh_user}@ssh.runpod.io",
    ]
    subprocess.run(
        cmd, input=f"bash /workspace/start.sh '{path}'\nexit\n",
        capture_output=True, encoding="utf-8", errors="replace", timeout=120,
    )
    cfg["current_model"] = model_id
    (Path(__file__).resolve().parent / "config.json").write_text(
        json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
    )
    print("Servidor reiniciado. Aguarde ~30s para o modelo carregar na VRAM.")
    return True


def main() -> int:
    cfg = load_config()
    args = sys.argv[1:]
    if "--model" in args:
        i = args.index("--model")
        mid = args[i + 1] if i + 1 < len(args) else ""
        if not mid:
            print(f"Modelos disponíveis: {', '.join(cfg.get('models', {}))}")
            return 1
        if not switch_model(cfg, mid):
            return 1
        cfg = load_config()
    remote_url = cfg["server"].get("remote_url", "").strip()
    api_key = cfg["server"].get("api_key", "").strip() or None
    if remote_url:
        base_url = remote_url
        system_prompt = ROE_SYSTEM_PROMPT
    else:
        base_url = f"http://{cfg['server']['host']}:{cfg['server']['port']}"
        system_prompt = ROE_SYSTEM_PROMPT
    llm = LLMClient(base_url=base_url, api_key=api_key)
    coder_llm = None
    coder_cfg = cfg.get("coder") or {}
    if coder_cfg.get("enabled", True) and coder_cfg.get("base_url"):
        coder_llm = LLMClient(base_url=coder_cfg["base_url"], api_key=api_key)
    gate = AuthorizationGate()
    registry = ToolRegistry(gate)
    build_network_tools(registry)
    build_system_tools(registry)
    build_targets_tools(registry)
    build_vuln_tools(registry)
    build_cve_tools(registry, coder_llm=coder_llm, gate=gate)
    build_creds_tools(registry)
    build_autovuln_tools(registry)
    build_findings_tools(registry)
    build_msf_tools(registry)
    build_inventory_tools(registry)
    build_model_tools(registry)
    build_batch_tools(registry)
    build_evidence_tools(registry)
    build_plan_tools(registry)
    build_post_tools(registry)
    build_memory_tools(registry)
    build_playbooks_tools(registry)
    build_windows_tools(registry)
    build_webapp_tools(registry)
    build_crack_tools(registry)
    build_osint_tools(registry)
    build_shodan_tools(registry)
    build_ghdb_tools(registry)
    build_exploit_tools(registry)
    build_attack_tools(registry)
    build_pod_tools(registry)
    build_llm_redteam_tools(registry)
    build_lessons_tools(registry)
    build_variant_tools(registry)
    build_agent_tools(registry, llm, gate, coder_llm=coder_llm)
    build_rag_tools(registry)
    worker = Worker(base_url=f"http://{cfg['worker']['host']}:{cfg['worker']['port']}")
    build_worker_tools(registry, worker)
    # Lab de vuln research (local): lab_status sempre; RE + fuzz tools só se o lab existe.
    build_lab_tools(registry)
    lab_root = find_lab(cfg)
    if lab_root is not None:
        build_research_tools(registry, lab_root)
        build_fuzz_tools(registry, lab_root)
    mission_logger = MissionLogger(
        model=cfg.get("current_model", ""),
        config={
            "max_steps": cfg["orchestrator"]["max_steps"],
            "temperature": cfg["orchestrator"].get("temperature", 0.0),
            "max_tokens": cfg["orchestrator"].get("max_tokens", 2048),
            "context_size": cfg["server"].get("context_size", 16384),
            "thinking": True,
        },
    )
    orch = Orchestrator(
        llm=llm,
        registry=registry,
        system_prompt=system_prompt,
        logger=mission_logger,
        max_steps=cfg["orchestrator"]["max_steps"],
        max_history_messages=64,
        max_context_tokens=cfg["orchestrator"].get("prompt_budget_tokens", 5500),
        context_size=cfg["server"].get("context_size", 16384),
        max_tokens=cfg["orchestrator"].get("max_tokens", 2048),
        progress=make_progress(animated=True),
    )

    print("=== Agente Orquestrador de Red Team (autônomo, com gate) ===")
    print(f"Modelo ativo: {cfg.get('current_model', '?')}")
    print(f"Ferramentas disponíveis: {', '.join(registry.names())}")
    print("Estado atual: IDLE — nada é executado até você confirmar o objetivo.\n")

    while True:
        objective = input("Objetivo (ou 'sair'): ").strip()
        if objective.lower() in ("sair", "quit", "exit"):
            break
        if not objective:
            continue

        # 1) Declarar e ecoar o objetivo
        try:
            echo = gate.declare_objective(objective)
        except GateError as e:
            print(f"Erro: {e}")
            continue
        print("\n" + echo)
        if not yes_no("Objetivo correto?"):
            gate.reject_objective()
            print("Objetivo descartado. Voltando a IDLE.\n")
            continue

        # 2) Confirmar objetivo (escopo removido: o operador assume a autorização).
        gate.confirm_objective()

        # Achados limpos para este objetivo (relatório gerado da base).
        archive_current_findings()  # arquiva a missão anterior na memória cross-mission
        get_store().clear()
        print(f"\n[RUNNING] Executando: {objective}")
        try:
            result = orch.run(objective, gate)
        except GateError as e:
            print(f"BLOQUEADO (gate): {e}")
            continue
        except LLMError as e:
            print(f"Erro no llama-server: {e}")
            print("O llama-server está rodando? (veja scripts/serve.sh)")
            continue

        print("\n=== Resultado ===")
        print(result["final"] or "(sem resposta final)")
        print(f"(passos ReAct: {result['steps']})")
        print("\n=== Achados registrados (da base) ===")
        print(get_store().report())
        gate.mark_done()
        gate.reset()  # DONE -> IDLE (zera escopo) para aceitar um novo objetivo
        print("[DONE] — voltando a IDLE para um novo objetivo.\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
