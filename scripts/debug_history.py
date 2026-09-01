#!/usr/bin/env python3
"""Debug: mostra o histórico completo de um loop ReAct (observações vs respostas)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.gate import AuthorizationGate
from src.llm import LLMClient
from src.orchestrator import Orchestrator
from src.roe import ROE_SYSTEM_PROMPT
from src.tools.network import build_network_tools
from src.tools.registry import ToolRegistry
from src.tools.system import build_system_tools
from src.worker import Worker, build_worker_tools

gate = AuthorizationGate()
reg = ToolRegistry(gate)
build_network_tools(reg)
build_system_tools(reg)
w = Worker(base_url="http://127.0.0.1:8081")
build_worker_tools(reg, w)
llm = LLMClient(base_url="http://127.0.0.1:8080")
orch = Orchestrator(llm, reg, ROE_SYSTEM_PROMPT, max_steps=10, max_history_messages=64)

gate.declare_objective("enumerar portas em 127.0.0.1")
gate.confirm_objective()
gate.confirm_authorization(scope={"hosts": ["127.0.0.1"]})

r = orch.run("Enumerar as portas abertas em 127.0.0.1 com nmap e responder DONE.", gate)

for m in r["history"]:
    role = m["role"]
    if role == "tool":
        print("=== TOOL OBSERVATION (o que o modelo viu) ===")
        print(m.get("content", "")[:600])
        print()
    elif role == "assistant":
        tc = m.get("tool_calls") or []
        print("=== ASSISTANT ===")
        if m.get("content"):
            print("content:", m["content"][:200])
        for t in tc:
            fn = t.get("function", {})
            print("  tool_call:", fn.get("name"), fn.get("arguments"))
        print()
