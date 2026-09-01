"""Tools de planejamento (plan-first) do orquestrador.

Antes de executar uma missão multi-passo, o agente registra um CHECKLIST de
passos com set_plan e acompanha a execução com plan_status/complete_step. O
plano fica na base da missão (findings store) — sobrevive ao contexto e é
zerado a cada novo objetivo. Reduz o "wandering" em missões multi-alvo.
"""

from __future__ import annotations

import re
from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry


def _parse_steps(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple)):
        toks = [str(s).strip() for s in raw]
    else:
        toks = [s.strip() for s in re.split(r"[\n;]+", str(raw or "")) if s.strip()]
    seen: set[str] = set()
    out: list[str] = []
    for s in toks:
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def set_plan_tool(args: dict[str, Any]) -> str:
    steps = _parse_steps(args.get("steps"))
    if not steps:
        return "ERRO: informe 'steps' (lista ou string com um passo por linha/';')."
    get_store().set_plan(steps)
    lines = [f"Plano registrado com {len(steps)} passo(s):"]
    for i, s in enumerate(steps, 1):
        lines.append(f"  {i}. {s}")
    return "\n".join(lines)


def plan_status_tool(args: dict[str, Any]) -> str:
    plan = get_store().get_plan()
    if not plan:
        return "(nenhum plano definido — use set_plan para registrar um checklist)"
    done = sum(1 for p in plan if p["done"])
    lines = [f"Plano: {done}/{len(plan)} passo(s) concluído(s):"]
    for p in plan:
        mark = "[x]" if p["done"] else "[ ]"
        lines.append(f"  {mark} {p['step']}")
    return "\n".join(lines)


def complete_step_tool(args: dict[str, Any]) -> str:
    step = str(args.get("step", "")).strip()
    if not step:
        return "ERRO: informe 'step' (o texto EXATO do passo)."
    n = get_store().mark_step_done(step)
    if n == 0:
        return f"Passo não encontrado no plano: '{step}'. Consulte plan_status."
    return f"Passo concluído: {step}"


def build_plan_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="set_plan",
            description=(
                "Registra um CHECKLIST (plano) de passos para a missão antes de "
                "executá-la. Use no início de missões multi-passo/multi-alvo para "
                "não se perder. 'steps' pode ser uma lista JSON ou uma string com "
                "um passo por linha/';'. Depois acompanhe com plan_status e marque "
                "com complete_step."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "steps": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Passos do plano (ex.: ['descobrir hosts', 'escanear portas', 'rodar nuclei']).",
                    },
                },
                "required": ["steps"],
            },
            target_arg=None,
            func=set_plan_tool,
        )
    )
    registry.register(
        Tool(
            name="plan_status",
            description=(
                "Mostra o plano da missão e quais passos já foram concluídos. "
                "Use para saber onde está e o que falta antes de decidir o próximo passo."
            ),
            parameters={"type": "object", "properties": {}, "required": []},
            target_arg=None,
            func=plan_status_tool,
        )
    )
    registry.register(
        Tool(
            name="complete_step",
            description=(
                "Marca um passo do plano como concluído. Passe o texto EXATO do "
                "passo (veja plan_status)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "step": {"type": "string", "description": "Texto exato do passo a concluir."},
                },
                "required": ["step"],
            },
            target_arg=None,
            func=complete_step_tool,
        )
    )
