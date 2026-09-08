"""Paralelismo do orquestrador: delegação paralela de sub-agentes + scan multi-host.

Dois ganhos sobre o loop sequencial:
1. `parallel_delegate` — dispara N sub-agentes (personas) em PARALELO (threads)
   e consolida os resumos. Útil no início do engajamento: recon + web + exploit
   rodando ao mesmo tempo (o padrão do Pentest-Swarm-AI).
2. `multi_host_scan` — roda UMA tool determinística sobre N hosts em paralelo
   (reusa `src.parallel.scan_hosts_parallel`). Ex.: nmap_scan em 10 hosts de vez.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

from src.parallel import scan_hosts_parallel


def parallel_delegate_tool(args: dict[str, Any], ctx: dict[str, Any]) -> str:
    """Dispara vários sub-agentes (personas) em paralelo e consolida os resumos.

    `tasks` é uma lista de {"persona" (recon/web/exploit/report) OU "tools",
    "objective", "max_steps" (opcional)}. As subtarefas rodam em threads e o
    retorno consolida os resumos na ordem informada.
    """
    from src.subagent import PERSONAS, run_subagent  # lazy (evita ciclo)

    tasks = args.get("tasks") or []
    if isinstance(tasks, dict):
        tasks = [tasks]
    if not tasks:
        return "ERRO: informe 'tasks' (lista de {'persona'|'tools', 'objective'})."

    specs: list[tuple[str, str, list[str], int, str | None]] = []
    for t in tasks:
        objective = str(t.get("objective") or "").strip()
        persona = str(t.get("persona") or "").strip()
        tools = t.get("tools") or []
        max_steps = int(t.get("max_steps") or 10)
        if not objective:
            return "ERRO: cada task precisa de 'objective'."
        if persona:
            if persona not in PERSONAS:
                return f"ERRO: persona '{persona}' desconhecida. Disponíveis: {', '.join(sorted(PERSONAS))}."
            spec_tools = list(PERSONAS[persona]["tools"])
            system_prompt = PERSONAS[persona]["prompt"].format(objective=objective)
            label = persona
        else:
            if not tools:
                return "ERRO: cada task precisa de 'persona' ou 'tools'."
            if isinstance(tools, str):
                spec_tools = [x.strip() for x in tools.split(",") if x.strip()]
            else:
                spec_tools = [str(x) for x in tools]
            system_prompt = None
            label = "custom"
        specs.append((label, objective, spec_tools, max_steps, system_prompt))

    def _run(spec: tuple[str, str, list[str], int, str | None]) -> tuple[str, str, Any]:
        _, objective, tools, max_steps, sp = spec
        return run_subagent(
            ctx["llm"], ctx["registry"], ctx["gate"], objective, tools,
            max_steps=max_steps, system_prompt=sp,
        )

    with ThreadPoolExecutor(max_workers=len(specs)) as ex:
        results = list(ex.map(_run, specs))

    out: list[str] = []
    for spec, (final, status, _) in zip(specs, results):
        out.append(f"### [{spec[0]}] {spec[1]}\n(status={status}) {final}")
    return "\n\n".join(out)


def multi_host_scan_tool(args: dict[str, Any], ctx: dict[str, Any]) -> str:
    """Roda UMA tool determinística sobre N hosts em paralelo (threads).

    `hosts` é uma lista (ou string separada por vírgula) e `tool` é o nome de
    uma ferramenta com `target_arg` (nmap_scan, masscan_scan, whatweb_scan...).
    """
    hosts = args.get("hosts") or []
    tool_name = str(args.get("tool") or "").strip()
    if isinstance(hosts, str):
        hosts = [h.strip() for h in hosts.split(",") if h.strip()]
    hosts = [str(h) for h in hosts]
    if not hosts or not tool_name:
        return "ERRO: informe 'hosts' (lista) e 'tool' (nome da ferramenta)."

    registry = ctx["registry"]
    tool = registry.get(tool_name)
    if tool is None:
        return f"ERRO: ferramenta '{tool_name}' não existe no registry."
    target_arg = tool.target_arg or "target"

    def _call(host: str) -> str:
        return tool.func({target_arg: host})

    results = scan_hosts_parallel(hosts, _call, gate=ctx.get("gate"))
    out: list[str] = [f"### {h}\n{r}" for h, r in results.items()]
    return "\n\n".join(out)
