"""Sub-agentes: decompor uma missão em subtarefas auto-contidas com toolset restrito.

Um sub-agente é um `Orchestrator` (o mesmo loop ReAct) com um registry REDUZIDO
(só as tools relevantes à subtarefa) e um prompt focado. Isso reduz o contexto,
o loop e o custo — e permite que o orquestrador principal delegue trabalho
independente (recon de um host, análise de um CVE, escrita de um relatório) a
agentes especialistas.
"""

from __future__ import annotations

from typing import Any

from src.tools.registry import Tool, ToolRegistry

_DEFAULT_SYSTEM = (
    "Você é um sub-agente ESPECIALISTA de um orquestrador de red team. "
    "Execute SOMENTE a subtarefa abaixo, usando apenas as ferramentas disponíveis. "
    "Não saia do escopo da subtarefa e não delegue nada. Ao concluir, responda um "
    "RESUMO curto e objetivo: o que fez + o resultado concreto (veredito, achado, "
    "dados). Não re-planeje nem divague.\n\n"
    "SUBTAREFA:\n{objective}"
)


def run_subagent(
    llm: Any,
    registry: ToolRegistry,
    gate: Any,
    objective: str,
    tools: list[str],
    max_steps: int = 12,
    system_prompt: str | None = None,
) -> tuple[str, str, Any]:
    """Roda um sub-agente (mini Orchestrator) com toolset restrito.

    Devolve (resumo_final, status, sub_orchestrator). O sub-agente compartilha o
    MESMO llm e gate do orquestrador pai; o contexto/histórico é próprio.
    """
    from src.orchestrator import Orchestrator  # import tardio p/ evitar ciclo

    sub_reg = registry.subset(tools)
    if not sub_reg.names():
        return "ERRO: nenhuma das ferramentas informadas existe no registry.", "error", None
    prompt = system_prompt or _DEFAULT_SYSTEM.format(objective=objective)
    sub = Orchestrator(
        llm=llm,
        registry=sub_reg,
        system_prompt=prompt,
        max_steps=max_steps,
        max_history_messages=24,
        max_context_tokens=6000,
        max_tokens=1024,
    )
    result = sub.run(objective, gate)
    final = (result.get("final") or "").strip()
    status = result.get("status", "?")
    if not final:
        final = "(sub-agente não produziu resposta final)"
    return final, status, sub


def delegate_agent_tool(args: dict[str, Any], ctx: dict[str, Any]) -> str:
    """Tool do orquestrador: delega uma subtarefa auto-contida a um sub-agente."""
    objective = str(args.get("objective") or "").strip()
    tools = args.get("tools") or []
    max_steps = int(args.get("max_steps") or 10)
    if not objective:
        return "ERRO: informe 'objective' (a subtarefa auto-contida)."
    if not tools:
        return "ERRO: informe 'tools' (lista de nomes de ferramentas que o sub-agente pode usar)."
    if isinstance(tools, str):
        tools = [t.strip() for t in tools.split(",") if t.strip()]

    final, status, _ = run_subagent(
        ctx["llm"], ctx["registry"], ctx["gate"], objective, list(tools), max_steps=max_steps
    )
    return f"Sub-agente concluído (status={status}):\n{final}"


def develop_exploit_tool(args: dict[str, Any], ctx: dict[str, Any]) -> str:
    """Tool do orquestrador: itera um PoC até funcionar (testa -> corrige -> re-testa)."""
    exploit = str(args.get("exploit") or "").strip()
    target = str(args.get("target") or "127.0.0.1").strip()
    port = str(args.get("port") or "").strip()
    max_iter = int(args.get("max_iterations") or 5)
    if not exploit:
        return "ERRO: informe 'exploit' (caminho do PoC)."

    objective = (
        f"Faça o PoC em '{exploit}' FUNCIONAR contra {target}{':' + port if port else ''}. "
        f"Itere até exploit_test devolver SUCESSO (exit 0), no máximo {max_iter} rodadas:\n"
        "1. Rode exploit_test(exploit, target) e veja o erro (exit code + traceback).\n"
        "2. Leia o PoC (run_command 'cat <arquivo>') e identifique o bug do erro.\n"
        "3. Corrija o PoC com write_file (reescreva o arquivo inteiro corrigido).\n"
        "4. Rode exploit_test de novo.\n"
        "NÃO desista no primeiro erro — depure o traceback/mensagem e itere. "
        "Ao obter SUCESSO, responda um resumo do que estava errado e como corrigiu."
    )
    final, status, _ = run_subagent(
        ctx.get("coder_llm") or ctx["llm"],
        ctx["registry"], ctx["gate"], objective,
        ["exploit_test", "write_file", "run_command"],
        max_steps=max_iter * 6,
        system_prompt=(
            "Você é um sub-agente de DESENVOLVIMENTO DE EXPLOIT. Seu único objetivo é "
            "fazer o PoC funcionar por iteração: teste, leia o erro, corrija, re-teste. "
            "Depure de verdade — NÃO desista no primeiro erro. Responda o resumo final.\n\n"
            "TAREFA:\n{objective}"
        ),
    )
    return f"develop_exploit (status={status}):\n{final}"


def self_correct_tool(args: dict[str, Any], ctx: dict[str, Any]) -> str:
    """Tool do orquestrador: diagnostica + corrige uma tentativa que falhou (auto-correção).

    Delega a um sub-agente (coder) que diagnostica o erro, propõe uma correção e
    re-executa até o objetivo ser atingido (bounded). Generaliza o loop do
    develop_exploit para QUALQUER comando/tool que falhou.
    """
    attempt = str(args.get("attempt") or "").strip()
    error = str(args.get("error") or "").strip()
    goal = str(args.get("goal") or "").strip()
    max_iter = int(args.get("max_iterations") or 3)
    if not attempt or not goal:
        return "ERRO: informe 'attempt' (o que foi tentado), 'error' (a saída de erro) e 'goal' (o que deveria acontecer)."

    objective = (
        f"A tentativa abaixo FALHOU. Diagnostique a causa e CORRIJA até o objetivo ser "
        f"atingido (máximo {max_iter} rodadas):\n\n"
        f"OBJETIVO: {goal}\n"
        f"TENTATIVA (comando/tool usada): {attempt}\n"
        f"ERRO (saída): {error}\n\n"
        "1. Diagnostique a CAUSA RAIZ do erro (leia a mensagem, não chute).\n"
        "2. Proponha uma correção concreta (novo comando, aspas, flag, sintaxe).\n"
        "3. Execute a correção via run_command e confira o resultado.\n"
        "4. Se ainda falhar, repita com OUTRA correção (não repita o mesmo erro).\n"
        "Responda o resumo: o que estava errado + o que funcionou (ou o que faltou)."
    )
    final, status, _ = run_subagent(
        ctx.get("coder_llm") or ctx["llm"],
        ctx["registry"], ctx["gate"], objective,
        ["run_command", "write_file"],
        max_steps=max_iter * 6,
        system_prompt=(
            "Você é um sub-agente de AUTO-CORREÇÃO. Seu único objetivo é diagnosticar o "
            "erro de uma tentativa falha e corrigi-la por iteração: diagnostique, corrija, "
            "re-execute, repita. NÃO desista no primeiro erro. Responda o resumo final.\n\n"
            "TAREFA:\n{objective}"
        ),
    )
    return f"self_correct (status={status}):\n{final}"


def build_agent_tools(registry: ToolRegistry, llm: Any, gate: Any, coder_llm: Any | None = None) -> None:
    """Registra delegate_agent + develop_exploit, com acesso ao llm/gate do pai.

    `coder_llm` (opcional) é um modelo CODER dedicado — o develop_exploit usa ele
    para escrever/depurar código (melhor que o modelo de chat principal).
    """
    ctx = {"llm": llm, "gate": gate, "registry": registry, "coder_llm": coder_llm or llm}
    registry.register(
        Tool(
            name="delegate_agent",
            description=(
                "Delega uma SUBTAREFA auto-contida a um sub-agente especialista "
                "(mesmo modelo, toolset restrito e contexto próprio), que devolve um "
                "resumo. Use para trabalho INDEPENDENTE que não precisa do contexto "
                "completo da missão (ex.: 'recon completo do host X' com tools "
                "['nmap_scan','version_cve_scan'], 'resuma as CVEs do produto Y' com "
                "['cve_lookup','nvd_search']). 'tools' = lista dos nomes das ferramentas "
                "que o sub-agente pode usar; 'max_steps' limita o loop (default 10). "
                "Reduz loop/contexto/custo vs. fazer tudo no loop principal."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "objective": {"type": "string", "description": "Subtarefa auto-contida e específica."},
                    "tools": {"type": "array", "items": {"type": "string"},
                              "description": "Nomes das ferramentas permitidas ao sub-agente."},
                    "max_steps": {"type": "integer", "description": "Máx. de passos do sub-agente (default 10)."},
                },
                "required": ["objective", "tools"],
            },
            target_arg=None,
            func=lambda a: delegate_agent_tool(a, ctx),
        )
    )
    registry.register(
        Tool(
            name="develop_exploit",
            description=(
                "Desenvolve/itera um PoC ou exploit até ele FUNCIONAR contra um alvo, "
                "via um sub-agente que repete testar -> ler erro -> corrigir -> re-testar "
                "(bounded). Use quando o PoC falha e você quer DEPURAR em vez de desistir. "
                "'exploit' = caminho do PoC (em ~/.redteam/exploits/ ou ~/ultron-lab/); "
                "'max_iterations' = rodadas de correção (default 5). NÃO abandone um PoC "
                "que falhou sem antes tentar develop_exploit."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "exploit": {"type": "string", "description": "Caminho do PoC/exploit a iterar."},
                    "target": {"type": "string", "description": "Alvo (default 127.0.0.1)."},
                    "port": {"type": "string", "description": "Porta (opcional)."},
                    "max_iterations": {"type": "integer", "description": "Máx. rodadas de correção (default 5)."},
                },
                "required": ["exploit"],
            },
            target_arg="target",
            func=lambda a: develop_exploit_tool(a, ctx),
        )
    )
    registry.register(
        Tool(
            name="self_correct",
            description=(
                "Diagnostica e CORRIGE uma tentativa que falhou, via um sub-agente que "
                "repete diagnosticar -> corrigir -> re-executar (bounded). Use quando um "
                "comando/tool retornou ERRO e você quer consertar em vez de desistir. "
                "'attempt' = o que foi tentado (comando/tool), 'error' = a saída de erro, "
                "'goal' = o que deveria acontecer. 'max_iterations' = rodadas (default 3)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "attempt": {"type": "string", "description": "O comando/tool que falhou."},
                    "error": {"type": "string", "description": "A saída de erro (stderr/traceback)."},
                    "goal": {"type": "string", "description": "O que deveria ter acontecido."},
                    "max_iterations": {"type": "integer", "description": "Máx. rodadas (default 3)."},
                },
                "required": ["attempt", "error", "goal"],
            },
            target_arg=None,
            func=lambda a: self_correct_tool(a, ctx),
        )
    )
