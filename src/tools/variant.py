"""Variant analysis (técnica do Big Sleep/Project Zero): achar VARIANTES de um bug conhecido.

Dado um CVE (que descreve o padrão do bug), o agente extrai a ASSINATURA do bug e
procura o mesmo padrão vulnerável em outro código/alvo (copiar/colar, versão
diferente, biblioteca compartilhada). Foi assim que o Big Sleep achou o 0-day do
SQLite (variante de um bug conhecido).
"""

from __future__ import annotations

from typing import Any

from src.cve_db import query_cve
from src.tools.registry import Tool, ToolRegistry


def variant_analyze_tool(args: dict[str, Any]) -> str:
    """Reúne a assinatura de um CVE e orienta a busca de variantes num alvo."""
    cve = str(args.get("cve") or "").strip()
    target = str(args.get("target") or "").strip()
    if not cve:
        return "ERRO: informe 'cve' (ex.: 'CVE-2024-3400')."

    c = query_cve(cve)
    if c:
        desc = c.get("description") or ""
        sev = c.get("severity") or "-"
        cvss = c.get("cvss")
        cve_block = f"{c['cve_id']} [{sev}" + (f", {cvss}" if cvss is not None else "") + f"]\n  {desc[:800]}"
    else:
        cve_block = f"{cve} (não na base local — use nvd_search para os detalhes)."

    lines = [
        "VARIANT ANALYSIS — encontre VARIANTES deste bug em outro código/alvo.",
        "",
        f"BUG DE REFERÊNCIA:\n{cve_block}",
        "",
        f"ALVO DA BUSCA: {target or '(informe o binário/código do lab — chame lab_status/bin_info antes)'}",
        "",
        "MÉTODO (o modelo deve executar):",
        "1. Extraia a ASSINATURA do bug a partir da descrição (ex.: 'overflow por falta de",
        "   checagem de tamanho em X', 'strcpy/gets em input não validado', 'índice negativo').",
        "2. Procure o MESMO padrão no alvo: ghidra_decompile/find_dangerous_calls/search_strings/",
        "   disassemble para localizar a função/linha equivalente.",
        "3. Se achar candidato, confirme a variante (mesmo sink + mesma fonte não validada).",
        "4. Registre com record_finding (finding_type='variant') + fuzz/exploit_test se houver PoC.",
        "",
        "Dica: variantes aparecem em código que reusa o mesmo padrão vulnerável (copiar/colar,",
        "biblioteca compartilhada, versão diferente do mesmo produto).",
    ]
    return "\n".join(lines)


def build_variant_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="variant_analyze",
            description=(
                "Variant analysis (técnica do Big Sleep/Project Zero): dado um CVE, extrai "
                "a ASSINATURA do bug (o padrão vulnerável descrito) e orienta a busca de "
                "VARIANTES do mesmo bug em outro código/alvo do lab (mesmo sink + fonte não "
                "validada em versão diferente/código copiado). Use para achar bugs NOVOS que "
                "são variações de um já conhecido — o mesmo método que achou o 0-day do SQLite."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "cve": {"type": "string", "description": "CVE de referência (ex.: 'CVE-2024-3400')."},
                    "target": {"type": "string", "description": "Binário/código alvo da busca (lab)."},
                },
                "required": ["cve"],
            },
            target_arg=None,
            func=variant_analyze_tool,
        )
    )
