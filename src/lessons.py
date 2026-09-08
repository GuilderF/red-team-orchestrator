"""Memória cross-missão: lições aprendidas reutilizáveis entre engajamentos.

`capture_lessons_from_findings` grava uma lição por finding CONFIRMADO (o que
funcionou). As tools `lessons_search`/`record_lesson` deixam o agente consultar
e gravar lições no início/fim de missões parecidas — reaproveitando o que já
funcionou em engajamentos anteriores.
"""

from __future__ import annotations

from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry


def capture_lessons_from_findings(findings: list[dict]) -> int:
    """Grava uma lição por finding confirmado (o que funcionou), p/ reuso."""
    store = get_store()
    n = 0
    for f in findings:
        if f.get("status") != "confirmed":
            continue
        host_type = str(f.get("service") or f.get("finding_type")
                        or f.get("host") or "").strip()
        if not host_type:
            continue
        store.record_lesson(
            host_type=host_type,
            technique=f.get("technique"),
            cve=f.get("cve"),
            outcome="confirmed",
            note=str(f.get("title") or "").strip() or None,
        )
        n += 1
    return n


def record_lesson_tool(args: dict[str, Any]) -> str:
    """Grava uma lição manualmente (host_type + opcionais)."""
    host_type = str(args.get("host_type") or "").strip()
    if not host_type:
        return "ERRO: informe 'host_type' (tipo de host/serviço, ex.: nginx)."
    get_store().record_lesson(
        host_type=host_type,
        technique=args.get("technique"),
        cve=args.get("cve"),
        outcome=str(args.get("outcome") or "").strip() or None,
        note=str(args.get("note") or "").strip() or None,
    )
    return f"Lição registrada para '{host_type}'."


def lessons_search_tool(args: dict[str, Any]) -> str:
    """Consulta lições aprendidas por host_type/technique/cve."""
    host_type = str(args.get("host_type") or "").strip() or None
    technique = str(args.get("technique") or "").strip() or None
    cve = str(args.get("cve") or "").strip() or None
    rows = get_store().query_lessons(host_type=host_type, technique=technique, cve=cve)
    if not rows:
        return "(nenhuma lição registrada para os filtros informados)"
    lines = [f"{len(rows)} lição(ões) encontrada(s):"]
    for r in rows:
        meta = [x for x in (r["technique"], r["cve"], r["outcome"]) if x]
        suffix = f" [{' | '.join(meta)}]" if meta else ""
        lines.append(f"- {r['host_type']}{suffix}: {r['note'] or ''}")
    return "\n".join(lines)


def build_lessons_tools(registry: ToolRegistry) -> None:
    registry.register(Tool(
        name="lessons_search",
        description=(
            "Consulta as LIÇÕES APRENDIDAS de missões anteriores (memória cross-missão). "
            "Filtre por 'host_type' (ex.: nginx), 'technique' (MITRE) e/ou 'cve'. Use no "
            "INÍCIO de uma missão parecida para reaproveitar o que já funcionou."
        ),
        parameters={
            "type": "object",
            "properties": {
                "host_type": {"type": "string"},
                "technique": {"type": "string"},
                "cve": {"type": "string"},
            },
        },
        target_arg=None,
        func=lessons_search_tool,
    ))
    registry.register(Tool(
        name="record_lesson",
        description=(
            "Grava uma LIÇÃO APRENDIDA (o que funcionou/falhou) para reuso em missões "
            "futuras. 'host_type' obrigatório (tipo de host/serviço); 'technique' (MITRE), "
            "'cve', 'outcome' e 'note' opcionais."
        ),
        parameters={
            "type": "object",
            "properties": {
                "host_type": {"type": "string"},
                "technique": {"type": "string"},
                "cve": {"type": "string"},
                "outcome": {"type": "string"},
                "note": {"type": "string"},
            },
            "required": ["host_type"],
        },
        target_arg=None,
        func=record_lesson_tool,
    ))
