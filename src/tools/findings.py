"""Tools de registro e relatório de achados (findings store).

record_finding:  o agente registra um achado estruturado manualmente.
report_findings: gera o relatório final a partir da base (não da memória).
"""

from __future__ import annotations

from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry


def record_finding_tool(args: dict[str, Any]) -> str:
    host = str(args.get("host", "")).strip()
    title = str(args.get("title", "")).strip()
    if not host or not title:
        return "ERRO: informe 'host' e 'title'."

    def _s(k):
        v = args.get(k)
        return str(v).strip() if v not in (None, "") else None

    fid = get_store().add_finding(
        host,
        title,
        finding_type=_s("finding_type"),
        port=_s("port"),
        service=_s("service"),
        version=_s("version"),
        severity=_s("severity"),
        cve=_s("cve"),
        details=_s("details"),
        source="record_finding",
        status="unverified",
    )
    if fid is None:
        return f"Achado duplicado ignorado: '{title}' em {host}."
    return f"Achado registrado (#{fid}): '{title}' em {host}. Total: {get_store().count()}."


def report_findings_tool(args: dict[str, Any]) -> str:
    host = str(args.get("host", "")).strip() or None
    return get_store().report(host)


def list_findings_tool(args: dict[str, Any]) -> str:
    """Visão compacta (1 linha por achado) — 'o que já sei sobre este host'."""
    host = str(args.get("host", "")).strip() or None
    fs = get_store().list_findings(host)
    if not fs:
        return "(nenhum achado)" + (f" para {host}" if host else "")
    scope = f" para {host}" if host else ""
    lines = [f"{len(fs)} achado(s){scope}:"]
    for f in fs:
        sev = f" [{f['severity']}]" if f.get("severity") else ""
        hdr = f"[{f['host']}] " if not host else ""
        lines.append(f"  {hdr}{sev} {f['title']}")
    return "\n".join(lines)


def progress_tool(args: dict[str, Any]) -> str:
    store = get_store()
    targets = store.targets()
    if not targets:
        return "Nenhum alvo registrado para este objetivo (não usei lista fixa)."
    pending = store.pending_targets()
    done = len(targets) - len(pending)
    lines = [f"Progresso: {done}/{len(targets)} alvo(s) escaneado(s)."]
    if pending:
        lines.append("Pendentes: " + ", ".join(pending))
    return "\n".join(lines)


def build_findings_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="record_finding",
            description=(
                "Registra um achado ESTRUTURADO na base de achados (a fonte de "
                "verdade do relatório final). Use para achados que as tools NÃO "
                "gravam automaticamente (ex.: CVEs do nuclei, misconfiguração "
                "manual). As scans de nmap/tls/cert/headers já gravam sozinhas. "
                "Campos: host e title (obrigatórios); opcionais finding_type, port, "
                "service, version, severity (critical/high/medium/low/info), cve, "
                "details. Achados duplicados são ignorados."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Host/IP do achado (obrigatório)."},
                    "title": {"type": "string", "description": "Título curto do achado (obrigatório)."},
                    "finding_type": {"type": "string", "description": "Tipo (ex.: cve, misconfig, open_port). Opcional."},
                    "port": {"type": "string", "description": "Porta (ex.: '443'). Opcional."},
                    "service": {"type": "string", "description": "Serviço (ex.: 'nginx'). Opcional."},
                    "version": {"type": "string", "description": "Versão detectada. Opcional."},
                    "severity": {"type": "string", "description": "critical/high/medium/low/info. Opcional."},
                    "cve": {"type": "string", "description": "CVE-ID (ex.: 'CVE-2024-3400'). Opcional."},
                    "details": {"type": "string", "description": "Detalhes/evidência. Opcional."},
                },
                "required": ["host", "title"],
            },
            target_arg=None,
            func=record_finding_tool,
        )
    )
    registry.register(
        Tool(
            name="report_findings",
            description=(
                "Gera o relatório final A PARTIR da base de achados (não da sua "
                "memória), agrupado por host e ordenado por severidade. Use ao "
                "concluir o objetivo para reportar os fatos registrados."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Filtra por host. Opcional (omitir = todos)."},
                },
                "required": [],
            },
            target_arg=None,
            func=report_findings_tool,
        )
    )
    registry.register(
        Tool(
            name="progress",
            description=(
                "Mostra o progresso do objetivo: quantos alvos da lista fixa já "
                "foram escaneados (têm achado) e quais estão pendentes. Use para "
                "não repetir host e saber o que falta antes de concluir."
            ),
            parameters={"type": "object", "properties": {}, "required": []},
            target_arg=None,
            func=progress_tool,
        )
    )
    registry.register(
        Tool(
            name="list_findings",
            description=(
                "Consulta RÁPIDA dos achados já registrados na base (1 linha por "
                "achado, sem o relatório completo). Use 'host' para filtrar um "
                "host específico, ou omita para listar todos. Serve para saber "
                "'o que já sei sobre este host' antes de decidir o próximo passo."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Filtra por host. Opcional (omitir = todos)."},
                },
                "required": [],
            },
            target_arg=None,
            func=list_findings_tool,
        )
    )
