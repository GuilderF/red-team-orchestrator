"""Attack graph leve + path scoring.

attack_paths: dado um tipo de achado/primitiva (sqli, ssrf, upload, rce, lfi,
credential), sugere as CADEIAS de ataque prováveis (ex.: SQLi→RCE→LPE), ordenadas
por score (probabilidade × impacto). Ajuda o agente a PRIORIZAR o próximo passo
em vez de tentar aleatoriamente.

Primitivas (NeuroSploit): exec, read, write, request-forgery, identity, secret.
"""

from __future__ import annotations

from typing import Any

from src.findings import get_store
from src.mitre import (
    ATLAS_FINDING_TO_TECHNIQUES,
    FINDING_TO_TECHNIQUES,
    TACTICS,
    atlas_technique,
    map_finding,
    map_finding_atlas,
    technique,
)
from src.tools.registry import Tool, ToolRegistry

# Cadeias prováveis por tipo de achado/primitiva, com score (probabilidade × impacto).
ATTACK_GRAPH: dict[str, list[dict[str, Any]]] = {
    "sqli": [
        {"path": "SQLi → credenciais do banco → RCE (xp_cmdshell/UDF)", "score": 0.8,
         "primitives": ["read", "secret", "exec"]},
        {"path": "SQLi → dump de tabelas → credential_attack (senhas reutilizadas)", "score": 0.7,
         "primitives": ["read", "secret"]},
        {"path": "SQLi → file read (LOAD_FILE) → LFI → RCE", "score": 0.5,
         "primitives": ["read"]},
    ],
    "ssrf": [
        {"path": "SSRF → metadata cloud (169.254.169.254) → credenciais → takeover", "score": 0.8,
         "primitives": ["request-forgery", "secret"]},
        {"path": "SSRF → serviços internos (redis/docker) → RCE", "score": 0.6,
         "primitives": ["request-forgery", "exec"]},
    ],
    "upload": [
        {"path": "Upload → webshell → RCE", "score": 0.9,
         "primitives": ["write", "exec"]},
        {"path": "Upload → LFI (inclusão) → RCE", "score": 0.6,
         "primitives": ["write", "read"]},
    ],
    "rce": [
        {"path": "RCE → privesc_enum → LPE (sudo/capabilities/docker)", "score": 0.8,
         "primitives": ["exec", "identity"]},
        {"path": "RCE → credenciais locais → lateral (smb_enum/netexec_scan/impacket_exec)", "score": 0.7,
         "primitives": ["exec", "secret"]},
    ],
    "lfi": [
        {"path": "LFI → /proc/self/environ ou log poisoning → RCE", "score": 0.7,
         "primitives": ["read", "exec"]},
    ],
    "credential": [
        {"path": "Credencial → credential_attack → acesso (ssh/smb/winrm)", "score": 0.9,
         "primitives": ["secret", "identity"]},
    ],
}


def attack_paths_tool(args: dict[str, Any]) -> str:
    finding = str(args.get("finding_type") or args.get("primitive") or "").strip().lower()
    if not finding:
        return "ERRO: informe 'finding_type' (ex.: sqli, ssrf, upload, rce, lfi, credential)."
    paths = ATTACK_GRAPH.get(finding)
    if not paths:
        return f"Sem cadeias conhecidas para '{finding}'. Tipos: {', '.join(sorted(ATTACK_GRAPH))}."
    lines = [f"Cadeias de ataque prováveis a partir de '{finding}' (por score):"]
    for p in sorted(paths, key=lambda x: -x["score"]):
        lines.append(f"  [{p['score']:.1f}] {p['path']} — primitivas: {', '.join(p['primitives'])}")
    lines.append("Priorize a cadeia de MAIOR score; confirme cada primitiva antes de avançar.")
    return "\n".join(lines)


def attack_map_tool(args: dict[str, Any]) -> str:
    """Mapeia um achado/técnica para MITRE ATT&CK ou ATLAS (T/AML.T-código + tática)."""
    framework = str(args.get("framework") or "attck").strip().lower()
    finding_type = str(args.get("finding_type") or "").strip().lower()
    tid = str(args.get("technique") or "").strip().upper()
    if finding_type:
        if framework == "atlas":
            m = map_finding_atlas(finding_type)
            if not m:
                return f"Sem mapeamento ATLAS para '{finding_type}'. Tipos: {', '.join(sorted(ATLAS_FINDING_TO_TECHNIQUES))}."
        else:
            m = map_finding(finding_type)
            if not m:
                return f"Sem mapeamento MITRE para '{finding_type}'. Tipos: {', '.join(sorted(FINDING_TO_TECHNIQUES))}."
        label = "ATLAS" if framework == "atlas" else "ATT&CK"
        lines = [f"MITRE {label} para '{finding_type}':"]
        for t in m:
            lines.append(f"  {t['id']} — {t['name']} [{t['tactic']}]")
        return "\n".join(lines)
    if tid:
        t = atlas_technique(tid) if tid.startswith("AML.T") else technique(tid)
        if not t:
            return f"Técnica '{tid}' desconhecida no catálogo local."
        return f"{t['id']} — {t['name']} [{t['tactic']}]"
    return "ERRO: informe 'finding_type' (ex.: sqli, brute_force, jailbreak) ou 'technique' (ex.: T1190, AML.T0054)."


def record_technique_tool(args: dict[str, Any]) -> str:
    """Registra uma técnica MITRE aplicada, para montar a cobertura do kill chain."""
    tid = str(args.get("technique") or "").strip().upper()
    note = str(args.get("note") or "").strip() or None
    if not tid:
        return "ERRO: informe 'technique' (T-código ATT&CK ou AML.T-código ATLAS)."
    t = atlas_technique(tid) if tid.startswith("AML.T") else technique(tid)
    if not t:
        return f"Técnica '{tid}' desconhecida no catálogo local."
    get_store().record_technique(tid, t["tactic"], note)
    return f"Técnica registrada na cobertura: {tid} — {t['name']} [{t['tactic']}]."


def coverage_report_tool(args: dict[str, Any]) -> str:
    """Relatório de cobertura: matriz tática → técnicas aplicadas."""
    techs = get_store().list_techniques()
    if not techs:
        return "(nenhuma técnica registrada — use record_technique a cada ação ofensiva)"
    order = list(TACTICS.values())
    matrix: dict[str, set] = {}
    for t in techs:
        matrix.setdefault(t["tactic"] or "?", set()).add(t["technique"])
    lines = ["COBERTURA MITRE (kill chain) — técnicas aplicadas:"]
    for tactic in order:
        if tactic in matrix:
            lines.append(f"  [{tactic}] " + ", ".join(sorted(matrix[tactic])))
    for tactic in sorted(set(matrix) - set(order)):
        lines.append(f"  [{tactic}] " + ", ".join(sorted(matrix[tactic])))
    return "\n".join(lines)


def build_attack_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="attack_map",
            description=(
                "Mapeia um achado/técnica para o MITRE ATT&CK ou ATLAS. 'finding_type' "
                "(sqli, xss, ssrf, upload, rce, brute_force, credential, privesc, lateral, "
                "jailbreak, prompt_injection, data_leakage...) devolve as técnicas + tática; "
                "ou 'technique' (T1190, AML.T0054) descreve. 'framework'='atlas' usa o ATLAS "
                "(ataques a IA/LLM); omita para ATT&CK. Use para rotular o relatório no padrão "
                "MITRE."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "finding_type": {"type": "string", "description": "Tipo do achado (sqli, brute_force, jailbreak...)."},
                    "technique": {"type": "string", "description": "T/AML.T-código (ex.: T1190, AML.T0054) para descrever."},
                    "framework": {"type": "string", "description": "'attck' (default) ou 'atlas'."},
                },
                "required": [],
            },
            target_arg=None,
            func=attack_map_tool,
        )
    )
    registry.register(
        Tool(
            name="record_technique",
            description=(
                "Registra uma técnica MITRE APLICADA (para montar a cobertura do kill chain). "
                "'technique' = T-código ATT&CK ou AML.T-código ATLAS; 'note' opcional. Chame a "
                "cada ação ofensiva relevante (recon, exploração, privesc, lateral...). A tática "
                "é derivada automaticamente."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "technique": {"type": "string", "description": "T-código (T1190) ou AML.T-código (AML.T0054)."},
                    "note": {"type": "string", "description": "Nota curta (opcional)."},
                },
                "required": ["technique"],
            },
            target_arg=None,
            func=record_technique_tool,
        )
    )
    registry.register(
        Tool(
            name="coverage_report",
            description=(
                "Relatório de COBERTURA MITRE: matriz tática → técnicas aplicadas durante o "
                "engajamento. Use perto do DONE para mostrar o kill chain coberto (recon → "
                "acesso inicial → ... → impacto) e o que ficou de fora."
            ),
            parameters={"type": "object", "properties": {}, "required": []},
            target_arg=None,
            func=coverage_report_tool,
        )
    )
    registry.register(
        Tool(
            name="attack_paths",
            description=(
                "Sugere as cadeias de ataque prováveis (com score) a partir de um tipo "
                "de achado/primitiva (sqli, ssrf, upload, rce, lfi, credential). Use após "
                "confirmar um achado para PRIORIZAR o próximo passo (ex.: SQLi → RCE → LPE) "
                "em vez de tentar aleatoriamente."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "finding_type": {"type": "string", "description": "Tipo do achado/primitiva (sqli, ssrf, upload, rce, lfi, credential)."},
                },
                "required": ["finding_type"],
            },
            target_arg=None,
            func=attack_paths_tool,
        )
    )
