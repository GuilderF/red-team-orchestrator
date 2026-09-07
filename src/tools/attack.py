"""Attack graph leve + path scoring.

attack_paths: dado um tipo de achado/primitiva (sqli, ssrf, upload, rce, lfi,
credential), sugere as CADEIAS de ataque prováveis (ex.: SQLi→RCE→LPE), ordenadas
por score (probabilidade × impacto). Ajuda o agente a PRIORIZAR o próximo passo
em vez de tentar aleatoriamente.

Primitivas (NeuroSploit): exec, read, write, request-forgery, identity, secret.
"""

from __future__ import annotations

from typing import Any

from src.mitre import FINDING_TO_TECHNIQUES, map_finding, technique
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
    """Mapeia um achado/técnica para o MITRE ATT&CK (T-código + tática)."""
    finding_type = str(args.get("finding_type") or "").strip().lower()
    tid = str(args.get("technique") or "").strip().upper()
    if finding_type:
        m = map_finding(finding_type)
        if not m:
            return f"Sem mapeamento MITRE para '{finding_type}'. Tipos: {', '.join(sorted(FINDING_TO_TECHNIQUES))}."
        lines = [f"MITRE ATT&CK para '{finding_type}':"]
        for t in m:
            lines.append(f"  {t['id']} — {t['name']} [{t['tactic']} ({t['tactic_id']})]")
        return "\n".join(lines)
    if tid:
        t = technique(tid)
        if not t:
            return f"Técnica '{tid}' desconhecida no catálogo local (curated)."
        return f"{t['id']} — {t['name']} [{t['tactic']} ({t['tactic_id']})]"
    return "ERRO: informe 'finding_type' (ex.: sqli, brute_force, credential) ou 'technique' (ex.: T1190)."


def build_attack_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="attack_map",
            description=(
                "Mapeia um achado/técnica para o MITRE ATT&CK: 'finding_type' (sqli, "
                "xss, ssrf, upload, rce, lfi, brute_force, credential, privesc, lateral, "
                "exfiltration, impact...) devolve as T-códigos + tática correspondentes; "
                "ou 'technique' (ex.: T1190) descreve uma técnica. Use para rotular o "
                "relatório final no padrão MITRE e rastrear a cobertura do kill chain."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "finding_type": {"type": "string", "description": "Tipo do achado (sqli, brute_force, credential, rce...)."},
                    "technique": {"type": "string", "description": "T-código MITRE (ex.: T1190) para descrever."},
                },
                "required": [],
            },
            target_arg=None,
            func=attack_map_tool,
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
