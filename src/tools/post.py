"""Ferramentas de pós-exploração: enumeração de vetores de privesc Linux.

Checks de ALTA sinalização (presente = vetor real de privesc, ausente = nada).
O `find -perm -4000` cru foi deixado de fora de propósito: todo sistema tem
SUID (passwd, sudo, mount...), então ele sempre daria falso-positivo. Para
enumeração profunda (linpeas), o agente usa run_command.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry

MAX_OUTPUT = 6000

# (título do achado, comando shell). Cada comando imprime algo SÓ se o vetor existe.
_PRIVESC_CHECKS: list[tuple[str, str]] = [
    ("/etc/passwd gravável", "test -w /etc/passwd 2>/dev/null && echo GRAVAVEL || true"),
    ("/etc/shadow gravável", "test -w /etc/shadow 2>/dev/null && echo GRAVAVEL || true"),
    ("sudo NOPASSWD", "sudo -n -l 2>/dev/null | grep -i nopasswd || true"),
    ("grupo docker", "id 2>/dev/null | grep -o docker || true"),
    ("capabilities", "getcap -r / 2>/dev/null | head -20 || true"),
    ("cron gravável", "find /etc/cron* -writable -type f 2>/dev/null | head -20 || true"),
]


def _run_check(cmd: str) -> str:
    try:
        proc = subprocess.run(["bash", "-c", cmd], capture_output=True,
                              encoding="utf-8", errors="replace", timeout=60)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""
    return (proc.stdout or "").strip()[:MAX_OUTPUT]


def privesc_enum_tool(args: dict[str, Any]) -> str:
    """Enumera vetores comuns de privesc Linux (local) e grava os achados na base."""
    store = get_store()
    host = str(args.get("host") or "localhost").strip()
    findings: list[str] = []
    recorded = 0
    for title, cmd in _PRIVESC_CHECKS:
        out = _run_check(cmd)
        if not out:
            continue
        first = out.splitlines()[0] if out else ""
        findings.append(f"  - {title}: {first}")
        fid = store.add_finding(
            host, f"Privesc: {title}", finding_type="privesc", severity="medium",
            details=out, source="privesc_enum",
        )
        if fid is not None:
            recorded += 1
    if not findings:
        return ("privesc_enum: nenhum vetor óbvio de privesc (sem passwd/shadow gravável, "
                "NOPASSWD, docker, capabilities ou cron gravável).")
    return (f"privesc_enum: {len(findings)} vetor(es) de privesc — {recorded} gravado(s) na base:\n"
            + "\n".join(findings))


def linpeas_run_tool(args: dict[str, Any]) -> str:
    """Roda linpeas (enumeração PROFUNDA de privesc) e grava o resumo na base."""
    host = str(args.get("host") or "localhost").strip()
    try:
        proc = subprocess.run(["linpeas", "-q"], capture_output=True,
                              encoding="utf-8", errors="replace", timeout=600)
    except FileNotFoundError:
        return "ERRO: linpeas não encontrado (instale antes de usar)."
    except subprocess.TimeoutExpired:
        return "ERRO: timeout (600s) executando linpeas."
    out = (proc.stdout or "") + (proc.stderr or "")
    outfile = Path.home() / ".redteam" / f"linpeas_{host}.txt"
    outfile.parent.mkdir(parents=True, exist_ok=True)
    outfile.write_text(out, encoding="utf-8")
    key: list[str] = []
    for ln in out.splitlines():
        if re.search(r"VULNERABLE|CVE-\d|PwnKit|DirtyCow|DirtyPipe|cap_|SUID|kernel exploit", ln, re.IGNORECASE):
            key.append(ln.strip()[:160])
    get_store().add_finding(
        host, "linpeas: enumeração profunda de privesc",
        finding_type="privesc", severity="high" if key else "info",
        details="\n".join(key[:30]) or "ver arquivo completo", source="linpeas",
    )
    lines = [f"linpeas ({host}): output completo em {outfile}."]
    lines += [f"  - {k}" for k in key[:20]]
    if not key:
        lines.append("  (nenhum vetor de alta sinalização óbvio)")
    return "\n".join(lines)


def build_post_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="privesc_enum",
            description=(
                "Enumera vetores COMUNS de escalonamento de privilégio em Linux (local): "
                "/etc/passwd e /etc/shadow graváveis, sudo NOPASSWD, grupo docker, "
                "capabilities e cron gravável. Cada vetor encontrado é gravado "
                "AUTOMATICAMENTE na base (severity medium). Para enumeração profunda "
                "(linpeas.sh), use run_command."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Identificador do host (padrão localhost)."},
                },
                "required": [],
            },
            target_arg=None,
            func=privesc_enum_tool,
        )
    )
    registry.register(
        Tool(
            name="linpeas_run",
            description=(
                "Enumeração PROFUNDA de escalonamento de privilégio Linux via linpeas "
                "(centenas de checks: exploits de kernel, SUID, capabilities, PATH, cron, "
                "containers, etc.). Salva o output completo em ~/.redteam/linpeas_<host>.txt "
                "e grava o resumo de alta sinalização na base. Use DEPOIS da privesc_enum "
                "(que é a versão rápida/direcionada). Roda LOCALMENTE (na máquina do agente)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Identificador do host (padrão localhost)."},
                },
                "required": [],
            },
            target_arg=None,
            func=linpeas_run_tool,
        )
    )
