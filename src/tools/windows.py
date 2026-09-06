"""Ferramentas Windows/AD: enumeração SMB, impacket e netexec (nxc).

Cobre o gap de pós-exploração/exploração Windows que o agente não tinha
(era focado em Linux/web). Cada tool grava os achados na base automaticamente.
"""

from __future__ import annotations

import re
import subprocess
from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry

# Scripts impacket suportados (allowlist p/ evitar execução arbitrária).
_IMPACKET_SCRIPTS = ("secretsdump", "psexec", "wmiexec", "smbclient", "GetNPUsers", "GetUserSPNs")
_NETEXEC_PROTOCOLS = ("smb", "winrm", "ssh", "mssql", "rdp", "ldap", "ftp")

_MAX_OUTPUT = 8000


def _run(cmd: list[str], timeout: int = 600) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
        return (proc.stdout or "") + (proc.stderr or "")
    except FileNotFoundError:
        return f"ERRO: comando não encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s) executando {cmd[0]}"


def _parse_smbmap_shares(out: str) -> list[dict]:
    """Extrai shares e permissões da saída do smbmap."""
    shares: list[dict] = []
    # linhas como: "  ADMIN$          NO ACCESS"  ou  "  public          READ, WRITE"
    re_share = re.compile(r"^\s+(\S+)\s+(\S.*)$")
    for ln in out.splitlines():
        m = re_share.match(ln)
        if m and m.group(1) not in ("Disk", "IPC$", "print$"):
            perm = m.group(2).strip()
            if "NO ACCESS" not in perm:
                shares.append({"name": m.group(1), "permission": perm})
    return shares


def _parse_enum4linux_users(out: str) -> list[str]:
    """Extrai nomes de usuário da saída do enum4linux -U."""
    users: list[str] = []
    # bloco "[+] Enumerating users using SID ..." seguido de linhas "user:[...] rid:[...]"
    for ln in out.splitlines():
        m = re.search(r"^\s*user:\[([^\]]+)\]", ln)
        if m:
            users.append(m.group(1))
    return users


def smb_enum_tool(args: dict[str, Any]) -> str:
    """Enumera SMB: shares (smbmap) + usuários (enum4linux)."""
    target = str(args.get("target") or "").strip()
    username = str(args.get("username") or "").strip()
    password = str(args.get("password") or "").strip()
    if not target:
        return "ERRO: informe 'target' (host/IP)."

    smbmap_cmd = ["smbmap", "-H", target]
    if username:
        smbmap_cmd += ["-u", username, "-p", password]
    smbmap_out = _run(smbmap_cmd, timeout=300)

    enum_out = _run(["enum4linux", "-U", target], timeout=900)

    if smbmap_out.startswith("ERRO:") and enum_out.startswith("ERRO:"):
        return f"ERRO: nem smbmap nem enum4linux disponíveis. {smbmap_out}"

    shares = _parse_smbmap_shares(smbmap_out)
    users = _parse_enum4linux_users(enum_out)

    store = get_store()
    recorded = 0
    for s in shares:
        writable = "WRITE" in s["permission"]
        fid = store.add_finding(
            target, f"Share SMB acessível: {s['name']}",
            finding_type="smb_share", service="smb",
            severity="high" if writable else "medium",
            details=f"permissão: {s['permission']}", source="smbmap",
        )
        if fid is not None:
            recorded += 1
    if users:
        fid = store.add_finding(
            target, f"{len(users)} usuário(s) SMB enumerados",
            finding_type="smb_users", service="smb", severity="info",
            details=", ".join(users[:20]), source="enum4linux",
        )
        if fid is not None:
            recorded += 1

    lines = [f"SMB enum em {target}: {len(shares)} share(s), {len(users)} usuário(s) — {recorded} gravado(s) na base."]
    for s in shares:
        lines.append(f"  - share {s['name']} ({s['permission']})")
    if users:
        lines.append(f"  - usuários: {', '.join(users[:20])}")
    return "\n".join(lines)


def impacket_exec_tool(args: dict[str, Any]) -> str:
    """Executa um script impacket (secretsdump/psexec/wmiexec/...) contra um host."""
    target = str(args.get("target") or "").strip()
    script = str(args.get("script") or "").strip()
    username = str(args.get("username") or "").strip()
    password = str(args.get("password") or "").strip()
    domain = str(args.get("domain") or "").strip()
    command = str(args.get("command") or "").strip()
    nt_hash = str(args.get("hash") or "").strip()  # pass-the-hash (LM:NT)
    if not target or not script:
        return "ERRO: informe 'target' e 'script'."
    if script not in _IMPACKET_SCRIPTS:
        return f"ERRO: 'script' deve ser um de: {', '.join(_IMPACKET_SCRIPTS)}."

    auth = f"{domain}/{username}" if domain else username
    if password:
        auth += f":{password}"
    cmd = [f"impacket-{script}"]
    if nt_hash:
        cmd += ["-hashes", nt_hash]
    cmd.append(f"{auth}@{target}")
    if command:
        cmd.append(command)

    out = _run(cmd, timeout=600)
    if out.startswith("ERRO:"):
        return out

    store = get_store()
    severity = "critical" if script in ("psexec", "wmiexec") else "high"
    store.add_finding(
        target, f"impacket {script} executado",
        finding_type="impacket", service="smb/windows", severity=severity,
        details=f"comando: {' '.join(cmd)}", source=f"impacket-{script}",
    )
    return f"impacket {script} em {target}:\n{out[:_MAX_OUTPUT]}"


def netexec_scan_tool(args: dict[str, Any]) -> str:
    """Enumera/ataca via netexec (nxc) num protocolo (smb/winrm/ssh/mssql...)."""
    target = str(args.get("target") or "").strip()
    protocol = str(args.get("protocol") or "smb").strip()
    username = str(args.get("username") or "").strip()
    password = str(args.get("password") or "").strip()
    if not target:
        return "ERRO: informe 'target'."
    if protocol not in _NETEXEC_PROTOCOLS:
        return f"ERRO: 'protocol' deve ser um de: {', '.join(_NETEXEC_PROTOCOLS)}."

    cmd = ["netexec", protocol, target]
    if username:
        cmd += ["-u", username, "-p", password]
    if protocol == "smb":
        cmd.append("--shares")

    out = _run(cmd, timeout=600)
    if out.startswith("ERRO:"):
        return out

    store = get_store()
    # netexec marca sucesso com "(Pwn3d!)" ou "[+]" por host
    pwned = "(Pwn3d!)" in out or "Pwn3d!" in out
    if pwned:
        store.add_finding(
            target, f"netexec {protocol}: acesso administrativo (Pwn3d!)",
            finding_type="netexec", service=protocol, severity="critical",
            details=out[:_MAX_OUTPUT], source="netexec",
        )
    return f"netexec {protocol} em {target}{' — Pwn3d!' if pwned else ''}:\n{out[:_MAX_OUTPUT]}"


def build_windows_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="smb_enum",
            description=(
                "Enumera SMB de um host Windows: lista SHARES acessíveis (smbmap) e "
                "USUÁRIOS (enum4linux). Grava shares abertos/gravatórios e usuários na "
                "base. Use para mapear a superfície SMB antes de impacket/netexec. "
                "'username'/'password' opcionais (sem credencial testa anônimo)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Host/IP Windows."},
                    "username": {"type": "string", "description": "Usuário (opcional)."},
                    "password": {"type": "string", "description": "Senha (opcional)."},
                },
                "required": ["target"],
            },
            target_arg="target",
            func=smb_enum_tool,
        )
    )
    registry.register(
        Tool(
            name="impacket_exec",
            description=(
                "Executa um script impacket contra um host Windows/AD: secretsdump "
                "(dump de hashes SAM/LSA/NTDS), psexec/wmiexec (RCE remoto como admin), "
                "smbclient, GetNPUsers (AS-REP roast), GetUserSPNs (Kerberoast). Informe "
                "'script', 'username' e 'password' (ou 'hash' NTLM p/ pass-the-hash). "
                "Grava o resultado na base. Use em alvo AUTORIZADO após confirmar acesso."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Host/IP do alvo."},
                    "script": {"type": "string", "description": "secretsdump|psexec|wmiexec|smbclient|GetNPUsers|GetUserSPNs."},
                    "username": {"type": "string", "description": "Usuário."},
                    "password": {"type": "string", "description": "Senha (ou omita para pass-the-hash)."},
                    "domain": {"type": "string", "description": "Domínio (opcional)."},
                    "command": {"type": "string", "description": "Comando a executar (p/ psexec/wmiexec)."},
                    "hash": {"type": "string", "description": "NTLM hash LM:NT (pass-the-hash)."},
                },
                "required": ["target", "script", "username"],
            },
            target_arg="target",
            func=impacket_exec_tool,
        )
    )
    registry.register(
        Tool(
            name="netexec_scan",
            description=(
                "Enumera/ataca um serviço de rede via netexec (nxc, sucessor do "
                "crackmapexec): smb, winrm, ssh, mssql, rdp, ldap, ftp. Detecta acesso "
                "administrativo (Pwn3d!) e grava como achado critical. Use para mapear "
                "um range inteiro (CIDR) ou testar credenciais em massa."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Host/IP ou CIDR (ex.: 10.0.0.0/24)."},
                    "protocol": {"type": "string", "description": "smb|winrm|ssh|mssql|rdp|ldap|ftp (default smb)."},
                    "username": {"type": "string", "description": "Usuário (opcional)."},
                    "password": {"type": "string", "description": "Senha (opcional)."},
                },
                "required": ["target"],
            },
            target_arg="target",
            func=netexec_scan_tool,
        )
    )
