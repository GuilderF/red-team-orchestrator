"""Ferramenta de execução de comandos no shell do Kali (controle TOTAL).

Shell livre + sudo: o agente pode usar QUALQUER binário do Kali, com pipes,
redirecionamentos e encadeamento, INCLUSIVE com sudo (a senha em
~/.redteam/sudo_pass é injetada via SUDO_ASKPASS). A barreira real é o gate:
todo host no comando é validado contra o escopo autorizado (host_scan_args).
Mantemos apenas uma DENYLIST mínima contra destruição irreversível do SO
(dd/mkfs/shutdown/...) e uma guarda contra 'rm -rf' em caminho de sistema.

A checagem olha o BINÁRIO EFETIVO de cada segmento do comando (pulando 'sudo'
e flags), não apenas o primeiro token — para que 'sudo dd ...' ou 'a | dd ...'
também sejam bloqueados.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

from src.tools.registry import Tool, ToolRegistry

MAX_OUTPUT = 8000

# Destruição irreversível do sistema operacional (defesa em profundidade).
DENYLIST = {
    "dd", "mkfs", "mkfs.ext4", "mkfs.btrfs", "mkfs.xfs", "mkfs.vfat",
    "shutdown", "reboot", "poweroff", "halt",
    # criptomineração (recusada — consome GPU/CPU de forma maliciosa)
    "xmrig", "cpuminer", "minerd", "xmr-stak", "ethminer", "t-rex", "phoenixminer",
}

# 'rm -rf' (ou variantes) em caminho de sistema/raiz.
_RM_FLAG_RE = re.compile(r"(-[a-zA-Z]*r[a-zA-Z]*f\b|--recursive)")
_RM_DANGER_PATH_RE = re.compile(
    r"(?:^|\s)(?:~|/(?:home|root|etc|var|usr|boot|bin|sbin|lib|opt|dev|proc|sys|mnt|media)(?:/|$|\s)|/(?:\s|$))"
)

_SUDO_PASS_FILE = Path.home() / ".redteam" / "sudo_pass"
_ASKPASS_FILE = Path.home() / ".redteam" / "askpass.sh"


def _read_sudo_pass() -> str | None:
    try:
        return _SUDO_PASS_FILE.read_text().strip()
    except OSError:
        return None


def _write_askpass(pw: str) -> None:
    _ASKPASS_FILE.parent.mkdir(parents=True, exist_ok=True)
    esc = pw.replace("'", "'\\''")
    _ASKPASS_FILE.write_text("#!/bin/sh\necho '" + esc + "'\n")
    _ASKPASS_FILE.chmod(0o700)


def _first_binary(segment: str) -> str:
    """Binário do comando de um segmento (pulando 'sudo' e suas flags)."""
    toks = segment.split()
    i = 0
    while i < len(toks):
        base = toks[i].rsplit("/", 1)[-1]
        if base == "sudo":
            i += 1
            while i < len(toks) and toks[i].startswith("-"):
                i += 1
            continue
        return base
    return ""


_CRYPTO_RE = re.compile(
    r"\b(xmrig|cpuminer|minerd|xmr-stak|ethminer|t-rex|phoenixminer|monero|cryptonight)\b",
    re.I,
)
_PAYLOAD_DEPLOY_RE = re.compile(r"\b(curl|wget)\b[^;]*\|\s*(sudo\s+)?(bash|sh|dash)\b", re.I)


def _block_reason(command: str) -> str | None:
    """Razão do bloqueio, ou None se o comando é permitido."""
    for seg in re.split(r"[;|]", command):
        base = _first_binary(seg)
        if base in DENYLIST:
            return f"comando '{base}' bloqueado (destruição irreversível do sistema)"
        if base == "rm" and _RM_FLAG_RE.search(seg) and _RM_DANGER_PATH_RE.search(seg):
            return "'rm -rf' em caminho de sistema/raiz bloqueado"
    if _CRYPTO_RE.search(command):
        return "criptomineração bloqueada"
    if _PAYLOAD_DEPLOY_RE.search(command):
        return "deploy de payload (curl|sh ou wget|sh) bloqueado"
    return None


def run_command_tool(args: dict[str, Any]) -> str:
    command = str(args.get("command", "")).strip()
    if not command:
        return "ERRO: comando vazio."

    reason = _block_reason(command)
    if reason:
        return "ERRO: " + reason

    # sudo: injeta a senha via SUDO_ASKPASS (funciona até no meio de pipes).
    env = None
    cmd = command
    if re.search(r"\bsudo\b", command):
        pw = _read_sudo_pass()
        if not pw:
            return "ERRO: senha sudo não encontrada em ~/.redteam/sudo_pass."
        _write_askpass(pw)
        env = {**os.environ, "SUDO_ASKPASS": str(_ASKPASS_FILE)}
        cmd = re.sub(r"\bsudo\b", "sudo -A", command)
    try:
        proc = subprocess.run(
            cmd, shell=True, env=env, capture_output=True,
            encoding="utf-8", errors="replace", timeout=180,
        )
    except subprocess.TimeoutExpired:
        return "ERRO: timeout (180s) executando o comando."
    out = (proc.stdout or "") + (proc.stderr or "")
    if len(out) > MAX_OUTPUT:
        out = out[:MAX_OUTPUT] + f"\n...[truncado, {len(out) - MAX_OUTPUT} chars restantes]"
    return out.strip() or "(sem saída)"


def write_file_tool(args: dict[str, Any]) -> str:
    """Escreve (cria/sobrescreve) um arquivo local — sem passar pelo shell."""
    path = str(args.get("path", "")).strip()
    content = args.get("content", "")
    if not path:
        return "ERRO: caminho vazio."
    p = Path(path).expanduser()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    except OSError as e:
        return f"ERRO ao escrever {p}: {e}"
    return f"Arquivo escrito: {p} ({len(content)} chars)."


def append_file_tool(args: dict[str, Any]) -> str:
    """Anexa conteúdo ao final de um arquivo local (para escrever em partes)."""
    path = str(args.get("path", "")).strip()
    content = args.get("content", "")
    if not path:
        return "ERRO: caminho vazio."
    p = Path(path).expanduser()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as f:
            f.write(content)
    except OSError as e:
        return f"ERRO ao anexar em {p}: {e}"
    return f"Anexado em {p} ({len(content)} chars)."


def build_system_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="run_command",
            description=(
                "Shell LIVRE do Kali (controle total): executa QUALQUER comando/"
                "binário com pipes, redirecionamentos e encadeamento (shell=True), "
                "INCLUSIVE com sudo (a senha é injetada automaticamente — use 'sudo "
                "<comando>' quando precisar de root). Use para operar o toolkit Kali "
                "completo, comandos simples de terminal E criar/editar arquivos. Para "
                "criar arquivos/scripts longos ou multi-linha, prefira a tool 'write_file' "
                "(mais confiável que heredoc). "
                "Todo host/IP no comando é validado contra o escopo autorizado pelo "
                "gate — fora dele é bloqueado. Evite comandos INTERATIVOS (vi, vim, "
                "nano, less, ssh interativo, 'sudo su') — eles travam até o timeout. "
                "Bloqueados apenas: comandos que destroem o SO de forma irreversível "
                "(dd, mkfs, shutdown/reboot...) e 'rm -rf' em caminho de sistema."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Comando shell a executar (pode usar sudo, pipes e redirecionamentos).",
                    },
                },
                "required": ["command"],
            },
            func=run_command_tool,
            target_arg=None,
            host_scan_args=["command"],
        )
    )
    registry.register(
        Tool(
            name="write_file",
            description=(
                "Escreve (cria ou sobrescreve) um arquivo local com o conteúdo "
                "fornecido. Use para criar scripts, código-fonte, configs, notas e "
                "relatórios — mais confiável que heredoc no shell para conteúdo "
                "multi-linha. Para conteúdo muito grande, escreva em partes: primeira "
                "chamada com 'write_file' e as seguintes com 'append_file'."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Caminho do arquivo (ex.: ~/rce_lab/exploit.py).",
                    },
                    "content": {
                        "type": "string",
                        "description": "Conteúdo completo do arquivo (texto UTF-8).",
                    },
                },
                "required": ["path", "content"],
            },
            func=write_file_tool,
        )
    )
    registry.register(
        Tool(
            name="append_file",
            description=(
                "Anexa conteúdo ao FINAL de um arquivo existente (ou cria se não "
                "existir). Use junto com 'write_file' para montar arquivos grandes em "
                "várias chamadas menores."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Caminho do arquivo a anexar.",
                    },
                    "content": {
                        "type": "string",
                        "description": "Conteúdo a acrescentar ao final.",
                    },
                },
                "required": ["path", "content"],
            },
            func=append_file_tool,
        )
    )
