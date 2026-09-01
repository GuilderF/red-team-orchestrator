"""Carregamento de alvos a partir de texto/arquivo (lista de IPs e hosts).

Permite que o escopo de "hosts" seja informado como um arquivo de texto
(ex.: saída do Shodan, uma lista de IPs por linha, etc.) em vez de uma
lista digitada na mão. Extrai endereços IP (IPv4/IPv6) e hostnames (FQDN)
do conteúdo, na ordem de aparição, sem duplicatas.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry

# FQDN: rótulo alfanumérico inicial/final, rótulos internos podem ter hífen.
# O último rótulo precisa ser alfabético (filtra versões tipo "TLSv1.2").
_HOSTNAME_RE = re.compile(
    r"(?<![\w.\-])"
    r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+"
    r"(?![\w.\-])"
)

_FILE_EXTENSIONS = (".txt", ".list", ".lst", ".csv", ".conf", ".ips", ".hosts")


def _tokens(text: str):
    for line in text.splitlines():
        for tok in line.split():
            t = tok.strip(".,;:()[]{}'\"")
            if t:
                yield t


def extract_ips(text: str) -> list[str]:
    """Extrai endereços IP (IPv4/IPv6) únicos, na ordem de aparição."""
    found: list[str] = []
    seen: set[str] = set()
    for t in _tokens(text):
        try:
            ip = ipaddress.ip_address(t)
        except ValueError:
            continue
        s = str(ip)
        if s not in seen:
            seen.add(s)
            found.append(s)
    return found


def extract_hostnames(text: str) -> list[str]:
    """Extrai hostnames (FQDN) únicos; descarta tokens com rótulo final numérico."""
    found: list[str] = []
    seen: set[str] = set()
    for m in _HOSTNAME_RE.finditer(text):
        h = m.group(0).lower()
        if h in seen:
            continue
        if not h.rsplit(".", 1)[-1].isalpha():
            continue  # descarta "TLSv1.2", "1.2.3.4" etc.
        seen.add(h)
        found.append(h)
    return found


def extract_targets(text: str) -> list[str]:
    """IPs + hostnames únicos, na ordem de aparição (IPs primeiro)."""
    return extract_ips(text) + extract_hostnames(text)


def load_targets_from_file(path: str | Path) -> list[str]:
    """Lê um arquivo e devolve os alvos (IPs + hostnames) encontrados."""
    p = Path(path).expanduser()
    if not p.is_file():
        return []
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return extract_targets(text)


def resolve_target_file(spec: str, script_dir: Path | None = None) -> Path | None:
    """Resolve um caminho de arquivo de alvos (aceita '@arquivo' e 'file:arquivo').

    Devolve o caminho se o arquivo existir; None caso contrário.
    """
    s = (spec or "").strip()
    if not s:
        return None
    if s.startswith("@"):
        s = s[1:]
    elif s.lower().startswith("file:"):
        s = s[len("file:"):]
    if not s:
        return None
    p = Path(s).expanduser()
    candidates = [p]
    if not p.is_absolute() and script_dir is not None:
        candidates.append(script_dir / p)
    for c in candidates:
        if c.is_file():
            return c
    return None


def parse_hosts_input(raw: str, script_dir: Path | None = None) -> tuple[list[str], str]:
    """Interpreta a entrada do prompt de "hosts".

    Se a entrada nomeia um arquivo existente (ou usa '@'/'file:'), carrega os
    alvos do arquivo; caso contrário, trata como lista separada por vírgula.

    Retorna (hosts, origem) onde origem é o caminho do arquivo usado ("" se
    não foi arquivo).
    """
    raw = (raw or "").strip()
    if not raw:
        return [], ""
    path = resolve_target_file(raw, script_dir)
    if path is not None:
        return load_targets_from_file(path), str(path)
    return [h.strip() for h in raw.split(",") if h.strip()], ""


def looks_like_file(s: str) -> bool:
    """Heurística: a entrada parece um caminho de arquivo (para erro amigável)."""
    s = (s or "").strip()
    return (
        s.startswith("@")
        or s.lower().startswith("file:")
        or s.lower().endswith(_FILE_EXTENSIONS)
        or "/" in s
        or "\\" in s
    )


_PROJECT_DIR = Path(__file__).resolve().parents[1]


def load_targets_tool(args: dict[str, Any]) -> str:
    """Tool: carrega alvos (IPs/hostnames) de um arquivo de texto local."""
    raw = str(args.get("path", "")).strip()
    if not raw:
        return "ERRO: informe o caminho do arquivo (ex.: 'listaips.txt')."
    p = resolve_target_file(raw, _PROJECT_DIR)
    if p is None:
        return f"ERRO: arquivo de alvos não encontrado: '{raw}'"
    targets = load_targets_from_file(p)
    if not targets:
        return f"Nenhum IP/host reconhecido em '{p}'."
    get_store().set_targets(targets)  # registra p/ progresso e relatório (hosts "limpos")
    return f"{len(targets)} alvo(s) carregado(s) de '{p}':\n" + "\n".join(targets)


def build_targets_tools(registry: ToolRegistry) -> None:
    """Registra a tool load_targets (leitura de lista de alvos em arquivo)."""
    registry.register(
        Tool(
            name="load_targets",
            description=(
                "Carrega uma lista de alvos (IPs e/ou hostnames) de um arquivo de "
                "texto LOCAL (ex.: saída do Shodan, uma lista de IPs por linha). "
                "Use QUANDO o objetivo apontar para um arquivo de alvos: extraia os "
                "IPs com esta tool e DEPOIS escaneie cada um individualmente "
                "(nmap_scan/nmap_syn_scan/http_probe). NUNCA passe o caminho do "
                "arquivo como target de ferramenta de rede."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Caminho do arquivo (ex.: 'listaips.txt' ou '@listaips.txt').",
                    },
                },
                "required": ["path"],
            },
            func=load_targets_tool,
            target_arg=None,
        )
    )
