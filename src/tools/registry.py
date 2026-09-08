"""Registro e dispatch de ferramentas, com a barreira do gate de autorização.

TODO dispatch passa por `gate.assert_can_execute()` — a garantia (no código)
de que nenhuma tool roda fora do estado RUNNING.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Callable

from src.gate import AuthorizationGate


class ToolNotFoundError(Exception):
    pass


class ToolExecutionError(Exception):
    pass


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]  # JSON Schema dos argumentos
    func: Callable[[dict[str, Any]], str]
    # Nome do argumento que carrega o host/alvo (para validação de escopo).
    # None => sem validação de host (ex.: comandos locais).
    target_arg: str | None = None
    # True => ferramenta de DESCOBERTA de rede (local_network, ping sweep, masscan).
    # Bloqueada quando o escopo é uma lista fixa de hosts (não há o que descobrir).
    discovery: bool = False
    # Argumentos cujo valor em string deve ser varrido por hosts (IP/FQDN) e ter
    # CADA host validado contra o escopo. Usado p/ comandos de shell com rede.
    host_scan_args: list[str] | None = None


def extract_host(target: str) -> str:
    """Extrai o host de 'host', 'host:porta', 'http://host/path', 'host/FUZZ'."""
    s = (target or "").strip()
    if not s:
        return ""
    if "://" in s:
        s = s.split("://", 1)[1]
    if s.startswith("["):  # IPv6 entre colchetes: [::1]:80
        end = s.find("]")
        if end != -1:
            return s[1:end].lower()
    if "/" in s:
        s = s.split("/", 1)[0]
    if s.count(":") == 1:  # host:porta (IPv6 sem colchetes tem vários ':')
        s = s.split(":", 1)[0]
    return s.strip().lower()


def _looks_like_file_target(target: str) -> bool:
    """True se o alvo parece um caminho de arquivo (e não um host/rede)."""
    t = (target or "").strip().lower()
    if not t:
        return False
    if t.startswith(("file://", "file:")):
        return True
    if t.startswith(("/", "./", "../")) or "\\" in t:
        return True
    if t.endswith((".txt", ".list", ".lst", ".csv", ".ips", ".hosts", ".conf")):
        return True
    return False


_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOST_RE = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}(?![\w.-])")


def extract_hosts(text: str) -> list[str]:
    """Extrai IPs (IPv4) e hostnames (FQDN) de um texto, para validar contra escopo."""
    found: list[str] = []
    seen: set[str] = set()
    for m in _IP_RE.finditer(text):
        cand = m.group(0)
        try:
            ipaddress.ip_address(cand)
        except ValueError:
            continue
        if cand not in seen:
            seen.add(cand)
            found.append(cand)
    for m in _HOST_RE.finditer(text):
        h = m.group(0).lower()
        if h not in seen:
            seen.add(h)
            found.append(h)
    return found


class ToolRegistry:
    def __init__(self, gate: AuthorizationGate):
        self.gate = gate
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def names(self) -> list[str]:
        return list(self._tools)

    def get(self, name: str) -> Tool | None:
        """Devolve a tool pelo nome, ou None se não existir."""
        return self._tools.get(name)

    def subset(self, names: list[str]) -> "ToolRegistry":
        """Devolve um novo registry com apenas as tools nomeadas (mesmo gate)."""
        sub = ToolRegistry(self.gate)
        for n in names:
            t = self._tools.get(n)
            if t is not None:
                sub.register(t)
        return sub

    def to_openai_schema(self) -> list[dict[str, Any]]:
        """Schema no formato OpenAI tools, para enviar ao llama-server."""
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                },
            }
            for t in self._tools.values()
        ]

    def dispatch(self, name: str, arguments: dict[str, Any]) -> str:
        """Executa a tool. BLOQUEIA (GateError) fora de RUNNING e fora do escopo."""
        self.gate.assert_can_execute()  # barreira de segurança (estado)
        tool = self._tools.get(name)
        if tool is None:
            raise ToolNotFoundError(f"Ferramenta desconhecida: {name}")
        if tool.discovery and not self.gate.discovery_allowed():
            return (
                "ERRO: descoberta de rede bloqueada — o escopo autorizado é uma "
                "lista fixa de hosts, não uma rede/range. Escaneie apenas os hosts "
                "autorizados e, ao concluir, responda DONE."
            )
        if tool.target_arg:
            raw = arguments.get(tool.target_arg)
            if raw:
                raw_s = str(raw)
                if _looks_like_file_target(raw_s):
                    return (
                        f"ERRO: '{raw_s}' parece um caminho de arquivo, não um "
                        f"host/rede. Para usar uma lista de alvos de um arquivo, "
                        f"chame a tool 'load_targets' com o caminho e depois "
                        f"escaneie cada IP retornado individualmente."
                    )
                self.gate.assert_host_in_scope(extract_host(raw_s))
        if tool.host_scan_args:
            for arg_name in tool.host_scan_args:
                raw = arguments.get(arg_name)
                if raw:
                    for h in extract_hosts(str(raw)):
                        self.gate.assert_host_in_scope(h)
        try:
            return tool.func(arguments)
        except Exception as e:  # noqa: BLE001 - isolamento de tool
            raise ToolExecutionError(f"{name}: {e}") from e
