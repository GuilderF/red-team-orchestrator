"""Playbooks: procedimentos reutilizáveis (as "skills" do Ultron) em markdown.

O agente carrega um playbook por contexto (ex.: web-recon, privesc-linux,
cve-chain) e segue os passos. São AUTO-EDITÁVEIS: o agente cria/atualiza com
save_playbook, aprendendo com o resultado de cada engajamento. Vivem em
~/.redteam/playbooks/*.md.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from src.tools.registry import Tool, ToolRegistry

DEFAULT_DIR = Path.home() / ".redteam" / "playbooks"

_NAME_RE = re.compile(r"[^a-zA-Z0-9_-]")


class Playbooks:
    def __init__(self, directory: str | Path | None = None):
        self.dir = Path(directory or DEFAULT_DIR)

    def _safe(self, name: str) -> str:
        """Sanitiza o nome (evita path traversal)."""
        return _NAME_RE.sub("", name.strip()).strip("-_") or "playbook"

    def list_names(self) -> list[str]:
        if not self.dir.is_dir():
            return []
        return sorted(p.stem for p in self.dir.glob("*.md"))

    def load(self, name: str) -> str | None:
        path = self.dir / f"{self._safe(name)}.md"
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return None

    def save(self, name: str, content: str) -> str:
        self.dir.mkdir(parents=True, exist_ok=True)
        path = self.dir / f"{self._safe(name)}.md"
        path.write_text(content, encoding="utf-8")
        return str(path)


_playbooks: Playbooks | None = None


def get_playbooks() -> Playbooks:
    global _playbooks
    if _playbooks is None:
        _playbooks = Playbooks()
    return _playbooks


def list_playbooks_tool(args: dict[str, Any]) -> str:
    names = get_playbooks().list_names()
    if not names:
        return "(nenhum playbook — use save_playbook para criar)"
    return "Playbooks disponíveis: " + ", ".join(names)


def load_playbook_tool(args: dict[str, Any]) -> str:
    name = str(args.get("name", "")).strip()
    if not name:
        return "ERRO: informe 'name' do playbook."
    content = get_playbooks().load(name)
    if content is None:
        avail = ", ".join(get_playbooks().list_names()) or "(nenhum)"
        return f"Playbook '{name}' não encontrado. Disponíveis: {avail}"
    return f"Playbook '{name}':\n{content}"


def save_playbook_tool(args: dict[str, Any]) -> str:
    name = str(args.get("name", "")).strip()
    content = str(args.get("content", "")).strip()
    if not name or not content:
        return "ERRO: informe 'name' e 'content' do playbook."
    path = get_playbooks().save(name, content)
    return f"Playbook '{name}' salvo em {path}."


def build_playbooks_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="list_playbooks",
            description=(
                "Lista os playbooks disponíveis (procedimentos reutilizáveis). "
                "Use no início de um engajamento para ver se há um fluxo pronto "
                "para o contexto (ex.: web-recon, privesc-linux, cve-chain)."
            ),
            parameters={"type": "object", "properties": {}},
            target_arg=None,
            func=list_playbooks_tool,
        )
    )
    registry.register(
        Tool(
            name="load_playbook",
            description=(
                "Carrega o conteúdo de um playbook (procedimento passo-a-passo). "
                "Passe 'name' (ex.: 'web-recon'). Siga os passos do playbook."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Nome do playbook (ex.: 'web-recon')."},
                },
                "required": ["name"],
            },
            target_arg=None,
            func=load_playbook_tool,
        )
    )
    registry.register(
        Tool(
            name="save_playbook",
            description=(
                "Cria ou ATUALIZA um playbook (procedimento reutilizável). Use para "
                "registrar um fluxo que funcionou, para reusar em engajamentos futuros. "
                "Passe 'name' e 'content' (markdown)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Nome do playbook (ex.: 'web-recon')."},
                    "content": {"type": "string", "description": "Conteúdo markdown do playbook."},
                },
                "required": ["name", "content"],
            },
            target_arg=None,
            func=save_playbook_tool,
        )
    )
