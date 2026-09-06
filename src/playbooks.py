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

DEFAULT_PLAYBOOKS: dict[str, str] = {
    "web-recon": (
        "# Web Recon — reconhecimento de aplicação web\n\n"
        "Fluxo padrão para um alvo web (HTTP/HTTPS). Rode em ordem.\n\n"
        "1. http_headers(target) — cabeçalhos, servidor, WAF, cookies.\n"
        "2. ffuf(url=..., wordlist=...) — enumeração de diretórios/arquivos.\n"
        "3. nikto(target=...) — scan de CGI/versão/configs comuns.\n"
        "4. sqli_scan(url=...) — se houver input/parâmetro, teste injeção SQL.\n"
        "5. tls_config(target=...) — TLS fraco (SSLv2/3, TLS1.0, cifras).\n\n"
        "Dica: registre cada achado com record_finding e distinga achado de hipótese.\n"
    ),
    "privesc-linux": (
        "# Privesc Linux — escalação de privilégio\n\n"
        "Fluxo para escalar privilégio num host Linux com acesso já estabelecido.\n\n"
        "1. privesc_enum() — checks de alta sinalização (sudo NOPASSWD, capabilities,\n"
        "   grupo docker, cron gravável, passwd/shadow gravável).\n"
        "2. Para cada vetor, confirme manualmente (sudo -l, getcap -r /, docker ps).\n"
        "3. Consulte GTFOBins para o binário/capability encontrado.\n\n"
        "Dica: NUNCA rode `find / -perm -4000` cru (falso positivo). Use os checks\n"
        "direcionados da privesc_enum.\n"
    ),
    "cve-chain": (
        "# CVE Chain — versão → CVE → exploit\n\n"
        "Fluxo para ir de um serviço detectado até o exploit público.\n\n"
        "1. auto_vuln_scan(target) — nmap -sV + fingerprint→CVE + confirmação nuclei\n"
        "   (uma única chamada).\n"
        "2. Para o CVE confirmado, lookup_exploit(cve) — exploits públicos\n"
        "   (Exploit-DB/Metasploit).\n"
        "3. fetch_exploit(edb_id) — espelha e LÊ o fonte do exploit.\n"
        "4. Para desenvolver PoC, draft_exploit(cve, target) — PoC comentado (NÃO executa).\n\n"
        "Dica: confirme antes de afirmar — distinga 'candidato' de 'confirmado'.\n"
    ),
    "vuln-research": (
        "# Vuln Research — identificar vulnerabilidade NOVA (0-day) e desenvolver PoC\n\n"
        "Fluxo para achar bug não catalogado num binário local do lab (~/ultron-lab).\n\n"
        "1. lab_status() — confirma que o lab existe.\n"
        "2. bin_info + check_hardening + find_dangerous_calls — mapeia o binário e mitigações.\n"
        "3. Escreva um harness (write_file) e fuzz_build → fuzz_run — caça crash.\n"
        "4. fuzz_triage (ASAN) → crash_analyze (classe do bug, RIP controlado, disasm).\n"
        "5. Se explorável: record_finding (0-day) + escreva o PoC (write_file) + exploit_test contra o lab.\n\n"
        "Dica: nem todo crash é explorável — julgue a primitiva (read/write, controle de PC) antes de reportar.\n"
    ),
    "shodan-recon": (
        "# Shodan Recon — busca com FILTROS (não é Google)\n\n"
        "Shodan busca por filtros no formato 'filtro:valor' (SEM espaço), não por linguagem natural.\n\n"
        "Sintaxe (do site do Shodan):\n"
        "- Por padrão, só o campo `data` (o banner/resposta do serviço) é buscado.\n"
        "- Valor com espaço vai entre ASPAS: org:\"SingTel Mobile\".\n"
        "- Combine filtros: product:Apache country:br.\n\n"
        "Filtros comuns:\n"
        "- product:Apache        (software)\n"
        "- version:2.4.49         (versão específica)\n"
        "- port:3389              (porta)\n"
        "- country:br             (código de país, 2 letras)\n"
        "- city:Sao+Paulo         (cidade)\n"
        "- org:\"Amazon.com\"        (organização)\n"
        "- os:\"Windows Server\"     (sistema operacional)\n"
        "- hostname:example.com   (hostname)\n"
        "- net:192.168.0.0/24     (rede CIDR)\n"
        "- http.title:\"login\"      (título HTTP)\n"
        "- http.status:200        (status HTTP)\n"
        "- http.waf:cloudflare    (WAF detectado)\n"
        "- ssl:true               (tem SSL)\n"
        "- ssh.type:...           (tipo de servidor SSH)\n\n"
        "Mapeamento linguagem natural -> query:\n"
        "- 'achar apache no brasil'   -> product:Apache country:br\n"
        "- 'RDP exposto'              -> port:3389\n"
        "- 'wordpress desatualizado'  -> http.title:wordpress (depois filtrar versão)\n"
        "- 'webcams sem senha'        -> port:554 country:br\n\n"
        "Importante: o filtro 'vuln:' NÃO está disponível no plano atual (restrito a planos superiores).\n"
        "Fluxo: shodan_search(query=...) descobre IPs -> depois escaneie cada IP (nmap/auto_vuln_scan).\n"
    ),
}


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
