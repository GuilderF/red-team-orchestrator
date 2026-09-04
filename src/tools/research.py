"""Módulo de pesquisa de vulnerabilidades NÃO catalogadas (0-days / RCE).

Ferramentas de engenharia reversa para vasculhar binários/serviços por bugs
ainda não catalogados, com foco nos mais graves (RCE/shell). Usa o arsenal de
RE disponível (radare2, binutils) e, se instalado, Ghidra headless.

As tools SÓ são registradas quando o pendrive do lab está montado
(src.lab.find_lab). Cada tool resolve caminhos relativos contra a raiz do lab
(ex.: "targets/foo/foo.bin") ou aceita caminho absoluto.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from src.tools.registry import Tool, ToolRegistry

MAX_OUTPUT = 6000
_TIMEOUT = 120

# Chamadas consideradas perigosas (fontes clássicas de RCE/overflow). Nome base
# para casar imports e xrefs independentemente de prefixo (sym.imp.*, plt.*).
DANGEROUS = [
    "system", "execve", "execvp", "execv", "execl", "execlp", "execle",
    "popen", "dlopen", "fork", "posix_spawn",
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "fscanf",
    "sscanf", "memcpy", "memmove", "strncpy", "strncat", "read", "recv",
    "recvfrom", "mktemp", "mkstemp", "realpath", "getenv", "putenv",
]


def _run(cmd: list[str], timeout: int = _TIMEOUT, env: dict | None = None) -> str:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, encoding="utf-8", errors="replace",
            timeout=timeout, env=env,
        )
    except FileNotFoundError:
        return f"ERRO: binário '{cmd[0]}' não encontrado."
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s) em {' '.join(cmd[:2])}."
    out = ((proc.stdout or "") + (proc.stderr or "")).strip()
    return out[:MAX_OUTPUT]


def _r2(path: str, cmds: str, timeout: int = _TIMEOUT) -> str:
    """Roda radare2 em modo batch (não interativo)."""
    if not shutil.which("r2"):
        return "ERRO: radare2 não está instalado."
    return _run(["r2", "-q", "-e", "scr.color=false", "-c", cmds, path], timeout)


def _resolve(lab_root: Path, p: str) -> Path:
    """Resolve um caminho: absoluto é usado direto; relativo é contra o lab."""
    path = Path(p).expanduser()
    if not path.is_absolute():
        path = lab_root / path
    return path


def _require_file(path: Path) -> str | None:
    """Devolve mensagem de erro se o arquivo não existe/é diretório, senão None."""
    try:
        if not path.exists():
            return f"ERRO: arquivo não encontrado: {path} (o lab está montado em {path.anchor or '/'}?)"
        if path.is_dir():
            return f"ERRO: '{path}' é um diretório — aponte para o binário."
    except OSError as e:
        return f"ERRO: não foi possível acessar {path} — o pendrive do lab pode ter sido desconectado ({e})."
    return None


# --------------------------------------------------------------------------
# Tools
# --------------------------------------------------------------------------

def bin_info_tool(args: dict[str, Any], lab_root: Path) -> str:
    path = _resolve(lab_root, str(args.get("path", "")))
    if err := _require_file(path):
        return err
    lines: list[str] = []
    lines.append(_run(["file", str(path)]))
    hdr = _run(["readelf", "-h", str(path)])
    if hdr and not hdr.startswith("ERRO"):
        lines.append("[readelf -h] " + " | ".join(hdr.splitlines()[:6]))
    dyn = _run(["readelf", "-d", str(path)])
    if dyn and not dyn.startswith("ERRO"):
        needed = [ln.strip() for ln in dyn.splitlines() if "NEEDED" in ln]
        if needed:
            lines.append("[libs vinculadas] " + ", ".join(needed))
    sym = _run(["readelf", "-s", str(path)])
    if "no symbols" in sym.lower():
        lines.append("[stripped] sem tabela de símbolos (harder p/ RE)")
    return "\n".join(l for l in lines if l)


def check_hardening_tool(args: dict[str, Any], lab_root: Path) -> str:
    path = _resolve(lab_root, str(args.get("path", "")))
    if err := _require_file(path):
        return err
    # Se checksec existir, usa ele (mais confiável); senão, análise manual.
    if shutil.which("checksec"):
        out = _run(["checksec", "--file=" + str(path)])
        if out and not out.startswith("ERRO"):
            return out

    results: list[str] = []
    hdr = _run(["readelf", "-h", str(path)])
    # PIE: Type DYN (ET_DYN) = PIE habilitado; EXEC (ET_EXEC) = sem PIE.
    if "DYN" in hdr and "EXEC" not in hdr.split("Type:", 1)[-1].split("\n")[0]:
        results.append("PIE: SIM (ET_DYN)")
    elif "EXEC" in hdr:
        results.append("PIE: NÃO (ET_EXEC)")
    else:
        results.append("PIE: desconhecido")

    prog = _run(["readelf", "-lW", str(path)])
    gnu_stack = [ln for ln in prog.splitlines() if "GNU_STACK" in ln]
    if gnu_stack:
        flags = gnu_stack[0].split()[-1] if gnu_stack[0].split() else ""
        results.append(f"NX: {'NÃO (stack executável)' if 'E' in flags else 'SIM (stack não-executável)'}")
    else:
        results.append("NX: desconhecido")
    if any("GNU_RELRO" in ln for ln in prog.splitlines()):
        dyn = _run(["readelf", "-d", str(path)])
        full = "BIND_NOW" in dyn
        results.append(f"RELRO: {'FULL (BIND_NOW)' if full else 'PARCIAL'}")
    else:
        results.append("RELRO: NÃO")

    sym = _run(["readelf", "-s", str(path)])
    results.append(f"CANARY: {'SIM (__stack_chk_fail)' if '__stack_chk_fail' in sym else 'NÃO'}")
    results.append(f"FORTIFY: {'SIM (chk)' if '_chk' in sym else 'NÃO'}")

    rp = _run(["readelf", "-d", str(path)])
    if "RPATH" in rp or "RUNPATH" in rp:
        results.append("RPATH/RUNPATH: PRESENTE (possível injeção de lib)")

    return "Mitigações de segurança:\n  " + "\n  ".join(results)


def list_functions_tool(args: dict[str, Any], lab_root: Path) -> str:
    path = _resolve(lab_root, str(args.get("path", "")))
    if err := _require_file(path):
        return err
    limit = int(args.get("limit", 100))
    out = _r2(str(path), "aa; afl", timeout=300)
    if out.startswith("ERRO"):
        return out
    funcs = [ln for ln in out.splitlines() if ln.strip()]
    total = len(funcs)
    shown = funcs[:limit]
    header = f"{total} função(ões) encontradas (mostrando {len(shown)}):"
    return header + "\n" + "\n".join(shown)


def find_dangerous_calls_tool(args: dict[str, Any], lab_root: Path) -> str:
    path = _resolve(lab_root, str(args.get("path", "")))
    if err := _require_file(path):
        return err
    imports = _r2(str(path), "aa; ii", timeout=300)
    if imports.startswith("ERRO"):
        return imports
    # ii imprime linhas tipo: 'ordinal addr bind type lib name' ou '... sym.imp.system'
    hits: list[str] = []
    for ln in imports.splitlines():
        for d in DANGEROUS:
            if d in ln:
                hits.append(ln.strip())
                break
    if not hits:
        return ("Nenhuma chamada perigosa encontrada nos IMPORTS (system/exec/strcpy/gets/...). "
                "Use list_functions + disassemble para inspecionar manualmente, ou "
                "r2_cmd com 'axt' para xrefs específicas.")
    return f"{len(hits)} import(s) perigoso(s) (fontes clássicas de RCE/overflow):\n" + "\n".join(hits)


def disassemble_tool(args: dict[str, Any], lab_root: Path) -> str:
    path = _resolve(lab_root, str(args.get("path", "")))
    if err := _require_file(path):
        return err
    target = str(args.get("target", "main")).strip()
    lines = int(args.get("lines", 40))
    # 'pdf @ sym.X' desassembla a função; 'pd N @ addr' desassembla N instruções.
    if target.startswith(("0x", "sym.", "fcn.", "main", "entry")):
        out = _r2(str(path), f"aaa; pdf @ {target}", timeout=300)
    else:
        out = _r2(str(path), f"pd {lines} @ {target}", timeout=300)
    return out if out else "(sem saída — target inválido?)"


def search_strings_tool(args: dict[str, Any], lab_root: Path) -> str:
    path = _resolve(lab_root, str(args.get("path", "")))
    if err := _require_file(path):
        return err
    pattern = str(args.get("pattern", "")).strip()
    limit = int(args.get("limit", 100))
    if not pattern:
        return "ERRO: informe um 'pattern' (regex) para filtrar as strings."
    try:
        rx = re.compile(pattern)
    except re.error as e:
        return f"ERRO: padrão regex inválido: {e}"
    # Segurança: o filtro é aplicado em Python sobre a saída do `strings` — o
    # padrão NUNCA é interpolado num comando (r2/shell), o que antes permitia
    # injeção de comando via o pipe '|' do radare2.
    out = _run(["strings", str(path)], timeout=120)
    if out.startswith("ERRO"):
        return out
    matches = [ln for ln in out.splitlines() if rx.search(ln)]
    if not matches:
        return f"Nenhuma string casou com '{pattern}'."
    return (
        f"{len(matches)} string(s) casando '{pattern}' (mostrando {min(limit, len(matches))}):\n"
        + "\n".join(matches[:limit])
    )


def r2_cmd_tool(args: dict[str, Any], lab_root: Path) -> str:
    path = _resolve(lab_root, str(args.get("path", "")))
    if err := _require_file(path):
        return err
    cmd = str(args.get("command", "")).strip()
    if not cmd:
        return "ERRO: informe um 'command' r2 (ex.: 'axt sym.system', 'iI', 'izz')."
    return _r2(str(path), cmd, timeout=300)


def _find_ghidra(lab_root: Path) -> str | None:
    """Devolve o caminho do analyzeHeadless (no PATH ou no ghidra portátil do lab)."""
    p = shutil.which("analyzeHeadless")
    if p:
        return p
    tools_dir = lab_root / "tools"
    try:
        if tools_dir.is_dir():
            for d in sorted(tools_dir.glob("ghidra*/support/analyzeHeadless")):
                if d.exists():
                    return str(d)
    except OSError:
        # pendrive desconectado no meio da varredura — trata como "não encontrado".
        return None
    return None


def _find_jdk() -> str | None:
    """Devolve um JAVA_HOME suportado pelo Ghidra 12.x (JDK 21-24), ou None.

    O Ghidra 12 rejeita JDK muito novo (ex.: 25). Procuramos um JDK LTS/estável
    em /usr/lib/jvm (21 a 24) para setar JAVA_HOME no analyzeHeadless.
    """
    jvm = Path("/usr/lib/jvm")
    if not jvm.is_dir():
        return None
    for d in sorted(jvm.iterdir()):
        name = d.name
        for v in ("21", "22", "23", "24"):
            if name.startswith(f"java-{v}") and (d / "bin" / "java").exists():
                return str(d)
    return None


def _ghidra_env() -> dict | None:
    """Ambiente para o analyzeHeadless: JAVA_HOME num JDK suportado (se houver)."""
    jdk = _find_jdk()
    if jdk:
        return {**os.environ, "JAVA_HOME": jdk}
    return None


def ghidra_analyze_tool(args: dict[str, Any], lab_root: Path) -> str:
    """Análise via Ghidra headless (no PATH ou portátil no pendrive do lab)."""
    path = _resolve(lab_root, str(args.get("path", "")))
    if err := _require_file(path):
        return err
    analyze = _find_ghidra(lab_root)
    if not analyze:
        return (
            "ERRO: Ghidra (analyzeHeadless) não encontrado. Instale-o no sistema "
            "('sudo apt install ghidra') ou coloque o Ghidra portátil em "
            f"{lab_root / 'tools'} (ex.: ghidra_12.1.3_PUBLIC/) — o módulo detecta "
            "o analyzeHeadless em tools/ghidra*/support/ automaticamente."
        )
    project_dir = lab_root / "projects" / "ghidra"
    project_dir.mkdir(parents=True, exist_ok=True)
    project_name = str(args.get("project", path.stem))
    out = _run(
        [
            analyze, str(project_dir), project_name,
            "-import", str(path),
            "-overwrite",
        ],
        timeout=600,
        env=_ghidra_env(),
    )
    return out or "(sem saída do analyzeHeadless)"


def lab_status_tool(args: dict[str, Any]) -> str:
    """Informa se o lab de vuln research está disponível e onde."""
    from src.lab import find_lab, lab_metadata

    root = find_lab()
    if root is None:
        return (
            "LAB INDISPONÍVEL: o diretório do laboratório (~/ultron-lab) não foi "
            "encontrado. O módulo de pesquisa de vulnerabilidades "
            "(bin_info/check_hardening/disassemble/...) está INDISPONÍVEL. Crie o "
            "lab (mkdir -p ~/ultron-lab com o marcador .ultron-lab) e reinicie a "
            "webui para habilitar."
        )
    meta = lab_metadata(root)
    try:
        stat = __import__("shutil").disk_usage(root)
        free = f"{stat.free // (1024**3)} GiB livres"
    except OSError:
        free = "espaço desconhecido"
    name = meta.get("name", root.name)
    return (
        f"LAB DISPONÍVEL: '{name}' em {root} ({free}). "
        f"Alvos em {root}/targets, achados em {root}/findings, relatórios em {root}/reports. "
        f"As tools de vuln research (bin_info, check_hardening, list_functions, "
        f"find_dangerous_calls, disassemble, search_strings, r2_cmd, ghidra_analyze) "
        f"estão DISPONÍVEIS."
    )


def build_lab_tools(registry: ToolRegistry) -> None:
    """Registra SEMPRE a tool lab_status (detecta o lab dinamicamente)."""
    registry.register(
        Tool(
            name="lab_status",
            description=(
                "Informa se o laboratório de vuln research (~/ultron-lab) está "
                "disponível e onde. O módulo de pesquisa de vulnerabilidades não "
                "catalogadas só fica disponível quando o lab existe — chame esta "
                "tool PRIMEIRO antes de tentar usar bin_info/disassemble/etc."
            ),
            parameters={"type": "object", "properties": {}, "required": []},
            func=lab_status_tool,
        )
    )


def build_research_tools(registry: ToolRegistry, lab_root: Path) -> None:
    """Registra as tools de vuln research (só quando o lab está montado)."""
    lab_root = Path(lab_root)
    registry.register(
        Tool(
            name="bin_info",
            description=(
                "Análise estática básica de um binário do lab: tipo/arquitetura "
                "(file), header ELF (readelf -h), bibliotecas vinculadas (NEEDED) e "
                "se está stripped. Primeiro passo antes de qualquer análise profunda."
            ),
            parameters={"type": "object", "properties": {"path": {"type": "string", "description": "Caminho do binário (relativo ao lab ou absoluto)."}}, "required": ["path"]},
            func=lambda a, lr=lab_root: bin_info_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="check_hardening",
            description=(
                "Verifica mitigações de segurança de um binário do lab: NX, PIE, "
                "RELRO, stack canary, FORTIFY e RPATH/RUNPATH. Binários com poucas "
                "mitigações são alvos mais fáceis para exploração (RCE/shell)."
            ),
            parameters={"type": "object", "properties": {"path": {"type": "string", "description": "Caminho do binário (relativo ao lab ou absoluto)."}}, "required": ["path"]},
            func=lambda a, lr=lab_root: check_hardening_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="list_functions",
            description=(
                "Lista as funções de um binário do lab (via radare2 afl) com endereço "
                "e tamanho. Use para mapear a superfície de ataque e achar funções de "
                "interesse antes de desassemblar."
            ),
            parameters={"type": "object", "properties": {"path": {"type": "string"}, "limit": {"type": "integer", "description": "Máx. de funções a listar (default 100)."}}, "required": ["path"]},
            func=lambda a, lr=lab_root: list_functions_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="find_dangerous_calls",
            description=(
                "Procura IMPORTS de funções perigosas num binário do lab (system, "
                "exec*, popen, strcpy, sprintf, gets, scanf, memcpy, etc.) — fontes "
                "clássicas de RCE/overflow. Retorna as chamadas suspeitas para "
                "inspeção via disassemble."
            ),
            parameters={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            func=lambda a, lr=lab_root: find_dangerous_calls_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="disassemble",
            description=(
                "Desassembla uma função ou endereço de um binário do lab (via "
                "radare2). Use target='main'/'sym.foo' (pdf) ou um endereço '0x...' "
                "(pd N). Essencial para auditar funções suspeitas atrás de um bug."
            ),
            parameters={"type": "object", "properties": {"path": {"type": "string"}, "target": {"type": "string", "description": "Função (main, sym.foo) ou endereço (0x401000)."}, "lines": {"type": "integer", "description": "Nº de instruções (default 40)."}}, "required": ["path", "target"]},
            func=lambda a, lr=lab_root: disassemble_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="search_strings",
            description=(
                "Busca strings num binário do lab por um padrão (regex): format "
                "strings, caminhos, credenciais, comandos. Use para achar inputs "
                "perigosos ou referências a arquivos/rede."
            ),
            parameters={"type": "object", "properties": {"path": {"type": "string"}, "pattern": {"type": "string", "description": "Padrão regex (ex.: '/bin/', '%s', 'passwd')."}, "limit": {"type": "integer", "description": "Máx. de resultados (default 100)."}}, "required": ["path", "pattern"]},
            func=lambda a, lr=lab_root: search_strings_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="r2_cmd",
            description=(
                "Executa um comando radare2 ARBITRÁRIO em modo batch contra um "
                "binário do lab (escape hatch p/ análise avançada: 'axt sym.system' "
                "xrefs, 'iI' info, 'izz' strings, 'afl' funções, 'aaa;pdf @ f' etc.)."
            ),
            parameters={"type": "object", "properties": {"path": {"type": "string"}, "command": {"type": "string", "description": "Comando r2 (ex.: 'axt sym.system')."}}, "required": ["path", "command"]},
            func=lambda a, lr=lab_root: r2_cmd_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="ghidra_analyze",
            description=(
                "Importa e analisa um binário do lab no Ghidra headless (auto-analysis "
                "completa: identifica funções, desassembly, referências). Requer o Ghidra "
                "instalado (no PATH) ou portátil no pendrive (tools/ghidra*/support/); "
                "detecta automaticamente e usa um JDK 21-24 compatível. O projeto fica em "
                "<lab>/projects/ghidra/. Use para análise profunda além do radare2."
            ),
            parameters={"type": "object", "properties": {"path": {"type": "string"}, "project": {"type": "string", "description": "Nome do projeto ghidra (default: nome do arquivo)."}}, "required": ["path"]},
            func=lambda a, lr=lab_root: ghidra_analyze_tool(a, lr),
        )
    )
