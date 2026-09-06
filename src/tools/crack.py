"""Ferramentas de quebra de senha (john/hashcat) e geração de wordlist (cewl)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry

_MAX_OUTPUT = 6000
_ROCKYOU = "/usr/share/wordlists/rockyou.txt"


def _run(cmd: list[str], timeout: int = 1200) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
        return (proc.stdout or "") + (proc.stderr or "")
    except FileNotFoundError:
        return f"ERRO: comando não encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s) executando {cmd[0]}"


def _parse_john_show(out: str) -> list[tuple[str, str]]:
    """Extrai user:password da saída de `john --show`."""
    creds: list[tuple[str, str]] = []
    for ln in out.splitlines():
        if ":" in ln and "password hash" not in ln and "0 password" not in ln:
            user, _, pwd = ln.partition(":")
            if pwd.strip() and not pwd.strip().startswith("("):
                creds.append((user.strip(), pwd.strip()))
    return creds


def _parse_hashcat(out: str) -> list[tuple[str, str]]:
    """Extrai hash:password da saída do hashcat (linhas '...:senha')."""
    creds: list[tuple[str, str]] = []
    for ln in out.splitlines():
        if ":" in ln and not ln.startswith(("Session", "Hash.", "Time.", "Speed", "Started")):
            # forma "<hash>:<senha>" ou "<hash>:<senha>:<extra>"
            parts = ln.split(":")
            if len(parts) >= 2 and parts[1].strip():
                creds.append((parts[0][:16], parts[1].strip()))
    return creds


def crack_hash_tool(args: dict[str, Any]) -> str:
    """Quebra hashes de senha via john ou hashcat; grava as credenciais."""
    hash_file = str(args.get("hash_file") or "").strip()
    engine = str(args.get("engine") or "john").strip().lower()
    fmt = str(args.get("format") or "").strip()  # john --format OU hashcat -m
    wordlist = str(args.get("wordlist") or _ROCKYOU).strip()
    if not hash_file or not Path(hash_file).exists():
        return "ERRO: informe 'hash_file' (caminho do arquivo de hashes existente)."

    if engine == "john":
        cmd = ["john", f"--wordlist={wordlist}", f"--format={fmt}", hash_file] if fmt \
            else ["john", f"--wordlist={wordlist}", hash_file]
    elif engine == "hashcat":
        if not fmt:
            return "ERRO: para hashcat informe 'format' como o número do modo (-m), ex.: 1000 (NTLM), 0 (MD5), 1800 (sha512crypt)."
        cmd = ["hashcat", "-m", fmt, hash_file, wordlist, "--force"]
    else:
        return "ERRO: 'engine' deve ser 'john' ou 'hashcat'."

    out = _run(cmd, timeout=1800)
    if out.startswith("ERRO:"):
        return out

    if engine == "john":
        show = _run(["john", "--show", hash_file], timeout=120)
        creds = _parse_john_show(show)
    else:
        creds = _parse_hashcat(out)

    store = get_store()
    recorded = 0
    for u, p in creds:
        fid = store.add_finding(
            "offline", f"Senha quebrada: {u}:{p}",
            finding_type="credential", service="hash", severity="high",
            details=f"engine {engine}, formato {fmt or 'auto'}", source=engine,
        )
        if fid is not None:
            recorded += 1

    lines = [f"{engine}: {len(creds)} senha(s) quebrada(s) — {recorded} gravada(s)."]
    for u, p in creds[:30]:
        lines.append(f"  - {u}:{p}")
    if not creds:
        lines.append("  (nenhuma senha quebrada com essa wordlist)")
    return "\n".join(lines)


def cewl_gen_tool(args: dict[str, Any]) -> str:
    """Gera wordlist customizada a partir do conteúdo de um site (cewl)."""
    url = str(args.get("url") or "").strip()
    depth = str(args.get("depth") or "2").strip()
    min_len = str(args.get("min_length") or "5").strip()
    if not url:
        return "ERRO: informe 'url'."

    host = url.split("//")[-1].split("/")[0]
    outdir = Path.home() / ".redteam" / "wordlists"
    outdir.mkdir(parents=True, exist_ok=True)
    outpath = outdir / f"cewl_{host}.txt"

    out = _run(["cewl", url, "-d", depth, "-m", min_len, "-w", str(outpath)], timeout=900)
    if out.startswith("ERRO:"):
        return out
    words = sum(1 for _ in outpath.open(encoding="utf-8", errors="ignore")) if outpath.exists() else 0
    return f"cewl: {words} palavra(s) extraída(s) de {url} → {outpath}"


def build_crack_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="crack_hash",
            description=(
                "Quebra hashes de senha offline via john (--wordlist) ou hashcat (GPU, "
                "-m <modo>). Passe 'hash_file' (caminho do arquivo de hashes, ex.: saída "
                "do impacket-secretsdump). 'format' = formato john (ex.: 'NT', 'raw-md5') "
                "ou número do modo hashcat (ex.: 1000=NTLM, 0=MD5, 1800=sha512crypt). "
                "wordlist default rockyou.txt. Senhas quebradas são gravadas na base."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "hash_file": {"type": "string", "description": "Caminho do arquivo de hashes."},
                    "engine": {"type": "string", "description": "john (default) ou hashcat."},
                    "format": {"type": "string", "description": "Formato john ou modo hashcat (ex.: NT / 1000)."},
                    "wordlist": {"type": "string", "description": "Caminho da wordlist (default rockyou.txt)."},
                },
                "required": ["hash_file"],
            },
            target_arg=None,
            func=crack_hash_tool,
        )
    )
    registry.register(
        Tool(
            name="cewl_gen",
            description=(
                "Gera uma wordlist CUSTOMIZADA a partir do conteúdo de um site (cewl) — "
                "palavras específicas do alvo (nomes, produtos, jargão) que aumentam a "
                "taxa de acerto de brute force. Grava em ~/.redteam/wordlists/cewl_<host>.txt "
                "e devolve o caminho + contagem."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL do site alvo."},
                    "depth": {"type": "string", "description": "Profundidade de crawl (default 2)."},
                    "min_length": {"type": "string", "description": "Tamanho mínimo da palavra (default 5)."},
                },
                "required": ["url"],
            },
            target_arg="url",
            func=cewl_gen_tool,
        )
    )
