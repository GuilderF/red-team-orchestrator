"""Evidência e verificação de achados (redução de falso-positivo).

- capture_evidence: captura a resposta HTTP de uma URL (curl) e salva num
  arquivo em ~/.redteam/evidence/, vinculando-o ao achado na base (campo
  `evidence`). Prova material para o relatório.
- verify_finding: re-verifica um achado determinístico — porta aberta via nmap,
  CVE/nuclei via re-scan do nuclei — e marca o achado como `confirmed` ou
  `refuted` na base. Veredito claro, defensável, sem depender da memória do LLM.
"""

from __future__ import annotations

import datetime
import re
import subprocess
from pathlib import Path
from typing import Any

from src.findings import get_store
from src.tools.registry import Tool, ToolRegistry, extract_host
from src.tools.vuln import parse_nuclei_jsonl

EVIDENCE_DIR = Path.home() / ".redteam" / "evidence"
MAX_OUTPUT = 8000

_OPEN_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open")


def _slug(s: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "_", (s or "").strip()).strip("_").lower()
    return s[:40] or "evidencia"


def _run(cmd: list[str], timeout: int = 300) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        return f"ERRO: comando não encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s) executando {cmd[0]}"
    return (proc.stdout or "") + (proc.stderr or "")


def _persist_verification(store, host: str, title: str, status: str, out: str) -> None:
    """Vincula a saída da verificação como evidência quando o achado é confirmado."""
    if status == "confirmed":
        store.attach_evidence(host, title, "verificação: " + (out or "(sem saída)")[:500])


def capture_evidence_tool(args: dict[str, Any]) -> str:
    url = str(args.get("url", "")).strip()
    if not url:
        return "ERRO: informe 'url'."
    host = str(args.get("host", "")).strip() or extract_host(url)
    title = str(args.get("title", "")).strip()
    out = _run(["curl", "-sS", "-D", "-", "--max-time", "20", url], timeout=30)
    if out.startswith("ERRO:"):
        return out
    body = out[:20000]
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.datetime.now(datetime.UTC).strftime("%Y%m%d_%H%M%S_%f")
    path = EVIDENCE_DIR / f"{ts}_{_slug(host)}_{_slug(title)}.txt"
    path.write_text(
        f"# Evidência HTTP\n# URL: {url}\n# Host: {host}\n# Título: {title or '-'}\n"
        f"# Capturado: {ts}\n\n{body}",
        encoding="utf-8",
    )
    linked = 0
    if host and title:
        linked = get_store().attach_evidence(host, title, str(path))
    head = body[:1000] + ("..." if len(body) > 1000 else "")
    lines = [f"Evidência salva em: {path}"]
    if host and title:
        lines.append(f"Vinculada a {linked} achado(s) na base.")
    lines.append(head)
    return "\n".join(lines)


def verify_finding_tool(args: dict[str, Any]) -> str:
    host = str(args.get("host", "")).strip()
    title = str(args.get("title", "")).strip()
    if not host or not title:
        return "ERRO: informe 'host' e 'title'."
    store = get_store()
    matches = [f for f in store.list_findings(host) if f["title"] == title]
    if not matches:
        return f"ERRO: achado '{title}' em {host} não está na base."
    f = matches[0]
    ftype = f.get("finding_type") or ""
    cve = f.get("cve")
    port = f.get("port")

    if ftype == "open_port" and port:
        out = _run(["nmap", "-sT", "-Pn", "--max-retries", "1", "-p", port, host], timeout=120)
        opened = bool(re.search(rf"{re.escape(port)}/tcp\s+open", out))
        status = "confirmed" if opened else "refuted"
        store.set_status(host, title, status, cve)
        _persist_verification(store, host, title, status, out)
        verdict = "CONFIRMADO (porta ainda aberta)" if opened else "REFUTADO (porta não está mais aberta)"
        return f"Verificação de '{title}' em {host}: {verdict}\n" + out[:800].strip()

    if cve or ftype == "nuclei":
        out = _run(
            ["nuclei", "-u", host, "-tags", "cve", "-jsonl", "-nc", "-duc",
             "-c", "25", "-rl", "150", "-timeout", "10", "-retries", "1"],
            timeout=600,
        )
        findings = parse_nuclei_jsonl(out)
        if findings is not None:
            reappeared = any(
                (x.get("cve") == cve) if cve else (x.get("name") == title)
                for x in findings
            )
        else:
            reappeared = bool(cve) and (cve.upper() in (out or "").upper())
        status = "confirmed" if reappeared else "refuted"
        store.set_status(host, title, status, cve)
        _persist_verification(store, host, title, status, out)
        verdict = "CONFIRMADO (re-detectado)" if reappeared else "REFUTADO (não re-detectado)"
        return f"Verificação de '{title}' em {host}: {verdict}\n" + (out or "(sem saída)")[:800].strip()

    return f"Achado '{title}' (tipo '{ftype}') não tem verificação automática; verifique manualmente."


def build_evidence_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="capture_evidence",
            description=(
                "Captura a resposta HTTP de uma URL (curl) e salva num arquivo em "
                "~/.redteam/evidence/, vinculando-o ao achado (host+title) na base. "
                "Use para documentar um achado com prova material antes de reportar. "
                "Devolve o caminho do arquivo e um trecho do conteúdo."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL a capturar (ex.: 'http://host:8080/admin')."},
                    "host": {"type": "string", "description": "Host do achado (para vincular). Opcional."},
                    "title": {"type": "string", "description": "Título do achado (para vincular). Opcional."},
                },
                "required": ["url"],
            },
            target_arg="url",
            func=capture_evidence_tool,
        )
    )
    registry.register(
        Tool(
            name="verify_finding",
            description=(
                "Re-verifica um achado já registrado para descartar falso-positivo. "
                "Para porta aberta (open_port), re-escaneia a porta via nmap; para "
                "CVE/nuclei, re-roda nuclei (-tags cve) e confere se reaparece. Marca "
                "o achado como 'confirmed' ou 'refuted' na base e devolve o veredito. "
                "Use ANTES de reportar um achado como vulnerabilidade real."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Host do achado."},
                    "title": {"type": "string", "description": "Título EXATO do achado (use list_findings)."},
                },
                "required": ["host", "title"],
            },
            target_arg=None,
            func=verify_finding_tool,
        )
    )
