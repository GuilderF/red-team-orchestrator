"""Scan de vulnerabilidade totalmente automático.

UMA chamada faz: nmap -sV (detecta serviço+versão) -> mapeia cada serviço para
os CVEs conhecidos da base LOCAL (query_by_product) -> confirma os candidatos
via nuclei (-id) -> grava os achados CONFIRMADOS na base. O LLM não encadeia
nada: é autonomia total do fingerprint até a confirmação.
"""

from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from src.cve_db import query_by_product
from src.tools.registry import Tool, ToolRegistry
from src.tools.vuln import record_nuclei_findings, run_nuclei

MAX_OUTPUT = 8000

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, None: 4}


def parse_nmap_services(xml_text: str) -> list[dict]:
    """Extrai os serviços ABERTOS (port, protocol, name, product, version) do XML do nmap."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    out: list[dict] = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        svc = port.find("service")
        if svc is None:
            continue
        out.append({
            "port": port.get("portid", ""),
            "protocol": port.get("protocol", ""),
            "name": svc.get("name") or "",
            "product": svc.get("product") or "",
            "version": svc.get("version") or "",
        })
    return out


def _run_nmap(target: str, ports: str | None) -> str:
    cmd = ["nmap", "-sV", "-oX", "-"]
    if ports:
        cmd += ["-p", ports]
    cmd.append(target)
    try:
        proc = subprocess.run(cmd, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=600)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""
    return (proc.stdout or "").strip()


def auto_vuln_scan_tool(args: dict[str, Any]) -> str:
    target = str(args.get("target") or "").strip()
    if not target:
        return "ERRO: informe 'target' (host/IP)."
    ports = str(args.get("ports") or "").strip() or None
    limit = int(args.get("limit", 15) or 15)

    xml_text = _run_nmap(target, ports)
    if not xml_text:
        return "ERRO: nmap não rodou (não instalado ou timeout)."
    services = parse_nmap_services(xml_text)
    if not services:
        return f"auto_vuln_scan: nenhum serviço aberto detectado em {target}."

    # Mapeia cada serviço para CVEs da base local (dedup por CVE).
    candidates: dict[str, dict] = {}
    svc_lines: list[str] = []
    for svc in services:
        product = svc["product"] or svc["name"]
        version = svc["version"] or None
        label = f"{svc['port']}/{svc['protocol']} {product}" + (f" v{version}" if version else "")
        svc_lines.append(label)
        try:
            rows = query_by_product(product, version)
        except FileNotFoundError:
            continue
        for r in rows:
            if r["cve_id"] not in candidates:
                r["_product"] = product
                candidates[r["cve_id"]] = r

    lines = [f"auto_vuln_scan: {len(services)} serviço(s) detectado(s) em {target}:"]
    lines.extend(f"  - {s}" for s in svc_lines)

    if not candidates:
        lines.append("Nenhum CVE candidato mapeado para os serviços/versões detectados.")
        return "\n".join(lines)

    top = sorted(candidates.values(),
                 key=lambda r: (_SEVERITY_ORDER.get(r.get("severity")), -(r.get("cvss") or 0)))[:limit]
    lines.append(f"{len(candidates)} CVE(s) candidato(s); confirmando top {len(top)} via nuclei:")

    ids = ",".join(r["cve_id"] for r in top)
    findings, err = run_nuclei(target, ids=ids)
    confirmed = {f.get("cve") for f in (findings or []) if f.get("cve")}
    recorded = record_nuclei_findings(findings) if findings else 0

    for r in top:
        sev = r.get("severity") or "-"
        tag = "CONFIRMADO" if r["cve_id"] in confirmed else "candidato"
        rng = f" afeta {r['range']}" if r.get("range") else ""
        lines.append(f"  - [{tag}] {r['cve_id']} [{sev}]{rng} ({r['_product']}): {r.get('description','')[:70]}")

    lines.append(
        f"{recorded} achado(s) CONFIRMADO(s) gravado(s) na base. Os 'candidato' podem "
        f"ser aplicáveis mas não têm template nuclei para confirmar."
    )
    if err:
        lines.append(f"(confirmação via nuclei indisponível: {err})")
    return "\n".join(lines)


def build_autovuln_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="auto_vuln_scan",
            description=(
                "Scan de vulnerabilidade TOTALMENTE automático: roda nmap -sV, mapeia "
                "cada serviço/versão para os CVEs conhecidos (base local) e CONFIRMA os "
                "candidatos via nuclei (-id), gravando os confirmados na base — tudo em "
                "UMA chamada, sem passos manuais. Use como PRIMEIRO scan de vuln de um "
                "host (após o nmap de portas). 'ports' opcional (ex.: '22,80,443')."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Host/IP do alvo."},
                    "ports": {"type": "string", "description": "Portas (ex.: '22,80,443'). Opcional."},
                    "limit": {"type": "integer", "description": "Máx. de CVEs a confirmar via nuclei (padrão 15)."},
                },
                "required": ["target"],
            },
            target_arg="target",
            func=auto_vuln_scan_tool,
        )
    )
