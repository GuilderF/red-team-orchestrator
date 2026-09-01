"""Tool de recomendação de modelos (cérebro) por hardware do pod.

`suggest_models` devolve os modelos GGUF do catálogo que CABEM na VRAM, ordenados
por prioridade para cybersec ofensivo. Se `vram_gb` for omitido, tenta detectar a
VRAM do pod atual (config.json -> SSH -> nvidia-smi).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from src.model_catalog import CATALOG, render_suggestions, suggest_models
from src.tools.registry import Tool, ToolRegistry

PROJECT = Path(__file__).resolve().parents[2]
CONFIG = PROJECT / "config.json"


def _ssh(ssh_user: str, cmd: str, timeout: int = 60) -> str:
    key = str(Path.home() / ".ssh" / "id_ed25519")
    r = subprocess.run(
        ["ssh", "-tt", "-o", "StrictHostKeyChecking=accept-new", "-o", "LogLevel=ERROR",
         "-o", "ConnectTimeout=15", "-i", key, f"{ssh_user}@ssh.runpod.io"],
        input=cmd + "\nexit\n", capture_output=True, encoding="utf-8", errors="replace",
        timeout=timeout,
    )
    return ((r.stdout or "") + (r.stderr or "")).strip()


def _detect_vram_gb() -> float:
    """Detecta a VRAM do pod atual (config.json -> nvidia-smi)."""
    try:
        cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
        ssh_user = (cfg.get("pod") or {}).get("ssh_user", "").strip()
        if not ssh_user:
            return 0.0
        out = _ssh(ssh_user, "nvidia-smi --query-gpu=memory.total --format=csv,noheader | head -1")
        line = (out.strip().splitlines() or [""])[0]
        num = ""
        for ch in line:
            if ch.isdigit():
                num += ch
            elif num:
                break
        if not num:
            return 0.0
        return round(int(num) / 1024, 1)
    except Exception:  # noqa: BLE001
        return 0.0


def suggest_models_tool(args: dict[str, Any]) -> str:
    """Sugere modelos que cabem na VRAM (auto-detecta o pod se possível)."""
    vram = args.get("vram_gb")
    if vram in (None, "", 0):
        vram = _detect_vram_gb()
    if not vram:
        lines = ["VRAM desconhecida. Catálogo completo (ordem de prioridade):"]
        for m in sorted(CATALOG, key=lambda x: x["priority"]):
            lines.append(
                f"  [{m['priority']}] {m['name']} ({m['size_gb']} GB, "
                f"precisa {m['min_vram_gb']} GB) — {m['note']}"
            )
        return "\n".join(lines)
    return render_suggestions(float(vram), suggest_models(float(vram)))


def build_model_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="suggest_models",
            description=(
                "Sugere modelos GGUF (o 'cérebro' do agente) que CABEM na VRAM do pod, "
                "ordenados por prioridade para cybersec ofensivo. Se 'vram_gb' for "
                "omitido, detecta a VRAM do pod atual automaticamente (via SSH/nvidia-smi). "
                "Use para decidir qual modelo baixar ao re-provisionar com hardware "
                "diferente (ex.: placa de 24GB vs 48GB)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "vram_gb": {
                        "type": "number",
                        "description": "VRAM disponível em GB (opcional; auto-detecta se omitido).",
                    },
                },
                "required": [],
            },
            target_arg=None,
            func=suggest_models_tool,
        )
    )
