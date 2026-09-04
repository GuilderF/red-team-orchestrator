"""Detecção do laboratório de vuln research (diretório local ~/ultron-lab).

O laboratório de pesquisa de vulnerabilidades NÃO catalogadas (0-days / RCE)
vive em ~/ultron-lab (default). O marcador `.ultron-lab` na raiz identifica o
lab; o caminho pode ser sobrescrito no config.json via `lab.mount_point`.
As tools de engenharia reversa são registradas quando o lab é encontrado.
"""

from __future__ import annotations

import json
from pathlib import Path

MARKER = ".ultron-lab"

# Pontos de montagem/diretórios padrão, em ordem de prioridade.
# ~/ultron-lab é o default (lab local). /mnt/ultron-lab e /media*/run/media*
# ficam como fallback para o caso de o operador migrar o lab de volta para um
# pendrive removível.
_DEFAULT_ROOTS = [
    Path.home() / "ultron-lab",
    Path("/mnt/ultron-lab"),
    Path("/media"),
    Path("/run/media"),
]


def _media_subdirs() -> list[Path]:
    """Subdirs de /media e /run/media (onde o udisks2 monta dispositivos)."""
    out: list[Path] = []
    for base in (Path("/media"), Path("/run/media")):
        if not base.is_dir():
            continue
        try:
            for user in base.iterdir():
                if user.is_dir():
                    out.append(user)
        except OSError:
            continue
    return out


def _candidates(config: dict | None) -> list[Path]:
    cands: list[Path] = []
    if config:
        mp = (config.get("lab") or {}).get("mount_point", "")
        if mp:
            cands.append(Path(mp).expanduser())
    cands.extend(_DEFAULT_ROOTS)
    cands.extend(_media_subdirs())
    return cands


def find_lab(config: dict | None = None) -> Path | None:
    """Devolve a raiz do lab montado, ou None se o pendrive não está conectado."""
    seen: set[str] = set()
    for c in _candidates(config):
        c = c.expanduser()
        try:
            key = str(c.resolve())
        except OSError:
            key = str(c)
        if key in seen:
            continue
        seen.add(key)
        try:
            if (c / MARKER).is_file():
                return c
        except OSError:
            # mountpoint órfão (pendrive caiu) — ignora e segue para o próximo.
            continue
    return None


def lab_metadata(root: Path) -> dict:
    """Lê o marcador `.ultron-lab` e devolve os metadados ({} se ausente/ilegível)."""
    try:
        return json.loads((root / MARKER).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
