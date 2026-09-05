"""Roteamento global de tráfego via Tor (torsocks/proxychains4) para OPSEC.

Quando ativado, todo subprocesso (nmap, curl, sqlmap, nuclei, hydra, run_command,
etc.) é prefixado com o wrapper (torsocks preferido, proxychains4 fallback),
roteando o tráfego TCP pelo SOCKS5 do Tor (127.0.0.1:9050) via LD_PRELOAD.

Pré-requisito: `tor` instalado e rodando (sudo apt install tor && sudo systemctl
start tor). O wrapper pode ser `torsocks` OU `proxychains4` (o proxychains4 já
vem no Kali; se usar ele, o /etc/proxychains4.conf precisa apontar para 9050).

Limitações:
- NÃO atravessa `sudo` (o sudo remove o LD_PRELOAD por segurança).
- Binários estáticos não são afetados pelo LD_PRELOAD.
"""

from __future__ import annotations

import shutil
import subprocess as _subprocess
from typing import Any

_orig_run = _subprocess.run
_tor_on = False
_WRAPPER: str | None = None  # caminho do wrapper (torsocks ou proxychains4)
_TOR_SOCKS = "127.0.0.1:9050"


def _resolve_wrapper() -> str | None:
    """Devolve o caminho do torsocks (preferido) ou proxychains4, ou None."""
    for w in ("torsocks", "proxychains4"):
        p = shutil.which(w)
        if p:
            return p
    return None


def tor_available() -> bool:
    """True se o tor e um wrapper (torsocks/proxychains4) estão instalados."""
    return shutil.which("tor") is not None and _resolve_wrapper() is not None


def is_tor_on() -> bool:
    return _tor_on


def _wrap_cmd(cmd: Any) -> Any:
    if _tor_on and isinstance(cmd, (list, tuple)) and cmd and _WRAPPER:
        first = str(cmd[0])
        # não prefixa em cima de torsocks/proxychains; sudo não propaga o LD_PRELOAD.
        if first not in ("torsocks", "proxychains4", "sudo"):
            return [_WRAPPER] + list(cmd)
    return cmd


def _patched_run(cmd, *args, **kwargs):
    if _tor_on:
        cmd = _wrap_cmd(cmd)
    return _orig_run(cmd, *args, **kwargs)


def set_tor_mode(on: bool) -> str:
    """Ativa/desativa o roteamento via Tor (prefixa o wrapper nos subprocessos)."""
    global _tor_on, _WRAPPER
    if on:
        if shutil.which("tor") is None:
            return "ERRO: tor não instalado (instale: sudo apt install tor)."
        _WRAPPER = _resolve_wrapper()
        if _WRAPPER is None:
            return "ERRO: torsocks/proxychains4 não instalados (instale: sudo apt install torsocks)."
    _tor_on = on
    if on:
        _subprocess.run = _patched_run
    else:
        _subprocess.run = _orig_run
    estado = "ATIVADO" if on else "DESATIVADO"
    wrapper_name = (_WRAPPER or "?").split("/")[-1]
    extra = f" via {wrapper_name} → {_TOR_SOCKS}" if on else ""
    return f"Tráfego via Tor {estado}{extra}."
