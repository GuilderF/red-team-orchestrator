#!/usr/bin/env python3
"""Controle do laboratório removível de vuln research (pendrive ULTRONLAB).

Uso (de dentro de ~/redteam-orchestrator):
  python3 scripts/labctl.py status    # lab montado? onde? espaço livre?
  python3 scripts/labctl.py mount     # acha o device pelo LABEL e monta em /mnt/ultron-lab
  python3 scripts/labctl.py umount    # desmonta o lab

O `mount`/`umount` usam sudo via SUDO_ASKPASS (~/.redteam/askpass.sh), igual ao
run_command do orquestrador.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

# Permite rodar como `python3 scripts/labctl.py` sem instalar o pacote: põe a
# raiz do projeto (~/redteam-orchestrator) no sys.path para `import src`.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

LABEL = "ULTRONLAB"
MOUNT_POINT = Path("/mnt/ultron-lab")
ASKPASS = Path.home() / ".redteam" / "askpass.sh"


def _run(cmd: list[str], timeout: int = 60) -> tuple[int, str]:
    r = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()


def _sudo(args: list[str]) -> tuple[int, str]:
    env = {**os.environ, "SUDO_ASKPASS": str(ASKPASS)}
    return _run(["/usr/bin/sudo", "-A", *args])


def _find_device() -> str | None:
    """Devolve o device do pendrive (ex.: /dev/sda) pelo LABEL, ou None."""
    code, out = _run(["blkid", "-L", LABEL])
    if code == 0 and out.strip():
        return out.strip().split()[0]
    # Fallback: procurar no lsblk por LABEL == ULTRONLAB
    code, out = _run(["lsblk", "-o", "NAME,LABEL", "-n"])
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[1] == LABEL:
            return "/dev/" + parts[0]
    return None


def cmd_status() -> None:
    from src.lab import find_lab, lab_metadata

    root = find_lab()
    if root is None:
        print("Lab DESCONECTADO (pendrive não montado).")
        dev = _find_device()
        print(f"Device do pendrive detectado: {dev or 'não detectado'}.")
        if dev:
            print(f"Para montar: python3 scripts/labctl.py mount")
        sys.exit(1)
    meta = lab_metadata(root)
    import shutil
    try:
        free = shutil.disk_usage(root).free // (1024**3)
    except OSError:
        free = -1
    print(f"Lab CONECTADO: '{meta.get('name', 'ultron-lab')}' em {root} ({free} GiB livres).")


def cmd_mount() -> None:
    dev = _find_device()
    if not dev:
        print("ERRO: não achei o pendrive ULTRONLAB. Está conectado?")
        sys.exit(1)
    try:
        already = (MOUNT_POINT / ".ultron-lab").is_file()
    except OSError:
        # Mountpoint órfão (device caiu e reconectou em outro nome): limpa antes.
        already = False
        _sudo(["umount", "-l", str(MOUNT_POINT)])
    if already:
        print(f"Já montado em {MOUNT_POINT}.")
        sys.exit(0)
    code, out = _sudo(["mkdir", "-p", str(MOUNT_POINT)])
    if code != 0:
        print(f"ERRO ao criar {MOUNT_POINT}: {out}")
        sys.exit(1)
    code, out = _sudo(["mount", dev, str(MOUNT_POINT)])
    if code != 0:
        print(f"ERRO ao montar {dev}: {out}")
        sys.exit(1)
    _sudo(["chown", f"{os.getenv('USER', 'root')}:{os.getenv('USER', 'root')}", str(MOUNT_POINT)])
    print(f"Montado {dev} em {MOUNT_POINT}.")


def cmd_umount() -> None:
    if not (MOUNT_POINT / ".ultron-lab").is_file():
        print("Lab já está desmontado.")
        sys.exit(0)
    code, out = _sudo(["umount", str(MOUNT_POINT)])
    if code != 0:
        print(f"ERRO ao desmontar: {out}")
        sys.exit(1)
    print("Desmontado.")


def main() -> None:
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    {"status": cmd_status, "mount": cmd_mount, "umount": cmd_umount}.get(action, cmd_status)()


if __name__ == "__main__":
    main()
