"""Migra para um NOVO pod (após indisponibilidade/migração de dados).

Atualiza scripts/podctl.py (POD_ID/SSH_USER) e config.json (pod.id/remote_url)
para o novo pod, e imprime os próximos passos (provision do 70B + coder + túnel).

Uso:
  python3 scripts/migrate_pod.py <novo_pod_id> <novo_ssh_user>
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    if len(sys.argv) < 3:
        sys.exit("uso: python3 scripts/migrate_pod.py <pod_id> <ssh_user>")
    pod_id, ssh_user = sys.argv[1], sys.argv[2]

    p = ROOT / "scripts" / "podctl.py"
    s = p.read_text()
    s = re.sub(r'POD_ID = "[^"]*"', f'POD_ID = "{pod_id}"', s)
    s = re.sub(r'SSH_USER = "[^"]*"', f'SSH_USER = "{ssh_user}"', s)
    p.write_text(s)
    print(f"podctl.py: POD_ID={pod_id}, SSH_USER={ssh_user}")

    cfg_path = ROOT / "config.json"
    cfg = json.loads(cfg_path.read_text())
    cfg.setdefault("pod", {})["id"] = pod_id
    cfg["pod"]["ssh_user"] = ssh_user
    cfg["server"]["remote_url"] = f"https://{pod_id}-8888.proxy.runpod.net"
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n")
    print(f"config.json: remote_url=https://{pod_id}-8888.proxy.runpod.net")

    print("\nPróximos passos (o /workspace é persistente — modelo + start.sh sobrevivem):")
    print(f"  1. python3 scripts/provision_pod.py --ssh-user {ssh_user} --model-id llama-3.3-70b-abliterated")
    print("  2. coder 32B: baixar p/ /tmp + servir na 8889 + abrir o túnel SSH (re-download ~2min)")
    print("  3. python3 scripts/podctl.py up  (se precisar religar o 70B)")


if __name__ == "__main__":
    main()
