#!/usr/bin/env python3
"""Deploy COMPLETO do zero: cria o pod + provisiona os dois modelos.

Uso (de dentro de ~/redteam-orchestrator):
  python3 scripts/deploy_all.py --gpu "NVIDIA GeForce RTX 3090" [--cloud COMMUNITY]

Faz, em sequência:
  1. pod_deploy — cria o pod (GraphQL podFindAndDeployOnDemand) e pega id + ssh_user;
  2. provision_pod.py — baixa o orquestrador (Qwen3-32B-abliterated) + compila
     llama.cpp + sobe na 8888 (GPU);
  3. deploy_coder.py — baixa o coder (Qwen2.5-Coder-32B) + sobe na 8889 (CPU);
  4. atualiza podctl.py (POD_ID/SSH_USER) e imprime os próximos passos.

Requer: API key do RunPod em ~/.redteam/runpod_api_key e chave SSH ~/.ssh/id_ed25519.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from src.tools.pod import DEFAULT_GPU, pod_deploy_tool  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Deploy completo: cria pod + provisiona os 2 modelos.")
    ap.add_argument("--gpu", default=DEFAULT_GPU, help="gpuTypeId (ex.: 'NVIDIA GeForce RTX 3090')")
    ap.add_argument("--cloud", default="COMMUNITY", help="COMMUNITY ou SECURE")
    ap.add_argument("--name", default="redteam-brain")
    ap.add_argument("--skip-coder", action="store_true", help="não sobe o coder (só o orquestrador)")
    args = ap.parse_args()

    print("=== 1/4 criando o pod ===")
    out = pod_deploy_tool({"gpu_type": args.gpu, "cloud_type": args.cloud, "name": args.name})
    print(out)
    m_id = re.search(r"id=(\w+)", out)
    m_ssh = re.search(r"ssh_user=(\S+)", out)
    if not m_id or not m_ssh:
        sys.exit("ERRO: não conseguiu criar o pod (sem GPU disponível?).")
    pod_id, ssh_user = m_id.group(1), m_ssh.group(1)

    pctl = PROJECT / "scripts" / "podctl.py"
    s = pctl.read_text(encoding="utf-8")
    s = re.sub(r'POD_ID = "[^"]*"', f'POD_ID = "{pod_id}"', s)
    s = re.sub(r'SSH_USER = "[^"]*"', f'SSH_USER = "{ssh_user}"', s)
    pctl.write_text(s, encoding="utf-8")
    print(f"podctl.py atualizado: POD_ID={pod_id} SSH_USER={ssh_user}")

    print("\n=== 2/4 provisionando orquestrador (Qwen3-32B-abliterated, GPU 8888) ===")
    r = subprocess.run(
        [sys.executable, str(PROJECT / "scripts" / "provision_pod.py"),
         "--ssh-user", ssh_user, "--model-id", "qwen3-32b-abliterated"],
    )
    if r.returncode != 0:
        sys.exit(f"provision falhou (exit {r.returncode}).")

    if not args.skip_coder:
        print("\n=== 3/4 deploy do coder (Qwen2.5-Coder-32B, CPU 8889) ===")
        r = subprocess.run(
            [sys.executable, str(PROJECT / "scripts" / "deploy_coder.py"), "--ssh-user", ssh_user],
        )
        if r.returncode != 0:
            sys.exit(f"deploy_coder falhou (exit {r.returncode}).")
    else:
        print("\n=== 3/4 pulando coder (--skip-coder) ===")

    print("\n=== 4/4 pronto ===")
    print(f"Orquestrador 32B: https://{pod_id}-8888.proxy.runpod.net")
    print("Coder 32B: abra o túnel SSH (podctl ssh_endpoint) e aponte config.json coder.base_url.")
    print("Reinicie o webui (python3 webui.py) e opere.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
