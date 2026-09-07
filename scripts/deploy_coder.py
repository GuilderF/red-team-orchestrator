#!/usr/bin/env python3
"""Deploy do coder (Qwen2.5-Coder-32B) no pod, em CPU na porta 8889.

O coder roda em CPU (não cabe na VRAM de 24GB junto com o orquestrador). Baixa o
GGUF para /tmp (disco LOCAL do container — rápido, evita o MooseFS de /workspace)
e sobe o llama-server na 8889, DETACHED (sobrevive ao fechamento do SSH).

Uso:
  python3 scripts/deploy_coder.py --ssh-user <user> [--threads 16] [--ctx 4096]

Depois de subir:
  1. Abra o túnel SSH:  ssh -N -L 8889:localhost:8889 <ssh_user>@<endpoint>
  2. Aponte config.json -> coder.base_url = "http://127.0.0.1:8889"
     (e coder.api_key = a chave impressa abaixo)
"""

from __future__ import annotations

import argparse
import base64
import secrets
import subprocess
import sys
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SSH_KEY = str(Path.home() / ".ssh" / "id_ed25519")

CODER_REPO = "bartowski/Qwen2.5-Coder-32B-Instruct-GGUF"
CODER_FILE = "Qwen2.5-Coder-32B-Instruct-Q4_K_M.gguf"
CODER_URL = f"https://huggingface.co/{CODER_REPO}/resolve/main/{CODER_FILE}"


def log(msg: str) -> None:
    print(msg, flush=True)


def ssh_run(ssh_user: str, remote_cmd: str, timeout: int = 600) -> str:
    cmd = [
        "ssh", "-tt", "-o", "StrictHostKeyChecking=accept-new",
        "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15", "-i", SSH_KEY,
        f"{ssh_user}@ssh.runpod.io",
    ]
    r = subprocess.run(cmd, input=remote_cmd + "\nexit\n", capture_output=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return ((r.stdout or "") + (r.stderr or "")).strip()


def _test(ssh_user: str, cond: str) -> bool:
    return "EXIT_0" in ssh_run(ssh_user, f"{cond}; echo EXIT_$?")


def main() -> int:
    ap = argparse.ArgumentParser(description="Deploy do coder (32B CPU, porta 8889).")
    ap.add_argument("--ssh-user", required=True, help="usuário SSH do pod")
    ap.add_argument("--threads", type=int, default=16, help="threads de CPU do llama-server")
    ap.add_argument("--ctx", type=int, default=4096, help="tamanho de contexto do coder")
    args = ap.parse_args()

    if not Path(SSH_KEY).exists():
        print("ERRO: chave SSH não encontrada em ~/.ssh/id_ed25519")
        return 1

    api_key = secrets.token_hex(24)

    # 1) aria2
    log("[1/4] instalando aria2 ...")
    ssh_run(args.ssh_user,
            "command -v aria2c >/dev/null 2>&1 || (apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq aria2 >/dev/null 2>&1); echo OK",
            timeout=600)

    # 2) baixar coder para /tmp (disco local)
    if _test(args.ssh_user, f"test -f /tmp/{CODER_FILE} && ! test -f /tmp/{CODER_FILE}.aria2"):
        log("[2/4] coder já baixado — pulando.")
    else:
        log("[2/4] baixando coder (19,85GB, disco local /tmp) ...")
        ssh_run(args.ssh_user,
                f"rm -f /tmp/{CODER_FILE} /tmp/{CODER_FILE}.aria2; "
                f"nohup aria2c -x 16 -s 16 --file-allocation=none -d /tmp -o {CODER_FILE} '{CODER_URL}' "
                f"> /tmp/dl_coder.log 2>&1 & echo STARTED",
                timeout=120)
        deadline = time.time() + 1800
        while time.time() < deadline:
            time.sleep(20)
            if _test(args.ssh_user, f"test -f /tmp/{CODER_FILE} && ! test -f /tmp/{CODER_FILE}.aria2"):
                log("      download concluído.")
                break
            pct = ssh_run(args.ssh_user, "grep -oE '[0-9]+%' /tmp/dl_coder.log 2>/dev/null | tail -1 || echo '...'")
            log(f"      baixando... {pct}")
        else:
            log("      ATENÇÃO: download não terminou no tempo limite (continua em background).")

    # 3) start script do coder (detached) + subir
    log("[3/4] subindo coder na 8889 ...")
    start = (
        "#!/bin/bash\n"
        "pkill -f '--port 8889' 2>/dev/null; sleep 2\n"
        f"API_KEY=\"{api_key}\"\n"
        "setsid bash -c \"nohup /workspace/llama.cpp/build/bin/llama-server "
        f"-m /tmp/{CODER_FILE} --host 0.0.0.0 --port 8889 --api-key $API_KEY "
        f"-ngl 0 -c {args.ctx} -t {args.threads} > /tmp/coder8889.log 2>&1 &\"\n"
        "echo started\n"
    )
    b64 = base64.b64encode(start.encode("utf-8")).decode("ascii")
    ssh_run(args.ssh_user,
            f"echo {b64} | base64 -d > /tmp/start_coder.sh; chmod +x /tmp/start_coder.sh; "
            f"bash /tmp/start_coder.sh; sleep 5; tail -3 /tmp/coder8889.log")

    # 4) health check local no pod
    log("[4/4] health check do coder ...")
    ok = _test(args.ssh_user, f"curl -s -m 10 http://127.0.0.1:8889/health | grep -q ok")
    if ok:
        log("      OK: coder respondendo em 127.0.0.1:8889 (no pod).")
    else:
        log("      ATENÇÃO: coder ainda não respondeu (pode estar carregando).")

    print("\n" + "=" * 60)
    print(f"CODER no ar na porta 8889 do pod.")
    print(f"coder.api_key = {api_key}")
    print("=" * 60)
    print("Próximos passos:")
    print("  1. Abra o túnel SSH (use scripts/podctl.py ssh_endpoint p/ descobrir o endpoint):")
    print("     ssh -N -L 8889:localhost:8889 <ssh_user>@<host> -p <port>")
    print('  2. No config.json: coder.base_url = "http://127.0.0.1:8889" e coder.api_key = a chave acima.')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
