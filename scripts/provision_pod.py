#!/usr/bin/env python3
"""Provisiona um pod RunPod do zero, de forma IDEMPOTENTE (seguro re-rodar).

Faz, via SSH, tudo que faríamos na mão:
  1. instala aria2 (download paralelo);
  2. compila llama.cpp com CUDA (se ainda não compilado);
  3. baixa o modelo GGUF (se ainda não baixado) com HF_TOKEN;
  4. escreve o /workspace/start.sh;
  5. sobe o llama-server na porta 8888 (matando o jupyter do template);
  6. health check no proxy público;
  7. atualiza o config.json (pod.id, ssh_user, remote_url, api_key nova).

Uso:
  python3 scripts/provision_pod.py --ssh-user <user> [--gpu-arch 89]
      [--model-url <url>] [--model-file <nome>]

Requer:
  - chave SSH ~/.ssh/id_ed25519 (já registrada na conta RunPod);
  - token HF em ~/.redteam/hf_token (para o download do modelo).
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SSH_KEY = str(Path.home() / ".ssh" / "id_ed25519")
HF_TOKEN_FILE = Path.home() / ".redteam" / "hf_token"

DEFAULT_MODEL_URL = (
    "https://huggingface.co/unsloth/Qwen3.6-35B-A3B-GGUF/resolve/main/"
    "Qwen3.6-35B-A3B-UD-Q4_K_M.gguf"
)
DEFAULT_MODEL_FILE = "Qwen3.6-35B-A3B-UD-Q4_K_M.gguf"
DEFAULT_MODEL_BYTES = 22134528992
DEFAULT_ARCH = "89"  # sm_89 = Ada (L40S / RTX 4090)

sys.path.insert(0, str(PROJECT))
from src.model_catalog import get_model, render_suggestions, suggest_models  # noqa: E402

UA = "curl/8.0"


def log(msg: str) -> None:
    print(msg, flush=True)


def ssh_run(ssh_user: str, remote_cmd: str, timeout: int = 180) -> str:
    """Roda um comando no pod via proxy SSH (exige PTY + stdin)."""
    cmd = [
        "ssh", "-tt", "-o", "StrictHostKeyChecking=accept-new",
        "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15", "-i", SSH_KEY,
        f"{ssh_user}@ssh.runpod.io",
    ]
    r = subprocess.run(
        cmd, input=remote_cmd + "\nexit\n", capture_output=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )
    return ((r.stdout or "") + (r.stderr or "")).strip()


def _test(ssh_user: str, cond: str) -> bool:
    """Roda `cond` no pod e devolve True se o exit status for 0.

    Usa `echo EXIT_$?` em vez de `&& echo YES || echo NO` porque o proxy SSH
    (PTY) ecoa o comando inteiro, então YES/NO aparecem no eco e
    `.endswith("YES")` nunca casa. `$?` só é expandido na execução, então
    "EXIT_0" só aparece na saída real quando a condição é verdadeira.
    """
    return "EXIT_0" in ssh_run(ssh_user, f"{cond}; echo EXIT_$?")


def read_hf_token() -> str:
    if HF_TOKEN_FILE.exists():
        return HF_TOKEN_FILE.read_text(encoding="utf-8").strip()
    return ""


def pod_id_from(ssh_user: str) -> str:
    """Deriva o pod_id do usuário SSH ({pod_id}-{port_hash})."""
    return ssh_user.split("-")[0]


def proxy_url(pod_id: str) -> str:
    return f"https://{pod_id}-8888.proxy.runpod.net"


def http_code(url: str, key: str) -> str:
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": UA, "Authorization": f"Bearer {key}"}
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return str(r.status)
    except Exception:  # noqa: BLE001
        return "000"


def _parse_vram_mib(s: str) -> int:
    """'46068 MiB' -> 46068; '45 GiB' -> 46080."""
    s = (s or "").strip().upper()
    num = ""
    for ch in s:
        if ch.isdigit():
            num += ch
        else:
            break
    if not num:
        return 0
    n = int(num)
    if "GIB" in s:
        n *= 1024
    return n


def detect_hardware(ssh_user: str) -> dict:
    """Detecta GPU, VRAM e compute capability (sm_XX) via nvidia-smi no pod."""
    out = ssh_run(
        ssh_user,
        "nvidia-smi --query-gpu=name,memory.total,compute_cap --format=csv,noheader 2>/dev/null | head -1 || echo UNKNOWN",
        timeout=60,
    )
    line = (out.strip().splitlines() or [""])[0]
    if not line or "UNKNOWN" in line or "No devices" in line.lower():
        return {"gpu_name": "", "vram_gb": 0.0, "arch": None}
    parts = [p.strip() for p in line.split(",")]
    gpu_name = parts[0] if parts else ""
    vram_mib = _parse_vram_mib(parts[1]) if len(parts) > 1 else 0
    arch = parts[2].replace(".", "").strip() if len(parts) > 2 and parts[2] else None
    if arch == "N/A":
        arch = None
    return {"gpu_name": gpu_name, "vram_gb": round(vram_mib / 1024, 1), "arch": arch}


def remote_b64(content: str) -> str:
    return base64.b64encode(content.encode("utf-8")).decode("ascii")


START_SH = """#!/bin/bash
# start.sh — sobe o llama-server (cerebro) no pod RunPod, porta 8888.
MODEL="${1:-/workspace/%(model_file)s}"
API_KEY="${API_KEY:-%(api_key)s}"
BIN="/workspace/llama.cpp/build/bin/llama-server"
LOG="/tmp/server8888.log"
PORT=8888
CTX=%(ctx)s
REASONING_BUDGET="${REASONING_BUDGET:-%(reasoning_budget)s}"
REASONING_BUDGET_MSG="%(reasoning_budget_msg)s"

pkill -f jupyter-lab 2>/dev/null
pkill -f llama-server 2>/dev/null
sleep 3

nohup "$BIN" \\
  -m "$MODEL" \\
  --host 0.0.0.0 --port "$PORT" \\
  --api-key "$API_KEY" \\
  -ngl 99 \\
  -c "$CTX" \\
  --reasoning-budget "$REASONING_BUDGET" \\
  --reasoning-budget-message "$REASONING_BUDGET_MSG" \\
  --cache-type-k %(cache)s --cache-type-v %(cache)s \\
  > "$LOG" 2>&1 &

echo "started: $MODEL port $PORT (log $LOG)"
"""


def provision(ssh_user: str, model_url: str, model_file: str,
              arch: str, model_bytes: int, api_key: str, model_id: str,
              reasoning_budget: int = 1024, ctx: int = 32768,
              cache: str = "q8_0") -> None:
    pod_id = pod_id_from(ssh_user)
    proxy = proxy_url(pod_id)
    hf = read_hf_token()
    auth_hdr = f"--header=\"Authorization: Bearer {hf}\"" if hf else ""

    # 1) aria2
    log("[1/6] instalando aria2 ...")
    ssh_run(ssh_user, "command -v aria2c >/dev/null 2>&1 || (apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq aria2 >/dev/null 2>&1); echo OK", timeout=600)

    # 2) compilar llama.cpp (se necessário)
    if _test(ssh_user, "test -x /workspace/llama.cpp/build/bin/llama-server"):
        log("[2/6] llama.cpp já compilado — pulando.")
    else:
        log(f"[2/6] compilando llama.cpp (CUDA sm_{arch}) — alguns minutos ...")
        ssh_run(
            ssh_user,
            f"cd /workspace && (test -d llama.cpp || git clone --depth 1 https://github.com/ggml-org/llama.cpp) && "
            f"cd llama.cpp && cmake -B build -DGGML_CUDA=ON -DCMAKE_CUDA_ARCHITECTURES={arch} >/tmp/cmake.log 2>&1 && "
            f"cmake --build build -j$(nproc) --target llama-server >/tmp/make.log 2>&1 && echo BUILD_OK",
            timeout=1800,
        )

    # 3) baixar modelo (se necessário). O aria2c PRÉ-ALOCA o arquivo, então o
    #    tamanho via stat não serve; o sinal correto é a ausência do .aria2.
    have_model = _test(
        ssh_user,
        f"test -f /workspace/{model_file} && ! test -f /workspace/{model_file}.aria2",
    )
    if have_model:
        log("[3/6] modelo já baixado — pulando.")
    else:
        log("[3/6] baixando modelo (~22GB) — pode levar de 5 a 50 min ...")
        ssh_run(
            ssh_user,
            f"mkdir -p /workspace/logs; rm -f /workspace/{model_file} /workspace/{model_file}.aria2; "
            f"nohup aria2c -x 16 -s 16 -d /workspace -o {model_file} {auth_hdr} '{model_url}' > /workspace/logs/dl.log 2>&1 & echo STARTED",
            timeout=120,
        )
        # poll até o .aria2 sumir (download completo) ou timeout (60 min)
        deadline = time.time() + 3600
        while time.time() < deadline:
            time.sleep(30)
            done = _test(
                ssh_user,
                f"test -f /workspace/{model_file} && ! test -f /workspace/{model_file}.aria2",
            )
            if done:
                log("      download concluído.")
                break
            pct = ssh_run(ssh_user, "grep -oE '[0-9]+%' /workspace/logs/dl.log 2>/dev/null | tail -1 || echo '...'")
            log(f"      baixando... {pct}")
        else:
            log("      ATENÇÃO: download não terminou no tempo limite (continua em background no pod).")

    # 4) escrever start.sh
    log("[4/6] escrevendo start.sh ...")
    sh = START_SH % {
        "model_file": model_file,
        "api_key": api_key,
        "reasoning_budget": reasoning_budget,
        "reasoning_budget_msg": "Stop thinking now; provide your tool call or final answer immediately.",
        "ctx": ctx,
        "cache": cache,
    }
    b64 = remote_b64(sh)
    ssh_run(ssh_user, f"echo {b64} | base64 -d > /workspace/start.sh; chmod +x /workspace/start.sh; echo OK")

    # 5) subir o servidor
    log("[5/6] subindo llama-server ...")
    ssh_run(ssh_user, "bash /workspace/start.sh; sleep 3; tail -2 /tmp/server8888.log")

    # 6) health check
    log(f"[6/6] health check em {proxy} ...")
    for _ in range(24):  # ~2 min
        if http_code(f"{proxy}/v1/models", api_key) == "200":
            log(f"      OK: modelo respondendo em {proxy}")
            break
        time.sleep(5)
    else:
        log("      ATENÇÃO: modelo ainda não respondeu (pode estar carregando na VRAM).")

    update_config(pod_id, ssh_user, proxy, api_key, model_file, model_id, reasoning_budget, ctx)
    try:
        (Path.home() / ".redteam" / "heartbeat").write_text(str(time.time()))
    except OSError:
        pass
    log("PRONTO. Pode usar o orquestrador/webui normalmente.")


def update_config(pod_id: str, ssh_user: str, proxy: str, api_key: str,
                  model_file: str, model_id: str, reasoning_budget: int = 1024,
                  ctx: int = 32768) -> None:
    cfg_path = PROJECT / "config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg.setdefault("pod", {})["id"] = pod_id
    cfg["pod"]["ssh_user"] = ssh_user
    cfg["server"]["remote_url"] = proxy
    cfg["server"]["api_key"] = api_key
    cfg["server"]["context_size"] = ctx
    cfg["server"]["reasoning_budget"] = reasoning_budget
    cfg["models"] = {model_id: f"/workspace/{model_file}"}
    cfg["current_model"] = model_id
    cfg_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    log(f"config.json atualizado (pod {pod_id}).")


def main() -> int:
    ap = argparse.ArgumentParser(description="Provisiona um pod RunPod do zero.")
    ap.add_argument("--ssh-user", required=True, help="usuário SSH do pod (ex.: zl5w04rpocet2r-64412303)")
    ap.add_argument("--gpu-arch", default=None, help="arquitetura CUDA (auto-detecta se omitido)")
    ap.add_argument("--model-id", default=None, help="id do catálogo (ex.: qwen3.6-35b-a3b); sem ele, sugere pelo hardware")
    ap.add_argument("--model-url", default=None)
    ap.add_argument("--model-file", default=DEFAULT_MODEL_FILE)
    ap.add_argument("--model-bytes", type=int, default=None)
    ap.add_argument("--reasoning-budget", type=int, default=1024,
                    help="teto de tokens de raciocínio do llama-server (mata o loop de thinking)")
    args = ap.parse_args()

    if not Path(SSH_KEY).exists():
        print("ERRO: chave SSH não encontrada em ~/.ssh/id_ed25519")
        return 1

    # 0) detectar hardware
    log("[0/6] detectando hardware do pod ...")
    hw = detect_hardware(args.ssh_user)
    if hw["gpu_name"]:
        log(f"      GPU: {hw['gpu_name']} | VRAM: {hw['vram_gb']} GB | sm_{hw['arch']}")
    else:
        log("      (nvidia-smi indisponível — assumindo defaults)")
    arch = args.gpu_arch or hw["arch"] or DEFAULT_ARCH

    # escolher o modelo
    model_url = args.model_url
    model_file = args.model_file
    model_bytes = args.model_bytes
    model_id = "qwen3.6-35b-a3b"
    ctx = 32768
    cache = "q8_0"
    if args.model_id:
        m = get_model(args.model_id)
        if not m:
            print(f"ERRO: modelo '{args.model_id}' não está no catálogo.")
            return 1
        model_url, model_file = m["url"], m["file"]
        model_bytes = m["size_bytes"]
        model_id = m["id"]
        ctx = m.get("ctx", 32768)
        cache = m.get("cache", "q8_0")
        log(f"      modelo: {m['name']} ({m['size_gb']} GB, ctx {ctx}, cache {cache})")
    elif not model_url:
        vram = hw["vram_gb"] if hw["vram_gb"] else 99.0
        sugg = suggest_models(vram)
        print(render_suggestions(vram, sugg))
        if not sugg:
            print("ERRO: nenhum modelo do catálogo cabe nesta VRAM; use --model-url.")
            return 1
        top = sugg[0]
        model_url, model_file = top["url"], top["file"]
        model_bytes = top["size_bytes"]
        model_id = top["id"]
        ctx = top.get("ctx", 32768)
        cache = top.get("cache", "q8_0")
        log(f"      usando o melhor que cabe: {top['name']}")
    else:
        model_bytes = model_bytes or DEFAULT_MODEL_BYTES

    api_key = secrets.token_hex(24)
    try:
        provision(
            args.ssh_user, model_url, model_file,
            arch, model_bytes or 0, api_key, model_id,
            reasoning_budget=args.reasoning_budget,
            ctx=ctx,
            cache=cache,
        )
    except subprocess.TimeoutExpired as e:
        print(f"ERRO: timeout de SSH ({e})")
        return 1
    except Exception as e:  # noqa: BLE001
        print(f"ERRO: {e}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
