#!/usr/bin/env python3
"""Controla o ciclo de vida do pod RunPod (cérebro Qwen3-32B remoto).

Uso (de dentro de ~/redteam-orchestrator):
  python3 scripts/podctl.py status   # estado atual do pod
  python3 scripts/podctl.py up       # start + espera RUNNING + religa llama-server + health check
  python3 scripts/podctl.py down     # stop (pausa a GPU para economizar)

Requer a chave da API do RunPod em ~/.redteam/runpod_api_key (perm 600).
Onde pegar: console RunPod -> Settings -> API Keys -> Create.
"""

from __future__ import annotations

import json, os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

POD_ID = os.environ.get("RUNPOD_POD_ID", "<RUNPOD_POD_ID>")  # defina no ambiente
SSH_USER = os.environ.get("RUNPOD_SSH_USER", "<RUNPOD_SSH_USER>")  # defina no ambiente
SSH_KEY = str(Path.home() / ".ssh" / "id_ed25519")
API_KEY_FILE = Path.home() / ".redteam" / "runpod_api_key"
GRAPHQL_URL = "https://api.runpod.io/graphql"
PROXY = f"https://{POD_ID}-8888.proxy.runpod.net"
UA = "curl/8.0"  # Cloudflare na frente do RunPod bloqueia o UA padrão do urllib


def runpod_key() -> str:
    if not API_KEY_FILE.exists():
        sys.exit(
            f"ERRO: chave do RunPod não encontrada em {API_KEY_FILE}.\n"
            f"      Cole sua API key lá (Settings -> API Keys) e rode de novo."
        )
    key = API_KEY_FILE.read_text().strip()
    if not key:
        sys.exit(f"ERRO: {API_KEY_FILE} está vazio. Cole sua API key lá.")
    return key


def model_key() -> str:
    cfg = json.loads((Path.home() / "redteam-orchestrator" / "config.json").read_text())
    return cfg["server"].get("api_key", "")


def _request(url: str, payload: dict | None = None, key: str | None = None) -> bytes:
    headers = {"User-Agent": UA}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    data = json.dumps(payload).encode() if payload is not None else None
    if data is not None:
        # Sem este header o RunPod interpreta o corpo como form-urlencoded e
        # responde HTTP 400 — a chave estar vazia antes mascarava o bug.
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def graphql(query: str) -> dict:
    raw = _request(GRAPHQL_URL, {"query": query}, key=runpod_key())
    return json.loads(raw.decode())


def pod_status() -> str:
    try:
        d = graphql(f'query {{ pod(input: {{podId: "{POD_ID}"}}) {{ desiredStatus }} }}')
        pod = (d.get("data") or {}).get("pod")
        return (pod or {}).get("desiredStatus") or "?"
    except urllib.error.HTTPError as e:
        return f"erro HTTP {e.code} (chave inválida?)"
    except Exception as e:  # noqa: BLE001
        return f"erro: {e}"


def http_code(url: str, key: str) -> str:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Authorization": f"Bearer {key}"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return str(r.status)
    except Exception:  # noqa: BLE001
        return "000"


def ssh_endpoint() -> tuple[str, int] | None:
    """Devolve (ip, porta) do SSH TCP direto do pod (público, porta 22).

    O gateway ssh.runpod.io às vezes fica fora; o SSH TCP direto (IP + porta
    pública do pod) é mais confiável. Devolve None se não houver endpoint.
    """
    try:
        d = graphql(
            f'query {{ pod(input: {{podId: "{POD_ID}"}}) {{ runtime {{ ports {{ '
            f'ip publicPort privatePort isIpPublic type }} }} }} }}'
        )
        pod = ((d.get("data") or {}).get("pod") or {})
        ports = (pod.get("runtime") or {}).get("ports", [])
        for p in ports:
            if p.get("type") == "tcp" and p.get("privatePort") == 22 and p.get("isIpPublic"):
                return str(p["ip"]), int(p["publicPort"])
    except Exception:  # noqa: BLE001 — sem endpoint direto, volta pro gateway
        return None
    return None


def ssh_run(remote_cmd: str) -> str:
    """Roda um comando no pod via SSH (prefere TCP direto; cai pro gateway).

    O proxy do RunPod abre um shell interativo e IGNORA o comando passado como
    argumento; a forma confiável é alimentar o comando via stdin (+ 'exit').
    """
    ep = ssh_endpoint()
    if ep:
        ip, port = ep
        target = ["-p", str(port), f"root@{ip}"]
    else:
        target = [f"{SSH_USER}@ssh.runpod.io"]
    cmd = [
        "ssh", "-tt", "-o", "StrictHostKeyChecking=accept-new",
        "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15", "-i", SSH_KEY,
        *target,
    ]
    r = subprocess.run(
        cmd, input=remote_cmd + "\nexit\n", capture_output=True, encoding="utf-8", errors="replace", timeout=90
    )
    return ((r.stdout or "") + (r.stderr or "")).strip()


def cmd_up() -> None:
    print(f"[1/4] iniciando o pod {POD_ID} ...")
    resumed = False
    for attempt in range(1, 6):
        try:
            # RunPod renomeou podStart -> podResume (novo schema GraphQL).
            d = graphql(f'mutation {{ podResume(input: {{podId: "{POD_ID}", gpuCount: 1}}) {{ id desiredStatus }} }}')
            st = ((d.get("data") or {}).get("podResume") or {}).get("desiredStatus", d)
            print(f"      -> {st}")
            resumed = True
            break
        except urllib.error.HTTPError as e:
            err = e.read().decode("utf-8", "replace")[:120] if hasattr(e, "read") else str(e)
            print(f"      tentativa {attempt}/5: HTTP {e.code} ({err}) — sem GPU? retentando em 60s...")
            time.sleep(60)
    if not resumed:
        sys.exit("      ERRO: não conseguiu iniciar o pod (sem GPU disponível? tente mais tarde ou migre).")

    print("[2/4] aguardando o pod ficar RUNNING ...")
    for i in range(36):
        s = pod_status()
        if s == "RUNNING":
            print(f"      RUNNING (após ~{i * 10}s).")
            break
        time.sleep(10)
    else:
        print("      ATENÇÃO: não ficou RUNNING a tempo — veja o painel.")

    print("[3/4] religando o llama-server (start.sh) ...")
    for attempt in (1, 2, 3):
        out = ssh_run("bash /workspace/start.sh; sleep 2; tail -2 /tmp/server8888.log")
        if "listening" in out.lower() or "llama-server" in out.lower():
            break
        if attempt < 3:
            time.sleep(5)
    print("\n".join(out.splitlines()[-3:]) or "      (sem saída do SSH)")

    print("[4/4] health check no modelo ...")
    mk = model_key()
    for _ in range(12):
        if http_code(f"{PROXY}/v1/models", mk) == "200":
            print(f"      OK: modelo respondendo em {PROXY}")
            print("Pronto. Pode usar o orquestrador/webui normalmente.")
            return
        time.sleep(5)
    print("      ATENÇÃO: modelo ainda não respondeu (pode estar carregando na VRAM ~30s).")
    print("      Se persistir, rode: ssh -tt " + SSH_USER + "@ssh.runpod.io -i ~/.ssh/id_ed25519")


def cmd_down() -> None:
    print(f"parando o pod {POD_ID} ...")
    try:
        d = graphql(f'mutation {{ podStop(input: {{podId: "{POD_ID}"}}) {{ id desiredStatus }} }}')
        st = ((d.get("data") or {}).get("podStop") or {}).get("desiredStatus", d)
        print(f"      -> {st}")
    except urllib.error.HTTPError as e:
        sys.exit(f"      ERRO: HTTP {e.code} ao parar.")
    print("GPU pausada (economia de $0.74/h). Modelo/binários/start.sh ficam em /workspace.")


def cmd_status() -> None:
    print(f"pod {POD_ID}: {pod_status()}")


def cmd_create() -> None:
    """Cria um POD NOVO (podFindAndDeployOnDemand) e devolve id + ssh_user."""
    gpu = sys.argv[2] if len(sys.argv) > 2 else "NVIDIA GeForce RTX 3090"
    print(f"criando pod com GPU '{gpu}' ...")
    q = f'''mutation {{
      podFindAndDeployOnDemand(input: {{
        name: "redteam-brain",
        imageName: "runpod/pytorch:2.2.0-py3.10-cuda12.1.1-devel-ubuntu22.04",
        gpuTypeId: "{gpu}",
        cloudType: COMMUNITY,
        gpuCount: 1,
        containerDiskInGb: 30,
        volumeInGb: 50,
        ports: "8888/http,8889/http",
        startSsh: true
      }}) {{ id machine {{ podHostId }} }}
    }}'''
    try:
        d = graphql(q)
    except urllib.error.HTTPError as e:
        sys.exit(f"ERRO: HTTP {e.code} ao criar (chave válida? GPU disponível?).")
    pod = (d.get("data") or {}).get("podFindAndDeployOnDemand") or {}
    pid = pod.get("id")
    if not pid:
        sys.exit(f"ERRO: não criou. Resposta: {d}")
    ssh_user = (pod.get("machine") or {}).get("podHostId") or f"{pid}-?"
    print(f"pod criado: {pid} | ssh_user: {ssh_user}")
    print(f"  python3 scripts/provision_pod.py --ssh-user {ssh_user} --model-id qwen3-32b-abliterated")


def main() -> None:
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    {"up": cmd_up, "down": cmd_down, "status": cmd_status, "create": cmd_create}.get(action, cmd_status)()


if __name__ == "__main__":
    main()
