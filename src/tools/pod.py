"""Tools de gerenciamento do pod RunPod (deploy/status/stop/resume).

O agente usa estas tools para gerir o PRÓPRIO pod — subir (deploy do zero),
checar status, pausar (economia) e religar — sem o operador tocar no painel.
Fala direto com a GraphQL do RunPod (o mesmo backend do npx @runpod/mcp-server,
mas sem dependência de Node).

Requer a API key em ~/.redteam/runpod_api_key (perm 600).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from src.tools.registry import Tool, ToolRegistry

GRAPHQL_URL = "https://api.runpod.io/graphql"
UA = "curl/8.0"  # Cloudflare bloqueia o UA padrão do urllib
API_KEY_FILE = Path.home() / ".redteam" / "runpod_api_key"

DEFAULT_GPU = "NVIDIA GeForce RTX 3090"
DEFAULT_IMAGE = "runpod/pytorch:2.2.0-py3.10-cuda12.1.1-devel-ubuntu22.04"


def _key() -> str:
    return API_KEY_FILE.read_text(encoding="utf-8").strip() if API_KEY_FILE.exists() else ""


def _graphql(query: str) -> dict:
    key = _key()
    if not key:
        return {"errors": [{"message": "chave RunPod não encontrada em ~/.redteam/runpod_api_key"}]}
    req = urllib.request.Request(
        GRAPHQL_URL,
        data=json.dumps({"query": query}).encode(),
        headers={"User-Agent": UA, "Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return {"errors": [{"message": f"HTTP {e.code}"}]}


def _err(d: dict) -> str:
    return (d.get("errors") or [{}])[0].get("message", "erro desconhecido")


def pod_status_tool(args: dict[str, Any]) -> str:
    pod_id = str(args.get("pod_id") or "").strip()
    if not pod_id:
        return "ERRO: informe 'pod_id'."
    d = _graphql(f'query {{ pod(input: {{podId: "{pod_id}"}}) {{ desiredStatus }} }}')
    pod = (d.get("data") or {}).get("pod")
    if not pod:
        return f"ERRO ao consultar: {_err(d)}"
    return f"pod {pod_id}: {pod.get('desiredStatus') or '?'}"


def pod_deploy_tool(args: dict[str, Any]) -> str:
    gpu = str(args.get("gpu_type") or DEFAULT_GPU).strip()
    name = str(args.get("name") or "redteam-brain").strip()
    cloud = str(args.get("cloud_type") or "COMMUNITY").strip().upper()
    image = str(args.get("image") or DEFAULT_IMAGE).strip()
    r = _deploy_pod(gpu=gpu, cloud=cloud, name=name, image=image)
    if r is None:
        return "ERRO ao criar pod (sem GPU disponível? chave válida?)."
    pid, ssh_user = r
    return (
        f"Pod criado: id={pid} | ssh_user={ssh_user} | gpu={gpu} | cloud={cloud}.\n"
        f"Provisione com: python3 scripts/provision_pod.py --ssh-user {ssh_user} --model-id qwen3-32b-abliterated"
    )


def _deploy_pod(gpu: str = DEFAULT_GPU, cloud: str = "COMMUNITY",
                name: str = "redteam-brain", image: str = DEFAULT_IMAGE) -> tuple[str, str] | None:
    """Cria um pod e devolve (pod_id, ssh_user), ou None se falhar."""
    q = f'''mutation {{
      podFindAndDeployOnDemand(input: {{
        name: "{name}",
        imageName: "{image}",
        gpuTypeId: "{gpu}",
        cloudType: {cloud},
        gpuCount: 1,
        containerDiskInGb: 30,
        volumeInGb: 50,
        ports: "8888/http,8889/http",
        startSsh: true
      }}) {{ id machine {{ podHostId }} }}
    }}'''
    d = _graphql(q)
    pod = (d.get("data") or {}).get("podFindAndDeployOnDemand") or {}
    pid = pod.get("id")
    if not pid:
        return None
    ssh_user = (pod.get("machine") or {}).get("podHostId") or f"{pid}-?"
    return pid, ssh_user


def pod_stop_tool(args: dict[str, Any]) -> str:
    pod_id = str(args.get("pod_id") or "").strip()
    if not pod_id:
        return "ERRO: informe 'pod_id'."
    d = _graphql(f'mutation {{ podStop(input: {{podId: "{pod_id}"}}) {{ id desiredStatus }} }}')
    pod = (d.get("data") or {}).get("podStop")
    if not pod:
        return f"ERRO ao parar: {_err(d)}"
    return f"pod {pod_id} -> {pod.get('desiredStatus', '?')} (GPU pausada, dados preservados)."


def pod_resume_tool(args: dict[str, Any]) -> str:
    pod_id = str(args.get("pod_id") or "").strip()
    if not pod_id:
        return "ERRO: informe 'pod_id'."
    d = _graphql(f'mutation {{ podResume(input: {{podId: "{pod_id}", gpuCount: 1}}) {{ id desiredStatus }} }}')
    pod = (d.get("data") or {}).get("podResume")
    if not pod:
        return f"ERRO ao iniciar: {_err(d)}"
    return f"pod {pod_id} -> {pod.get('desiredStatus', '?')} (aguarde ficar RUNNING antes de usar)."


def pod_balance_tool(args: dict[str, Any]) -> str:
    """Saldo (crédito) da conta RunPod + queima atual + autonomia estimada."""
    d = _graphql("query { myself { clientBalance currentSpendPerHr spendLimit } }")
    me = (d.get("data") or {}).get("myself")
    if not me:
        return f"ERRO ao consultar saldo: {_err(d)}"
    bal = me.get("clientBalance")
    burn = me.get("currentSpendPerHr")
    limit = me.get("spendLimit")
    lines = []
    if isinstance(bal, (int, float)):
        lines.append(f"Saldo RunPod: ${bal:.2f}")
    else:
        lines.append(f"Saldo RunPod: {bal}")
    if isinstance(burn, (int, float)):
        lines.append(f"Queima atual: ${burn:.2f}/h")
    if isinstance(bal, (int, float)) and isinstance(burn, (int, float)) and burn > 0:
        hours = bal / burn
        lines.append(f"Autonomia nesta queima: ~{hours:.0f}h (~{hours/24:.1f} dias)")
    if limit is not None:
        lines.append(f"Teto (spendLimit): ${limit}")
    return "\n".join(lines)


def pod_provision_tool(args: dict[str, Any]) -> str:
    """Provisiona (baixa modelos + sobe servidores) um pod já criado, em background.

    Roda provision_pod.py (orquestrador, GPU 8888) e deploy_coder.py (coder, CPU
    8889) em sequência, em background — devolve na hora, sem bloquear. O agente
    depois checa o progresso via pod_status / health check.
    """
    ssh_user = str(args.get("ssh_user") or "").strip()
    model_id = str(args.get("model_id") or "qwen3-32b-abliterated").strip()
    with_coder = str(args.get("with_coder") or "true").strip().lower() != "false"
    if not ssh_user:
        return "ERRO: informe 'ssh_user' (o retornado por pod_deploy)."

    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    cmd = (
        f"cd {root} && python3 scripts/provision_pod.py --ssh-user {ssh_user} "
        f"--model-id {model_id}"
    )
    if with_coder:
        cmd += f" && python3 scripts/deploy_coder.py --ssh-user {ssh_user}"
    log = f"/tmp/pod_provision_{ssh_user.split('-')[0]}.log"
    with open(log, "w") as f:
        subprocess.Popen(["bash", "-c", cmd], stdout=f, stderr=f)
    return (
        f"Provisionamento iniciado em background (log: {log}).\n"
        f"Orquestrador {model_id} na 8888 + coder na 8889. Acompanhe com pod_status e o health check."
    )


def build_pod_tools(registry: ToolRegistry) -> None:
    registry.register(Tool(
        name="pod_status",
        description="Estado do pod RunPod (RUNNING/EXITED/...). Informe 'pod_id'.",
        parameters={"type": "object", "properties": {"pod_id": {"type": "string"}}, "required": ["pod_id"]},
        target_arg=None, func=pod_status_tool,
    ))
    registry.register(Tool(
        name="pod_deploy",
        description=(
            "Cria (deploy) um pod RunPod novo do zero e devolve id + ssh_user. "
            "'gpu_type' (ex.: 'NVIDIA GeForce RTX 3090', 'NVIDIA RTX A6000'), "
            "'cloud_type' (COMMUNITY/SECURE), 'name' e 'image' (imagem docker) opcionais. "
            "Depois do deploy, rode provision_pod.py para baixar o modelo e subir o servidor."
        ),
        parameters={"type": "object", "properties": {
            "gpu_type": {"type": "string"}, "cloud_type": {"type": "string"},
            "name": {"type": "string"}, "image": {"type": "string"},
        }, "required": []},
        target_arg=None, func=pod_deploy_tool,
    ))
    registry.register(Tool(
        name="pod_stop",
        description="Pausa o pod RunPod (para a GPU; economiza custo; dados em /workspace preservados). Informe 'pod_id'.",
        parameters={"type": "object", "properties": {"pod_id": {"type": "string"}}, "required": ["pod_id"]},
        target_arg=None, func=pod_stop_tool,
    ))
    registry.register(Tool(
        name="pod_resume",
        description="Religa o pod RunPod pausado (retoma a GPU). Informe 'pod_id'.",
        parameters={"type": "object", "properties": {"pod_id": {"type": "string"}}, "required": ["pod_id"]},
        target_arg=None, func=pod_resume_tool,
    ))
    registry.register(Tool(
        name="pod_balance",
        description=(
            "Consulta o SALDO (crédito) da conta RunPod + a queima atual por hora + "
            "a autonomia estimada (saldo / queima). Use para saber quanto de crédito "
            "resta e se vale pausar o pod. Não precisa de argumentos."
        ),
        parameters={"type": "object", "properties": {}, "required": []},
        target_arg=None, func=pod_balance_tool,
    ))
    registry.register(Tool(
        name="pod_provision",
        description=(
            "Provisiona um pod JÁ criado: baixa os modelos e sobe o orquestrador "
            "(GPU 8888) + o coder (CPU 8889) em background. Use depois de pod_deploy. "
            "'ssh_user' (obrigatório) é o retornado por pod_deploy; 'model_id' default "
            "'qwen3-32b-abliterated'; 'with_coder'=false pula o coder."
        ),
        parameters={"type": "object", "properties": {
            "ssh_user": {"type": "string"},
            "model_id": {"type": "string"},
            "with_coder": {"type": "string"},
        }, "required": ["ssh_user"]},
        target_arg=None, func=pod_provision_tool,
    ))
