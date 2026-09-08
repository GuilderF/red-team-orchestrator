#!/usr/bin/env python3
"""Interface web (estilo Ultron) para o orquestrador de red team.

Servidor HTTP stdlib + SSE: o navegador recebe os eventos do agente em tempo
real (pensamentos, chamadas de ferramenta, resultados, estado do gate) e
renderiza um dashboard com estética Ultron.

Uso:
    python3 webui.py            # sobe em http://127.0.0.1:9000
    ULTRON_PORT=9090 python3 webui.py
"""

from __future__ import annotations

import json
import datetime
import os
import queue
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from src.gate import AuthorizationGate, GateError
from src.llm import LLMClient, LLMError
from src.orchestrator import Orchestrator
from src.roe import ROE_SYSTEM_PROMPT
from src import tor
from src.findings import get_store
from src.checkpoint import clear_checkpoint, load_checkpoint, save_checkpoint
from src.mission_log import MissionLogger
from src.observability import estimate_cost
from src.targets import build_targets_tools
from src.tools.network import build_network_tools
from src.tools.batch import build_batch_tools
from src.tools.registry import ToolRegistry
from src.tools.system import build_system_tools
from src.tools.cve import build_cve_tools
from src.tools.creds import build_creds_tools
from src.tools.autovuln import build_autovuln_tools
from src.tools.findings import build_findings_tools
from src.tools.inventory import build_inventory_tools
from src.tools.models import build_model_tools
from src.tools.msf import build_msf_tools
from src.tools.vuln import build_vuln_tools
from src.tools.evidence import build_evidence_tools
from src.tools.plan import build_plan_tools
from src.tools.post import build_post_tools
from src.memory import archive_current_findings, build_memory_tools
from src.playbooks import build_playbooks_tools
from src.tools.windows import build_windows_tools
from src.tools.webapp import build_webapp_tools
from src.tools.crack import build_crack_tools
from src.tools.osint import build_osint_tools
from src.tools.shodan import build_shodan_tools
from src.tools.ghdb import build_ghdb_tools
from src.tools.exploit import build_exploit_tools
from src.tools.attack import build_attack_tools
from src.tools.pod import build_pod_tools
from src.tools.llm_redteam import build_llm_redteam_tools
from src.lessons import build_lessons_tools
from src.tools.variant import build_variant_tools
from src.subagent import build_agent_tools
from src.rag import build_rag_tools
from src.worker import Worker, build_worker_tools
from src.lab import find_lab
from src.tools.research import build_lab_tools, build_research_tools
from src.tools.fuzz import build_fuzz_tools

ROOT = Path(__file__).resolve().parent


def _index_html() -> bytes:
    # Lido a cada requisição para permitir editar web/index.html sem reiniciar o servidor.
    return (ROOT / "web" / "index.html").read_text(encoding="utf-8").encode("utf-8")


class EventBus:
    """Pub/sub thread-safe de eventos (JSON) para os clientes SSE."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subs: list[queue.Queue] = []

    def publish(self, event: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=2000)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)


class StreamingLLM:
    """Wraps LLMClient para SEMPRE streamar os deltas via on_delta."""

    def __init__(self, llm: LLMClient, on_delta, on_tokens=None) -> None:
        self._llm = llm
        self._on_delta = on_delta
        self._on_tokens = on_tokens

    def chat_completion(self, messages, tools=None, **kw):
        if self._on_tokens is not None:
            self._on_tokens(max(1, len(json.dumps(messages, ensure_ascii=False)) // 3))
        return self._llm.chat_completion(
            messages, tools=tools, on_delta=self._on_delta, **kw
        )


def _should_auto_resume(auto_resume: bool, resume_count: int, max_resumes: int) -> bool:
    """Decide se a missão deve retomar sozinha após estourar max_steps."""
    return bool(auto_resume) and resume_count < max_resumes


class AgentDriver:
    """Constrói o agente e dirige o fluxo do gate, publicando eventos no bus."""

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus
        cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        self.cfg = cfg
        self.gate = AuthorizationGate()
        self._thinking_mode = True  # modo pensamento: mostra o raciocínio do Qwen3
        self._tor_mode = False  # roteamento via Tor (torsocks) para OPSEC
        self._auto_resume = bool(cfg.get("orchestrator", {}).get("auto_resume", False))
        self._max_resumes = int(cfg.get("orchestrator", {}).get("max_resumes", 3))
        self._resume_count = 0
        self._lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._resumable = False
        self._tokens_used = 0
        self._started_at = 0.0

        remote_url = cfg["server"].get("remote_url", "").strip()
        api_key = cfg["server"].get("api_key", "").strip() or None
        base_url = remote_url or f"http://{cfg['server']['host']}:{cfg['server']['port']}"
        self._remote = bool(remote_url)
        self.base_url = base_url
        self.api_key = api_key
        self.models = cfg.get("models") or {}
        self.current_model = cfg.get("current_model", "")
        self.pod = cfg.get("pod") or {}

        base_llm = LLMClient(base_url=base_url, api_key=api_key)
        coder_llm = None
        coder_cfg = cfg.get("coder") or {}
        if coder_cfg.get("enabled", True) and coder_cfg.get("base_url"):
            coder_llm = LLMClient(base_url=coder_cfg["base_url"], api_key=api_key)
        self._base_llm = base_llm
        self.llm = StreamingLLM(base_llm, self._on_delta, self._on_tokens)

        registry = ToolRegistry(self.gate)
        build_network_tools(registry)
        build_system_tools(registry)
        build_targets_tools(registry)
        build_vuln_tools(registry)
        build_cve_tools(registry, coder_llm=coder_llm, gate=self.gate)
        build_creds_tools(registry)
        build_autovuln_tools(registry)
        build_findings_tools(registry)
        build_msf_tools(registry)
        build_inventory_tools(registry)
        build_model_tools(registry)
        build_batch_tools(registry)
        build_evidence_tools(registry)
        build_plan_tools(registry)
        build_post_tools(registry)
        build_memory_tools(registry)
        build_playbooks_tools(registry)
        build_windows_tools(registry)
        build_webapp_tools(registry)
        build_crack_tools(registry)
        build_osint_tools(registry)
        build_shodan_tools(registry)
        build_ghdb_tools(registry)
        build_exploit_tools(registry)
        build_attack_tools(registry)
        build_pod_tools(registry)
        build_llm_redteam_tools(registry)
        build_lessons_tools(registry)
        build_variant_tools(registry)
        build_agent_tools(registry, base_llm, self.gate, coder_llm=coder_llm)
        build_rag_tools(registry)
        worker = Worker(base_url=f"http://{cfg['worker']['host']}:{cfg['worker']['port']}")
        build_worker_tools(registry, worker)

        # Lab de vuln research: lab_status fica SEMPRE registrada; as tools de
        # engenharia reversa + fuzzing só aparecem quando o lab está montado.
        build_lab_tools(registry)
        lab_root = find_lab(cfg)
        if lab_root is not None:
            build_research_tools(registry, lab_root)
            build_fuzz_tools(registry, lab_root)

        self.registry = registry
        self.orch = Orchestrator(
            llm=self.llm,
            registry=registry,
            system_prompt=self._system_prompt(),
            logger=MissionLogger(
                model=self.current_model,
                config={
                    "max_steps": cfg["orchestrator"]["max_steps"],
                    "temperature": cfg["orchestrator"].get("temperature", 0.0),
                    "max_tokens": cfg["orchestrator"].get("max_tokens", 2048),
                    "context_size": cfg["server"].get("context_size", 16384),
                    "thinking": self._thinking_mode,
                },
            ),
            max_steps=cfg["orchestrator"]["max_steps"],
            max_history_messages=64,
            max_context_tokens=cfg["orchestrator"].get("prompt_budget_tokens", 5500),
            context_size=cfg["server"].get("context_size", 16384),
            max_tokens=cfg["orchestrator"].get("max_tokens", 2048),
            progress=self._on_progress,
            cancel_event=self._cancel_event,
        )

    def _system_prompt(self) -> str:
        if self._remote and not self._thinking_mode:
            return "/no_think\n" + ROE_SYSTEM_PROMPT
        return ROE_SYSTEM_PROMPT

    def set_thinking(self, on: bool) -> None:
        self._thinking_mode = on
        self.orch.system_prompt = self._system_prompt()

    def set_tor(self, on: bool) -> str:
        """Ativa/desativa o roteamento via Tor. Devolve a mensagem de status."""
        msg = tor.set_tor_mode(on)
        self._tor_mode = tor.is_tor_on()
        self.bus.publish({"type": "tor", "on": self._tor_mode, "text": msg})
        return msg

    def set_auto_resume(self, on: bool) -> str:
        """Ativa/desativa a retomada automática ao estourar max_steps."""
        self._auto_resume = on
        self.bus.publish({"type": "autoresume", "on": self._auto_resume})
        return f"Auto-retomada {'ATIVADA' if on else 'DESATIVADA'}."

    # ------------------------------------------------------------------
    # Eventos -> bus
    # ------------------------------------------------------------------
    def _on_delta(self, kind: str, text: str) -> None:
        self.bus.publish({"type": "thought", "kind": kind, "text": text})

    def _on_tokens(self, n: int) -> None:
        self._tokens_used += n

    def _touch_heartbeat(self) -> None:
        now = time.time()
        if now - getattr(self, "_last_hb", 0) < 10:
            return
        self._last_hb = now
        try:
            (Path.home() / ".redteam" / "heartbeat").write_text(str(now))
        except OSError:
            pass

    def _on_progress(self, event: str, detail: str) -> None:
        self._touch_heartbeat()
        if event == "thinking":
            self.bus.publish({"type": "thinking", "detail": detail})
        elif event == "tool_call":
            name, _, args = detail.partition(" ")
            self.bus.publish({"type": "tool_call", "name": name, "args": args.strip()})
        elif event == "tool_result":
            self.bus.publish({"type": "tool_result", "text": detail})
        # "final" é publicado pelo _run (com steps) — não duplicar aqui.

    def _publish_state(self) -> None:
        self.bus.publish(
            {
                "type": "state",
                "state": self.gate.state.value,
                "objective": self.gate.objective,
                "scope": self.gate.scope,
                "resumable": self._resumable,
            }
        )

    # ------------------------------------------------------------------
    # Ações do gate (chamadas pelos endpoints HTTP)
    # ------------------------------------------------------------------
    def declare_objective(self, objective: str) -> dict:
        with self._lock:
            echo = self.gate.declare_objective(objective)
            self._publish_state()
            return {"echo": echo}

    def confirm_objective(self) -> dict:
        with self._lock:
            self.gate.confirm_objective()  # -> RUNNING (escopo removido)
            objective = self.gate.objective
            archive_current_findings()  # arquiva a missão anterior na memória
            get_store().clear()
            self._cancel_event.clear()
            self._resume_count = 0
            self._publish_state()
            threading.Thread(target=self._run, args=(objective,), daemon=True).start()
            return {"state": "RUNNING"}

    def reject(self) -> dict:
        with self._lock:
            try:
                self.gate.reject_objective()
            except GateError:
                pass
            self._publish_state()
            return {"state": self.gate.state.value}

    def continue_conversation(self, message: str) -> dict:
        """DONE -> RUNNING: continua a conversa com um follow-up (mantém escopo)."""
        with self._lock:
            try:
                self.gate.resume()
            except GateError:
                return {"error": "não há missão concluída para continuar"}
            self._cancel_event.clear()
            self._resume_count = 0  # follow-up ganha cota nova de auto-retomada
            self._publish_state()
            threading.Thread(
                target=self._run, args=(message,), kwargs={"resume": True}, daemon=True
            ).start()
            return {"state": "RUNNING"}

    def stop(self) -> dict:
        """Interrompe a missão em andamento (RUNNING -> STOPPED) no próximo passo.

        Sinaliza o cancel_event (o loop ReAct para no limite de passo) e já move
        o gate para STOPPED para a UI refletir imediatamente. Uma tool que já
        esteja executando (ex.: nmap longo) termina antes; o loop não executa o
        próximo passo.
        """
        with self._lock:
            self._cancel_event.set()
            try:
                self.gate.stop()
            except GateError:
                pass
            self._publish_state()
            return {"state": self.gate.state.value}

    def new_objective(self) -> dict:
        """Volta a IDLE para um novo objetivo (zera escopo)."""
        with self._lock:
            try:
                self.gate.reset()
            except GateError:
                pass
            self._publish_state()
            return {"state": self.gate.state.value}

    def _resume_prompt(self) -> str:
        store = get_store()
        pending = store.pending_targets()
        parts = ["Retome a missão anterior, que atingiu o limite de passos antes de concluir."]
        if pending:
            parts.append("Alvos ainda pendentes de análise: " + ", ".join(pending) + ".")
        parts.append(
            "Consulte os achados já registrados com report_findings/list_findings, "
            "continue de onde parou e, ao concluir, responda DONE."
        )
        return " ".join(parts)

    def resume_mission(self) -> dict:
        """Retoma uma missão interrompida por max_steps (checkpoint em memória/disco)."""
        with self._lock:
            if not self._resumable:
                # Processo reiniciado? Restaura do checkpoint em disco.
                state = load_checkpoint()
                if not state:
                    return {"error": "não há missão interrompida para retomar"}
                self.orch.restore(state)
                objective = str(state.get("objective") or "retomada de missão")
                # Re-arma o gate (IDLE -> RUNNING) com o objetivo salvo.
                try:
                    if not self.gate.is_running:
                        if self.gate.state.value == "IDLE":
                            self.gate.declare_objective(objective)
                            self.gate.confirm_objective()
                        else:
                            self.gate.resume()
                except GateError:
                    return {"error": f"não foi possível re-armar o gate ({self.gate.state.value})"}
                self._resumable = True
            self._cancel_event.clear()
            self._publish_state()
            prompt = self._resume_prompt()
            threading.Thread(
                target=self._run, args=(prompt,), kwargs={"resume": True}, daemon=True
            ).start()
            return {"state": "RUNNING"}

    def _ensure_running(self, objective: str) -> None:
        """Defensivo: garante que o gate está RUNNING antes de rodar a missão.

        Evita "Execução de ferramentas bloqueada no estado DONE" quando uma
        corrida entre o mark_done() de uma missão concluída e o resume() de um
        follow-up deixa o gate em DONE no momento do dispatch.
        """
        if self.gate.is_running:
            return
        try:
            if self.gate.state.value == "DONE":
                self.gate.resume()
            elif self.gate.state.value in ("IDLE", "OBJECTIVE_CONFIRMING"):
                if not self.gate.objective:
                    self.gate.declare_objective(objective)
                self.gate.confirm_objective()
        except GateError:
            pass

    def _run(self, objective: str, resume: bool = False) -> None:
        self._ensure_running(objective)
        self._tokens_used = 0
        self._started_at = time.time()
        self._touch_heartbeat()
        try:
            result = self.orch.run(objective, self.gate, resume=resume)
        except GateError as e:
            if self._cancel_event.is_set():
                self.bus.publish({"type": "stopped", "text": "missão interrompida"})
                self._publish_state()
                return
            self.bus.publish({"type": "error", "text": f"BLOQUEADO (gate): {e}"})
            return
        except LLMError as e:
            self.bus.publish({"type": "error", "text": f"Erro no llama-server: {e}"})
            return
        except Exception as e:  # noqa: BLE001
            self.bus.publish({"type": "error", "text": f"Erro: {e}"})
            return
        if result.get("status") == "stopped":
            self.bus.publish({"type": "stopped", "text": "missão interrompida"})
            self._publish_state()
            return
        if result.get("status") == "max_steps":
            # Missão incompleta: persiste checkpoint e permite retomar.
            self._resumable = True
            save_checkpoint({"objective": objective, **self.orch.checkpoint()})
            if _should_auto_resume(self._auto_resume, self._resume_count, self._max_resumes):
                self._resume_count += 1
                self.bus.publish({
                    "type": "max_steps",
                    "steps": result.get("steps", 0),
                    "auto": True,
                    "resume": self._resume_count,
                    "max_resumes": self._max_resumes,
                })
                self._publish_state()
                self._run(self._resume_prompt(), resume=True)  # retoma sozinho
                return
            self.bus.publish({"type": "max_steps", "steps": result.get("steps", 0)})
            self._publish_state()
            return
        clear_checkpoint()
        self._resumable = False
        self.bus.publish(
            {
                "type": "final",
                "text": result.get("final", ""),
                "steps": result.get("steps", 0),
                "tokens": self._tokens_used,
                "elapsed": round(time.time() - self._started_at, 1),
            }
        )
        self.bus.publish({"type": "report", "text": get_store().report()})
        try:
            self.gate.mark_done()
        except GateError:
            pass
        self._publish_state()

    def _ssh_run(self, remote_cmd: str) -> str:
        """Roda um comando no pod via proxy SSH (exige PTY + stdin)."""
        pod = self.pod
        ssh_user = pod.get("ssh_user", "xxq4lpungkm6wk-644116a0")
        ssh_key = os.path.expanduser(pod.get("ssh_key", "~/.ssh/id_ed25519"))
        cmd = [
            "ssh", "-tt", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15", "-i", ssh_key,
            f"{ssh_user}@ssh.runpod.io",
        ]
        r = subprocess.run(
            cmd, input=remote_cmd + "\nexit\n", capture_output=True, encoding="utf-8", errors="replace", timeout=120
        )
        return ((r.stdout or "") + (r.stderr or "")).strip()

    def _model_http_code(self) -> str:
        try:
            req = urllib.request.Request(
                self.base_url + "/v1/models",
                headers={"User-Agent": "curl/8.0", "Authorization": f"Bearer {self.api_key or ''}"},
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                return str(r.status)
        except Exception:  # noqa: BLE001
            return "000"

    def switch_model(self, model_id: str) -> dict:
        if model_id not in self.models:
            return {"error": f"modelo desconhecido: {model_id}"}
        path = self.models[model_id]
        with self._lock:
            self.bus.publish({"type": "model", "state": "switching", "model": model_id})
            threading.Thread(target=self._do_switch, args=(model_id, path), daemon=True).start()
            return {"state": "switching", "model": model_id}

    def _do_switch(self, model_id: str, path: str) -> None:
        try:
            self._ssh_run(f"bash /workspace/start.sh '{path}'")
            cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
            cfg["current_model"] = model_id
            (ROOT / "config.json").write_text(
                json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            self.current_model = model_id
            for _ in range(14):  # ~70s p/ carregar o modelo na VRAM
                time.sleep(5)
                if self._model_http_code() == "200":
                    self.bus.publish({"type": "model", "state": "ready", "model": model_id})
                    return
            self.bus.publish(
                {"type": "model", "state": "error", "model": model_id,
                 "text": "modelo não respondeu a tempo"}
            )
        except Exception as e:  # noqa: BLE001
            self.bus.publish({"type": "model", "state": "error", "model": model_id, "text": str(e)})

    def provision_pod(self, ssh_user: str) -> dict:
        """Provisiona um pod (do zero) via scripts/provision_pod.py, em background."""
        ssh_user = (ssh_user or "").strip()
        if not ssh_user:
            return {"error": "informe o usuário SSH do pod (ex.: zl5w04rpocet2r-64412303)"}
        self.bus.publish({"type": "provision", "text": f"Provisionando pod {ssh_user} ..."})
        threading.Thread(target=self._do_provision, args=(ssh_user,), daemon=True).start()
        return {"state": "provisioning"}

    def deploy_new_pod(self) -> dict:
        """Cria um pod NOVO e provisiona tudo (orquestrador + coder), num clique."""
        from src.tools.pod import _deploy_pod
        self.bus.publish({"type": "provision", "text": "Criando pod novo via GraphQL (podFindAndDeployOnDemand)..."})
        r = _deploy_pod()
        if r is None:
            return {"error": "não conseguiu criar o pod (sem GPU disponível? chave RunPod em ~/.redteam/runpod_api_key?)"}
        pod_id, ssh_user = r
        self.bus.publish({"type": "provision", "text": f"Pod criado: {pod_id} ({ssh_user}). Provisionando os dois modelos..."})
        threading.Thread(target=self._do_full_provision, args=(ssh_user,), daemon=True).start()
        return {"state": "deploying", "pod_id": pod_id, "ssh_user": ssh_user}

    def _do_full_provision(self, ssh_user: str) -> None:
        """Provisiona orquestrador (8888) + coder (8889) em sequência, em background."""
        scripts = [
            ["python3", str(ROOT / "scripts" / "provision_pod.py"), "--ssh-user", ssh_user, "--model-id", "qwen3-32b-abliterated"],
            ["python3", str(ROOT / "scripts" / "deploy_coder.py"), "--ssh-user", ssh_user],
        ]
        for cmd in scripts:
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            except FileNotFoundError:
                self.bus.publish({"type": "provision", "text": f"ERRO: {cmd[1]} não encontrado.", "done": True})
                return
            assert proc.stdout is not None
            for line in proc.stdout:
                line = line.rstrip("\n")
                if line:
                    self.bus.publish({"type": "provision", "text": line})
            proc.wait()
            if proc.returncode != 0:
                self.bus.publish({"type": "provision", "text": f"{cmd[1]} falhou (exit {proc.returncode}).", "done": True})
                return
        self.bus.publish({"type": "provision", "text": "Tudo pronto: orquestrador (8888) + coder (8889). Recarregue a página para usar.", "done": True})
        self.reload_config()

    def reload_config(self) -> None:
        """Re-lê config.json após o provisionamento (atualiza modelo/URL/chave exibidos)."""
        import json
        try:
            cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        remote_url = cfg.get("server", {}).get("remote_url", "").strip()
        self._remote = bool(remote_url)
        self.base_url = remote_url or self.base_url
        self.api_key = cfg.get("server", {}).get("api_key", "").strip() or self.api_key
        self.models = cfg.get("models") or {}
        self.current_model = cfg.get("current_model", self.current_model)
        self.pod = cfg.get("pod") or {}
        # re-aponta o cliente LLM (orquestrador) para o novo pod/URL/chave
        if getattr(self, "_base_llm", None) is not None:
            self._base_llm.base_url = self.base_url.rstrip("/")
            self._base_llm.api_key = self.api_key

    def _do_provision(self, ssh_user: str) -> None:
        script = str(ROOT / "scripts" / "provision_pod.py")
        try:
            proc = subprocess.Popen(
                ["python3", script, "--ssh-user", ssh_user],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
            )
        except FileNotFoundError:
            self.bus.publish({"type": "provision", "text": "ERRO: scripts/provision_pod.py não encontrado.", "done": True})
            return
        for line in proc.stdout:
            line = line.rstrip("\n")
            if line:
                self.bus.publish({"type": "provision", "text": line})
        proc.wait()
        if proc.returncode == 0:
            self.bus.publish({"type": "provision", "text": "Provisionamento concluído. Recarregue a página para usar o novo pod.", "done": True})
            self.reload_config()
        else:
            self.bus.publish({"type": "provision", "text": f"Provisionamento falhou (exit {proc.returncode}).", "done": True})

    def _model_online(self) -> bool:
        """True se o orquestrador está respondendo no /v1/models (pod online)."""
        import urllib.request
        try:
            req = urllib.request.Request(
                self.base_url + "/v1/models",
                headers={"User-Agent": "curl/8.0", "Authorization": f"Bearer {self.api_key or ''}"},
            )
            with urllib.request.urlopen(req, timeout=3) as r:
                return r.status == 200
        except Exception:  # noqa: BLE001
            return False

    def snapshot(self) -> dict:
        return {
            "state": self.gate.state.value,
            "objective": self.gate.objective,
            "scope": self.gate.scope,
            "tools": self.registry.names(),
            "remote": self._remote,
            "thinking": self._thinking_mode,
            "tor": self._tor_mode,
            "auto_resume": self._auto_resume,
            "models": list(self.models.keys()),
            "current_model": self.current_model,
            "model_online": self._model_online(),
            "resumable": self._resumable,
            "usage": self._base_llm.get_usage() if getattr(self, "_base_llm", None) else {},
            "cost_usd": estimate_cost(self._base_llm.get_usage()) if getattr(self, "_base_llm", None) else 0.0,
        }


class Handler(BaseHTTPRequestHandler):
    server_version = "UltronWeb/1.0"

    def log_message(self, *args) -> None:  # silencia o log de acesso
        pass

    def _json(self, obj, status: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _driver(self) -> AgentDriver:
        return self.server.driver  # type: ignore[attr-defined]

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            body = _index_html()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/state":
            self._json(self._driver().snapshot())
        elif self.path == "/api/models":
            d = self._driver()
            self._json({"models": d.models, "current": d.current_model})
        elif self.path == "/api/events":
            self._sse()
        elif self.path == "/api/report":
            self._report_download()
        elif self.path == "/api/missions":
            self._json(self._missions_list())
        elif self.path.startswith("/api/missions/"):
            self._mission_detail(self.path[len("/api/missions/"):])
        elif self.path.startswith("/") and not self.path.startswith("/api"):
            self._static()
        else:
            self.send_error(404)

    def _static(self) -> None:
        """Serve arquivos estáticos de web/ (three.min.js, ultron-avatar.js...)."""
        name = self.path.lstrip("/").split("?")[0] or "index.html"
        web_root = (ROOT / "web").resolve()
        fpath = (web_root / name).resolve()
        if not str(fpath).startswith(str(web_root)) or not fpath.is_file():
            self.send_error(404)
            return
        body = fpath.read_bytes()
        ct = "text/plain; charset=utf-8"
        if name.endswith(".js"):
            ct = "application/javascript; charset=utf-8"
        elif name.endswith(".css"):
            ct = "text/css; charset=utf-8"
        elif name.endswith(".html"):
            ct = "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _report_download(self) -> None:
        """Baixa o relatório da missão como markdown (attachment)."""
        driver = self._driver()
        store = get_store()
        md = "# Relatório de Red Team\n\n"
        md += f"- Objetivo: {driver.gate.objective or '-'}\n"
        md += f"- Gerado: {datetime.datetime.now(datetime.UTC).isoformat()}\n"
        md += f"- Estado: {driver.gate.state.value}\n\n"
        md += store.report() + "\n"
        body = md.encode("utf-8")
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.send_response(200)
        self.send_header("Content-Type", "text/markdown; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="relatorio_{ts}.md"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _missions_list(self) -> list[dict]:
        logdir = ROOT / "logs" / "missions"
        if not logdir.is_dir():
            return []
        out: list[dict] = []
        for p in sorted(logdir.glob("*.json"), reverse=True)[:50]:
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            out.append({
                "file": p.name,
                "objective": d.get("objective", ""),
                "model": d.get("model", ""),
                "status": d.get("status", ""),
                "total_steps": d.get("total_steps", 0),
                "started_at": d.get("started_at", ""),
            })
        return out

    def _mission_detail(self, filename: str) -> None:
        filename = os.path.basename(filename)  # previne path traversal
        p = ROOT / "logs" / "missions" / filename
        if not p.is_file():
            self.send_error(404)
            return
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self.send_error(404)
            return
        self._json(data)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            return {}

    def do_POST(self) -> None:
        data = self._read_json()
        driver = self._driver()
        try:
            if self.path == "/api/objective":
                obj = str(data.get("objective", "")).strip()
                if not obj:
                    self._json({"error": "objetivo vazio"}, 400)
                    return
                self._json(driver.declare_objective(obj))
            elif self.path == "/api/confirm":
                self._json(driver.confirm_objective())
            elif self.path == "/api/reject":
                self._json(driver.reject())
            elif self.path == "/api/thinking":
                driver.set_thinking(bool(data.get("on", True)))
                self._json({"thinking": driver._thinking_mode})
            elif self.path == "/api/tor":
                msg = driver.set_tor(bool(data.get("on", True)))
                self._json({"tor": driver._tor_mode, "message": msg})
            elif self.path == "/api/autoresume":
                msg = driver.set_auto_resume(bool(data.get("on", True)))
                self._json({"auto_resume": driver._auto_resume, "message": msg})
            elif self.path == "/api/continue":
                msg = str(data.get("message", "")).strip()
                if not msg:
                    self._json({"error": "mensagem vazia"}, 400)
                    return
                self._json(driver.continue_conversation(msg))
            elif self.path == "/api/new":
                self._json(driver.new_objective())
            elif self.path == "/api/stop":
                self._json(driver.stop())
            elif self.path == "/api/resume":
                self._json(driver.resume_mission())
            elif self.path == "/api/model":
                mid = str(data.get("model", "")).strip()
                if not mid:
                    self._json({"error": "modelo vazio"}, 400)
                    return
                self._json(driver.switch_model(mid))
            elif self.path == "/api/provision":
                self._json(driver.provision_pod(str(data.get("ssh_user", ""))))
            elif self.path == "/api/deploy":
                self._json(driver.deploy_new_pod())
            else:
                self.send_error(404)
        except GateError as e:
            self._json({"error": str(e)}, 409)

    def _sse(self) -> None:
        q = self.server.bus.subscribe()  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        try:
            self.wfile.write(
                ("data: " + json.dumps({"type": "hello"}) + "\n\n").encode("utf-8")
            )
            self.wfile.flush()
            while True:
                try:
                    ev = q.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                line = "data: " + json.dumps(ev, ensure_ascii=False) + "\n\n"
                self.wfile.write(line.encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.server.bus.unsubscribe(q)  # type: ignore[attr-defined]


def main() -> int:
    port = int(os.environ.get("ULTRON_PORT", "9000"))
    bus = EventBus()
    driver = AgentDriver(bus)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.bus = bus  # type: ignore[attr-defined]
    httpd.driver = driver  # type: ignore[attr-defined]
    print(f"[ULTRON] interface web em http://127.0.0.1:{port}")
    print(f"[ULTRON] modelo: {'remoto' if driver._remote else 'local'}, "
          f"ferramentas: {len(driver.registry.names())}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
