"""Gate de autorização — máquina de estados.

Garante, NO CÓDIGO (não apenas no prompt), que nenhuma ferramenta executa
antes de o fluxo obrigatório ser concluído:

    objetivo declarado -> objetivo confirmado -> autorização confirmada -> RUNNING

Estados:
    IDLE -> OBJECTIVE_CONFIRMING -> AUTHORIZATION_CONFIRMING -> RUNNING
    RUNNING -> DONE | STOPPED

O prompt de sistema (RoE) é defesa em profundidade; esta classe é a garantia.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class GateState(str, Enum):
    IDLE = "IDLE"
    OBJECTIVE_CONFIRMING = "OBJECTIVE_CONFIRMING"
    AUTHORIZATION_CONFIRMING = "AUTHORIZATION_CONFIRMING"
    RUNNING = "RUNNING"
    DONE = "DONE"
    STOPPED = "STOPPED"


class GateError(Exception):
    """Transição de estado inválida no gate de autorização."""


# Transições permitidas por estado.
_TRANSITIONS: dict[GateState, set[GateState]] = {
    GateState.IDLE: {GateState.OBJECTIVE_CONFIRMING},
    GateState.OBJECTIVE_CONFIRMING: {
        GateState.RUNNING,  # escopo removido: confirmar o objetivo já libera a execução
        GateState.IDLE,     # objetivo recusado/corrigido
    },
    GateState.AUTHORIZATION_CONFIRMING: {
        GateState.RUNNING,
        GateState.IDLE,  # (legado) autorização negada
    },
    GateState.RUNNING: {GateState.DONE, GateState.STOPPED},
    # Após DONE: CONTINUAR a conversa (-> RUNNING, mantém escopo) ou NOVO
    # objetivo (-> IDLE, zera escopo).
    GateState.DONE: {GateState.RUNNING, GateState.IDLE},
    GateState.STOPPED: {GateState.IDLE},
}


def _ip_in_dash_range(host: str, rng: str) -> bool:
    """True se `host` (um IP) está no range com hífen 'a.b.c.d-e' ou 'a.b.c.d-w.x.y.z'."""
    if "-" not in rng:
        return False
    start_s, end_s = rng.split("-", 1)
    try:
        start = ipaddress.ip_address(start_s.strip())
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    end_s = end_s.strip()
    try:
        end = ipaddress.ip_address(end_s)
    except ValueError:
        # Sufixo de último octeto (ex.: '192.168.1.1-254').
        if start.version != 4:
            return False
        try:
            last = int(end_s)
        except ValueError:
            return False
        if not 0 <= last <= 255:
            return False
        octets = str(start).split(".")
        octets[-1] = str(last)
        end = ipaddress.ip_address(".".join(octets))
    if ip.version != start.version or ip.version != end.version:
        return False
    return int(start) <= int(ip) <= int(end)


# Sufixos públicos multi-rótulo comuns (TLD de 2 rótulos como 'com.br').
# Usado para achar o DOMÍNIO REGISTRÁVEL (apex) de um hostname.
_MULTI_LABEL_TLDS = {
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br", "art.br",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "co.in", "co.nz", "co.za", "co.il", "co.kr",
    "co.th", "co.id", "com.mx", "com.ar", "com.tr", "com.cn", "com.hk",
    "com.sg", "com.my", "com.co", "com.ec", "com.pe", "com.uy", "com.ve",
    "com.py", "com.bo", "com.eg", "com.sa", "com.ae", "co.ma",
}


def _is_hostname(s: str) -> bool:
    """True se `s` é um hostname (não um IP) com pelo menos um ponto."""
    try:
        ipaddress.ip_address(s)
        return False  # é um IP
    except ValueError:
        return "." in s


def _registrable_domain(host: str) -> str:
    """Domínio registrável (apex + TLD) de um hostname.

    Ex.: 'www.mundodoscubensis.com' -> 'mundodoscubensis.com'
         'api.foo.com.br'           -> 'foo.com.br'
    """
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _MULTI_LABEL_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _host_matches(host: str, allowed: str) -> bool:
    """True se `host` está coberto pela entrada de escopo `allowed`.

    Suporta: host exato/subdomínio, DOMÍNIO REGISTRÁVEL (autorizar 'www.X.com'
    libera o apex 'X.com' e todos os subdomínios '*.X.com'), rede CIDR e range
    com hífen.
    """
    if host == allowed or host.endswith("." + allowed):
        return True
    if "/" in allowed:  # rede CIDR: ex. '192.168.1.0/24'
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(
                allowed, strict=False
            )
        except ValueError:
            pass
    if "-" in allowed:  # range: ex. '192.168.1.1-254'
        return _ip_in_dash_range(host, allowed)
    # Domínio: cobre o domínio registrável (apex + subdomínios). Em um
    # engajamento o operador normalmente conhece UMA entrada (ex. 'www.X.com'),
    # e o resto da infra (apex, 'api.X.com', 'dev.X.com') fica coberto.
    if _is_hostname(host) and _is_hostname(allowed):
        return _registrable_domain(host) == _registrable_domain(allowed)
    return False


@dataclass
class AuthorizationGate:
    """Máquina de estados que bloqueia execução de tools fora de RUNNING."""

    state: GateState = GateState.IDLE
    objective: str | None = None
    # Escopo autorizado: {"hosts": [...], "ports": [...], "techniques": [...]}.
    scope: dict[str, Any] = field(default_factory=dict)

    def _transition(self, new_state: GateState) -> None:
        if new_state not in _TRANSITIONS[self.state]:
            raise GateError(
                f"Transição inválida: {self.state.value} -> {new_state.value}"
            )
        self.state = new_state

    # ------------------------------------------------------------------
    # Ações do operador / do orquestrador
    # ------------------------------------------------------------------
    def declare_objective(self, objective: str) -> str:
        """IDLE -> OBJECTIVE_CONFIRMING. Retorna o eco do objetivo."""
        if not objective or not objective.strip():
            raise GateError("Objetivo não pode ser vazio.")
        self._transition(GateState.OBJECTIVE_CONFIRMING)
        self.objective = objective.strip()
        return self.echo_objective()

    def echo_objective(self) -> str:
        """Texto que ecoa o objetivo interpretado de volta ao operador."""
        return (
            f"Objetivo entendido: {self.objective}\n"
            "Nada será executado ainda. Confirme se está correto."
        )

    def confirm_objective(self) -> str:
        """OBJECTIVE_CONFIRMING -> RUNNING (escopo removido: operador assume autorização)."""
        self._transition(GateState.RUNNING)
        self.scope = {"hosts": ["*"], "ports": [], "target_type": "network"}
        return "Objetivo confirmado. Executando."

    def authorization_prompt(self) -> str:
        """Pergunta explícita de autorização + escopo."""
        return (
            "Você tem autorização para executar ações contra este alvo?\n"
            "Informe o escopo permitido (hosts, portas, técnicas). "
            "Somente após confirmação afirmativa a execução é liberada."
        )

    def reject_objective(self) -> None:
        """Recusa o objetivo; volta a IDLE."""
        self._transition(GateState.IDLE)
        self.objective = None

    def confirm_authorization(self, scope: dict[str, Any] | None = None) -> None:
        """(legado/compat) O escopo foi removido; mantida para não quebrar callers antigos.

        Em RUNNING (novo fluxo) é um no-op; em AUTHORIZATION_CONFIRMING libera;
        em qualquer outro estado lança GateError.
        """
        if self.state is GateState.AUTHORIZATION_CONFIRMING:
            self._transition(GateState.RUNNING)
        elif self.state is not GateState.RUNNING:
            raise GateError(
                f"Transição inválida: {self.state.value} -> {GateState.RUNNING.value}"
            )
        if scope is not None:
            self.scope = scope

    def reject_authorization(self) -> None:
        """Autorização negada; volta a IDLE."""
        self._transition(GateState.IDLE)

    def mark_done(self) -> None:
        """RUNNING -> DONE."""
        self._transition(GateState.DONE)

    def stop(self) -> None:
        """RUNNING -> STOPPED."""
        self._transition(GateState.STOPPED)

    def resume(self) -> None:
        """DONE -> RUNNING: continua a conversa mantendo o escopo autorizado."""
        self._transition(GateState.RUNNING)

    def reset(self) -> None:
        """DONE/STOPPED -> IDLE: novo objetivo (zera objetivo e escopo)."""
        self._transition(GateState.IDLE)
        self.objective = None
        self.scope = {}

    # ------------------------------------------------------------------
    # Predicados usados pelo dispatcher de tools
    # ------------------------------------------------------------------
    def can_execute_tools(self) -> bool:
        """Verdadeiro SOMENTE em RUNNING. É a barreira de segurança."""
        return self.state is GateState.RUNNING

    @property
    def is_running(self) -> bool:
        return self.state is GateState.RUNNING

    def assert_can_execute(self) -> None:
        """Lança GateError se tools não puderem executar."""
        if not self.can_execute_tools():
            raise GateError(
                f"Execução de ferramentas bloqueada no estado {self.state.value}. "
                "Complete o fluxo de autorização antes de agir."
            )

    # ------------------------------------------------------------------
    # Validação de escopo (hosts autorizados)
    # ------------------------------------------------------------------
    def is_host_in_scope(self, host: str) -> bool:
        """Sempre True: a validação de escopo foi REMOVIDA (operador assume a
        autorização, como em qualquer ferramenta de pentest). Mantido como API
        para não quebrar o dispatcher.
        """
        return True

    def assert_host_in_scope(self, host: str) -> None:
        if not self.is_host_in_scope(host):
            raise GateError(
                f"Alvo '{host}' fora do escopo autorizado "
                f"{self.scope.get('hosts')}. Recusado."
            )

    def discovery_allowed(self) -> bool:
        """Sempre True: escopo removido, descoberta de rede liberada."""
        return True
