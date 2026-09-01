"""Paralelismo de scans determinísticos (threads) sem violar o gate.

O orquestrador roda UM passo ReAct por vez (o LLM decide o próximo passo).
Para a fase de execução massiva — escanear N hosts com a MESMA tool
determinística (nmap, http_probe, tls_config, ...) — faz mais sentido
paralelizar com threads do que delegar raciocínio ao worker 1.5B.

Cada task é I/O-bound (subprocess/redes), então ThreadPoolExecutor com poucos
workers já dá ganho real sem pressionar CPU/RAM demais (máquina de 7,5 GB).

NOTA: não paralelizar nmap_syn_scan (-sS usa raw socket + sudo). A validação de
escopo foi REMOVIDA (is_host_in_scope é sempre True), então o parâmetro `gate`
não bloqueia mais hosts.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

HostTool = Callable[[str], str]


def scan_hosts_parallel(
    hosts: list[str],
    tool_func: HostTool,
    gate: Any | None = None,
    max_workers: int = 4,
) -> dict[str, str]:
    """Roda `tool_func(host)` para cada host em paralelo (threads).

    Args:
        hosts: lista de hosts a escanear (ordem de entrada é preservada nas chaves).
        tool_func: callable que recebe um host e devolve o resultado em string.
        gate: AuthorizationGate opcional (mantido por compat; escopo removido).
        max_workers: número máximo de threads (padrão 4).

    Returns:
        dict {host: resultado}, incluindo erros/bloqueios como string.
    """
    if not hosts:
        return {}

    def _run(host: str) -> tuple[str, str]:
        if gate is not None and not gate.is_host_in_scope(host):
            return host, f"BLOQUEADO: '{host}' fora do escopo autorizado."
        try:
            return host, tool_func(host)
        except Exception as e:  # noqa: BLE001
            return host, f"ERRO: {e}"

    results: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        for host, out in ex.map(_run, hosts):
            results[host] = out
    return results
