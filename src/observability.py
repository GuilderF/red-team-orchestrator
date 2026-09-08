"""Observabilidade: tokens + custo estimado por missão.

O llama-server devolve `usage` (prompt/completion tokens) via stream_options
include_usage; o LLMClient acumula em `get_usage()`. Aqui convertemos isso em
custo estimado (preço por milhão de tokens, configurável).
"""

from __future__ import annotations


def estimate_cost(usage: dict, price_per_1m: float = 0.5) -> float:
    """Custo estimado em USD (tokens × preço por milhão)."""
    pt = int(usage.get("prompt_tokens") or 0)
    ct = int(usage.get("completion_tokens") or 0)
    return (pt + ct) * price_per_1m / 1_000_000


def format_usage(usage: dict, price_per_1m: float = 0.5) -> str:
    pt = int(usage.get("prompt_tokens") or 0)
    ct = int(usage.get("completion_tokens") or 0)
    cost = estimate_cost(usage, price_per_1m)
    return (f"tokens: {pt} prompt + {ct} completion = {pt + ct} total | "
            f"custo est. ${cost:.4f} (@ ${price_per_1m}/1M)")
