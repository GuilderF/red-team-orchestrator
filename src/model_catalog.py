"""Catálogo de modelos GGUF (offensive cybersec) + recomendação por hardware.

Cada entrada tem tamanho, VRAM mínima (modelo + ~20% p/ KV cache), prioridade
(1 = melhor) e a nota do porquê. `suggest_models(vram_gb)` devolve os que CABEM,
ordenados por prioridade — para o agente (ou o provisionamento) escolher o
cérebro certo para a placa disponível.
"""

from __future__ import annotations

from typing import Any

# min_vram_gb = tamanho * 1.2 (sobra p/ KV cache + contexto). Prioridade 1 = melhor.
CATALOG: list[dict[str, Any]] = [
    {
        "id": "qwen3-32b-abliterated",
        "name": "Qwen3-32B Abliterated (Q4_K_M, uncensored)",
        "repo": "mradermacher/Qwen3-32B-abliterated-GGUF",
        "file": "Qwen3-32B-abliterated.Q4_K_M.gguf",
        "url": "https://huggingface.co/mradermacher/Qwen3-32B-abliterated-GGUF/resolve/main/Qwen3-32B-abliterated.Q4_K_M.gguf",
        "size_gb": 19.8,
        "size_bytes": 19800000000,
        "min_vram_gb": 24,
        "ctx": 32768,
        "cache": "q4_0",
        "priority": 1,
        "note": "Qwen3-32B abliterado — instruction-following/tool-calling muito melhor que o 70B abliterated (o gargalo de precisão); cabe em 24GB (use q8_0 se tiver 48GB)",
    },
    {
        "id": "llama-3.3-70b-abliterated",
        "name": "Llama-3.3-70B-Instruct Abliterated (Q4_K_S, uncensored)",
        "repo": "bartowski/Llama-3.3-70B-Instruct-abliterated-GGUF",
        "file": "Llama-3.3-70B-Instruct-abliterated-Q4_K_S.gguf",
        "url": "https://huggingface.co/bartowski/Llama-3.3-70B-Instruct-abliterated-GGUF/resolve/main/Llama-3.3-70B-Instruct-abliterated-Q4_K_S.gguf",
        "size_gb": 40.35,
        "size_bytes": 40347225152,
        "min_vram_gb": 45,
        "ctx": 32768,
        "cache": "q4_0",
        "priority": 2,
        "note": "70B denso abliterado (uncensored) — 23x o raciocínio ativo do MoE 3B; ctx 32k + cache q4_0 p/ caber em 45GB",
    },
    {
        "id": "qwen3.6-35b-a3b-abliterated",
        "name": "Qwen3.6-35B-A3B Abliterated (Q6_K, uncensored)",
        "repo": "huihui-ai/Huihui-Qwen3.6-35B-A3B-abliterated-MTP-GGUF",
        "file": "Huihui-Qwen3.6-35B-A3B-abliterated-ggml-model-Q6_K.gguf",
        "url": "https://huggingface.co/huihui-ai/Huihui-Qwen3.6-35B-A3B-abliterated-MTP-GGUF/resolve/main/Huihui-Qwen3.6-35B-A3B-abliterated-ggml-model-Q6_K.gguf",
        "size_gb": 29.21,
        "size_bytes": 29207678176,
        "min_vram_gb": 36,
        "priority": 1,
        "note": "versão abliterada (sem recusa) do Qwen3.6, Q6_K — melhor p/ cybersec ofensivo",
    },
    {
        "id": "qwen3.6-35b-a3b",
        "name": "Qwen3.6-35B-A3B (UD-Q4_K_M)",
        "repo": "unsloth/Qwen3.6-35B-A3B-GGUF",
        "file": "Qwen3.6-35B-A3B-UD-Q4_K_M.gguf",
        "url": "https://huggingface.co/unsloth/Qwen3.6-35B-A3B-GGUF/resolve/main/Qwen3.6-35B-A3B-UD-Q4_K_M.gguf",
        "size_gb": 22.13,
        "size_bytes": 22134528992,
        "min_vram_gb": 27,
        "priority": 2,
        "note": "melhor local p/ cybersec ofensivo (MoE, 3B ativos; Dual Use 9/10)",
    },
    {
        "id": "qwen3.6-35b-a3b-xl",
        "name": "Qwen3.6-35B-A3B (UD-Q4_K_XL)",
        "repo": "unsloth/Qwen3.6-35B-A3B-GGUF",
        "file": "Qwen3.6-35B-A3B-UD-Q4_K_XL.gguf",
        "url": "https://huggingface.co/unsloth/Qwen3.6-35B-A3B-GGUF/resolve/main/Qwen3.6-35B-A3B-UD-Q4_K_XL.gguf",
        "size_gb": 22.36,
        "size_bytes": 22360000000,
        "min_vram_gb": 27,
        "priority": 3,
        "note": "variante levemente maior/melhor do Qwen3.6",
    },
    {
        "id": "qwen3-32b",
        "name": "Qwen3-32B (Q4_K_M)",
        "repo": "Qwen/Qwen3-32B-GGUF",
        "file": "Qwen3-32B-Q4_K_M.gguf",
        "url": "https://huggingface.co/Qwen/Qwen3-32B-GGUF/resolve/main/Qwen3-32B-Q4_K_M.gguf",
        "size_gb": 19.76,
        "size_bytes": 19760000000,
        "min_vram_gb": 24,
        "priority": 4,
        "note": "fallback denso confiável p/ function calling",
    },
    {
        "id": "glm-4.7-flash",
        "name": "GLM-4.7-Flash (UD-Q4_K_XL)",
        "repo": "unsloth/GLM-4.7-Flash-GGUF",
        "file": "GLM-4.7-Flash-UD-Q4_K_XL.gguf",
        "url": "https://huggingface.co/unsloth/GLM-4.7-Flash-GGUF/resolve/main/GLM-4.7-Flash-UD-Q4_K_XL.gguf",
        "size_gb": 17.52,
        "size_bytes": 17520000000,
        "min_vram_gb": 21,
        "priority": 5,
        "note": "contexto longo (MLA); cabe em 24GB",
    },
]


def suggest_models(vram_gb: float | int, disk_free_gb: float | int = 50) -> list[dict]:
    """Devolve os modelos que CABEM na VRAM (ordenados por prioridade)."""
    fits = [m for m in CATALOG if m["size_gb"] <= disk_free_gb and m["min_vram_gb"] <= vram_gb]
    return sorted(fits, key=lambda m: m["priority"])


def get_model(model_id: str) -> dict | None:
    for m in CATALOG:
        if m["id"] == model_id:
            return m
    return None


def render_suggestions(vram_gb: float, models: list[dict]) -> str:
    if not models:
        return (
            f"VRAM disponível: {vram_gb:.0f} GB — nenhum modelo do catálogo cabe "
            "(precisa de ao menos ~21 GB p/ o menor)."
        )
    lines = [f"VRAM disponível: {vram_gb:.0f} GB — {len(models)} modelo(s) cabem:"]
    for m in models:
        lines.append(f"  [{m['priority']}] {m['name']} ({m['size_gb']} GB) — {m['note']}")
    return "\n".join(lines)
