"""RAG leve: busca semântica (TF-IDF + cosseno) sobre o conhecimento ofensivo local.

Sem dependência pesada (só numpy): indexa achados, exploits e playbooks numa
matriz TF-IDF normalizada e devolve os itens mais relevantes por similaridade de
cosseno — a terceira camada de memória (semântica), complementando a episódica
(mission_search FTS) e a de trabalho (set_plan).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np

from src.findings import get_store
from src.playbooks import DEFAULT_PLAYBOOKS
from src.tools.registry import Tool, ToolRegistry

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall((text or "").lower())


class RagIndex:
    """Índice TF-IDF + similaridade de cosseno (numpy puro, sem torch)."""

    def __init__(self, docs: list[dict] | None = None, max_vocab: int = 12000):
        self.docs: list[dict] = list(docs or [])
        self.max_vocab = max_vocab
        self.vocab: list[str] = []
        self._idx: dict[str, int] = {}
        self._idf: np.ndarray | None = None
        self.matrix: np.ndarray | None = None
        if self.docs:
            self._build()

    def _build(self) -> None:
        df: Counter = Counter()
        tokenized: list[list[str]] = []
        for d in self.docs:
            toks = _tokenize(str(d.get("text") or ""))
            tokenized.append(toks)
            for t in set(toks):
                df[t] += 1
        self.vocab = [t for t, _ in df.most_common(self.max_vocab)]
        self._idx = {t: i for i, t in enumerate(self.vocab)}
        n, v = len(self.docs), len(self.vocab)
        self._idf = np.zeros(v, dtype=np.float32)
        m = np.zeros((n, v), dtype=np.float32)
        for j, t in enumerate(self.vocab):
            self._idf[j] = math.log((1 + n) / (1 + df[t])) + 1.0
        for i, toks in enumerate(tokenized):
            for t, c in Counter(toks).items():
                j = self._idx.get(t)
                if j is not None:
                    m[i, j] = c * float(self._idf[j])
        norms = np.linalg.norm(m, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        self.matrix = (m / norms).astype(np.float32)

    def search(self, query: str, k: int = 5) -> list[dict]:
        if self.matrix is None or self._idf is None:
            return []
        q = np.zeros(len(self.vocab), dtype=np.float32)
        for t in _tokenize(query):
            j = self._idx.get(t)
            if j is not None:
                q[j] += float(self._idf[j])
        if float(q.sum()) == 0.0:
            return []
        q = q / (float(np.linalg.norm(q)) or 1.0)
        scores = self.matrix @ q
        top = np.argsort(-scores)[:k]
        out: list[dict] = []
        for i in top:
            if float(scores[i]) <= 0.0:
                continue
            out.append({"score": round(float(scores[i]), 4), **self.docs[i]})
        return out


def _build_corpus() -> list[dict]:
    """Monta o corpus: achados + playbooks + exploits espelhados."""
    docs: list[dict] = []
    try:
        for f in get_store().list_findings():
            docs.append({
                "text": f"{f.get('title') or ''} {f.get('host') or ''} {f.get('details') or ''} "
                        f"{f.get('cve') or ''}",
                "meta": {"type": "finding", "host": f.get("host"), "severity": f.get("severity")},
            })
    except Exception:  # noqa: BLE001 — base pode estar vazia/indisponível
        pass
    for name, content in DEFAULT_PLAYBOOKS.items():
        docs.append({"text": content, "meta": {"type": "playbook", "name": name}})
    exploits = Path.home() / ".redteam" / "exploits"
    if exploits.is_dir():
        for p in exploits.glob("*.py"):
            try:
                docs.append({"text": p.read_text(encoding="utf-8", errors="ignore")[:1500],
                             "meta": {"type": "exploit", "path": str(p)}})
            except OSError:
                pass
    return docs


_index: RagIndex | None = None


def get_index() -> RagIndex:
    global _index
    if _index is None:
        _index = RagIndex(_build_corpus())
    return _index


def rag_search_tool(args: dict[str, Any]) -> str:
    query = str(args.get("query") or "").strip()
    k = int(args.get("k") or 5)
    if not query:
        return "ERRO: informe 'query'."
    hits = get_index().search(query, k)
    if not hits:
        return f"rag_search '{query}': nenhum item relevante no conhecimento local."
    lines = [f"rag_search '{query}': {len(hits)} item(ns) relevantes:"]
    for h in hits:
        meta = h.get("meta", {})
        label = meta.get("name") or meta.get("host") or meta.get("path") or "?"
        lines.append(f"  - [{meta.get('type', '?')}] {label} (score {h.get('score')})")
    return "\n".join(lines)


def build_rag_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="rag_search",
            description=(
                "Busca SEMÂNTICA (por similaridade, não só palavra exata) no conhecimento "
                "local: achados, playbooks e exploits espelhados. Use para recuperar contexto "
                "relevante por tópico (ex.: 'injeção SQL em login', 'privesc via sudo') antes "
                "de agir — complementa o recall/mission_search (que são por host/texto exato)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Tópico/termo a buscar semanticamente."},
                    "k": {"type": "integer", "description": "Máx. de itens (default 5)."},
                },
                "required": ["query"],
            },
            target_arg=None,
            func=rag_search_tool,
        )
    )
