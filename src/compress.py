"""Compressão determinística de saída de tools (preserva o sinal, descarta ruído).

Tool outputs longos (nmap, nuclei, banners) estouram o contexto em missões de
100 passos. Este compressor mantém as LINHAS DE SINAL (CVE, IP, porta, estado,
veredito, erro, versão) e descarta o resto; se ainda exceder, corta em
cabeça+cauda. Determinístico (sem LLM).
"""

from __future__ import annotations

import re

_SIGNAL_RE = re.compile(
    r"(CVE-\d{4}-\d{4,7}"
    r"|\d{1,3}(?:\.\d{1,3}){3}"          # IP
    r"|\b\d{1,5}/(?:tcp|udp)\b"          # porta/proto
    r"|\b(?:open|filtered|closed)\b"     # estado de porta
    r"|\b(?:ERROR|FAILED|FAILURE|SUCCESS|VULNERABLE|CRITICAL|HIGH|TRACE)\b"
    r"|\b\d+\.\d+(?:\.\d+)*(?:[a-z0-9])?\b)",  # versão
    re.I,
)

_HEAD_LINES = 30
_TAIL_LINES = 20


def compress_tool_output(text: str, max_chars: int = 4000) -> str:
    """Comprime a saída de uma tool preservando o SINAL (CVE/versão/porta/erro).

    - Se `text` já cabe em `max_chars`, devolve como está.
    - Senão, tenta manter SÓ as linhas com sinal; se couberem, devolve-as com
      uma nota das linhas omitidas.
    - Se nem as linhas de sinal couberem, corta em cabeça + cauda.
    """
    text = text or ""
    if len(text) <= max_chars:
        return text
    lines = text.splitlines()
    signal = [ln for ln in lines if _SIGNAL_RE.search(ln)]
    joined = "\n".join(signal)
    omitted = len(lines) - len(signal)
    if joined and len(joined) <= max_chars:
        note = f"\n...[{omitted} linha(s) sem sinal omitida(s)]" if omitted else ""
        return joined + note
    head = "\n".join(lines[:_HEAD_LINES])
    tail = "\n".join(lines[-_TAIL_LINES:])
    skipped = max(0, len(lines) - _HEAD_LINES - _TAIL_LINES)
    return head + f"\n...[{skipped} linha(s) omitida(s)]...\n" + tail
