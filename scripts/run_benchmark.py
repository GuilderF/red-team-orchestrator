#!/usr/bin/env python3
"""Roda o benchmark end-to-end sobre os findings da base local (TP/FP/FN/F1).

Uso:
  python3 scripts/run_benchmark.py

Lê os findings de ~/.redteam/findings.db e pontua contra o ground-truth de
src/benchmark.py. Não precisa do pod/modelo — é determinístico.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.benchmark import format_benchmark, score_mission  # noqa: E402
from src.findings import get_store  # noqa: E402


def main() -> int:
    store = get_store()
    findings = store.list_findings() or []
    result = score_mission(findings)
    print(format_benchmark(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
