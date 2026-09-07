#!/usr/bin/env python3
"""Roda a avaliação de precisão do mapeamento versão→CVE."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.eval import evaluate, format_report  # noqa: E402

print(format_report(evaluate()))
