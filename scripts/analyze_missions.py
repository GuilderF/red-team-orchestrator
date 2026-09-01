#!/usr/bin/env python3
"""Agrega os logs de missão (logs/missions/*.json) e resume o desempenho do modelo.

Métricas: taxa de conclusão, eficiência (passos), erros, loops/repetição de tool,
tools mais usadas e modelos — para avaliar como o cérebro está performando e
achar pontos de melhoria.

Uso:
  python3 scripts/analyze_missions.py              # resumo em texto
  python3 scripts/analyze_missions.py --json       # métricas em JSON
  python3 scripts/analyze_missions.py --dir DIR    # outra pasta de logs
"""

from __future__ import annotations

import argparse
import datetime
import json
from collections import Counter
from pathlib import Path

DEFAULT_LOG_DIR = Path(__file__).resolve().parents[1] / "logs" / "missions"


def _load(log_dir: Path) -> list[dict]:
    missions = []
    for p in sorted(log_dir.glob("*.json")):
        try:
            missions.append(json.loads(p.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, OSError):
            continue
    return missions


def _tool_seq(mission: dict):
    """Sequência de (nome, args_canonizados) chamados na missão, em ordem."""
    seq = []
    for step in mission.get("steps", []):
        for tc in step.get("tool_calls", []):
            args = json.dumps(tc.get("arguments", {}), sort_keys=True, ensure_ascii=False)
            seq.append((tc.get("name", ""), args))
    return seq


def _detect_loops(mission: dict) -> list[str]:
    """Repetição da MESMA tool com os MESMOS argumentos 2+ vezes na missão."""
    counts = Counter(_tool_seq(mission))
    return [f"{name} {args}" for (name, args), c in counts.items() if c >= 2]


def _duration_s(mission: dict) -> float:
    try:
        a = datetime.datetime.fromisoformat(mission.get("started_at", ""))
        b = datetime.datetime.fromisoformat(mission.get("finished_at", ""))
        return (b - a).total_seconds()
    except (ValueError, TypeError):
        return 0.0


def analyze(missions: list[dict]) -> dict:
    total = len(missions)
    status = Counter(m.get("status", "?") for m in missions)
    done = [m for m in missions if m.get("status") == "done"]
    steps_done = [m.get("total_steps", 0) for m in done]
    durs_done = [_duration_s(m) for m in done if _duration_s(m) > 0]

    errors_total = sum(len(m.get("errors", [])) for m in missions)
    error_missions = sum(1 for m in missions if m.get("errors"))
    empty_finals = sum(1 for m in done if not (m.get("final") or "").strip())

    tools: Counter = Counter()
    loops: dict[str, list[str]] = {}
    for m in missions:
        for name, _ in _tool_seq(m):
            tools[name] += 1
        lp = _detect_loops(m)
        if lp:
            loops[m.get("objective", "?")] = lp

    models = Counter(m.get("model", "?") for m in missions)

    return {
        "total": total,
        "status": dict(status),
        "done": len(done),
        "avg_steps_done": round(sum(steps_done) / len(done), 1) if done else 0.0,
        "min_steps_done": min(steps_done) if done else 0,
        "max_steps_done": max(steps_done) if done else 0,
        "avg_duration_s_done": round(sum(durs_done) / len(durs_done), 1) if durs_done else 0.0,
        "max_steps_hits": status.get("max_steps", 0),
        "errors_total": errors_total,
        "error_missions": error_missions,
        "empty_finals": empty_finals,
        "tools": dict(tools.most_common()),
        "loops": loops,
        "models": dict(models),
    }


def render_text(metrics: dict, missions: list[dict]) -> str:
    L: list[str] = []
    total = metrics["total"]
    L.append(f"=== ANÁLISE DE MISSÕES ({total} missão(ões)) ===")
    L.append("")
    L.append("Status:")
    for s in ("done", "max_steps", "error", "gate_blocked"):
        n = metrics["status"].get(s, 0)
        if n:
            L.append(f"  {s:13s} {n} ({100 * n / total:.0f}%)")
    L.append("")
    L.append("Eficiência (missões concluídas):")
    L.append(f"  passos: média {metrics['avg_steps_done']} "
             f"(min {metrics['min_steps_done']}, max {metrics['max_steps_done']})")
    L.append(f"  duração média: {metrics['avg_duration_s_done']}s")
    L.append("")
    L.append("Problemas:")
    L.append(f"  estourou max_steps: {metrics['max_steps_hits']}")
    L.append(f"  erros registrados: {metrics['errors_total']} "
             f"(em {metrics['error_missions']} missão(ões))")
    L.append(f"  respostas finais vazias: {metrics['empty_finals']}")
    L.append(f"  missões com loop/repetição de tool: {len(metrics['loops'])}")
    for obj, lp in metrics["loops"].items():
        L.append(f"    - {(obj or '?')[:45]}: {', '.join(lp[:3])}")
    L.append("")
    L.append("Modelos usados:")
    for m, n in metrics["models"].items():
        L.append(f"  {m}: {n}")
    L.append("")
    L.append("Tools mais usadas:")
    for t, n in metrics["tools"].items():
        L.append(f"  {t}: {n}x")
    L.append("")
    L.append("--- Detalhe por missão ---")
    for m in missions:
        st = m.get("status", "?")
        steps = m.get("total_steps", 0)
        nt = sum(len(s.get("tool_calls", [])) for s in m.get("steps", []))
        ne = len(m.get("errors", []))
        flag = " [loop]" if m.get("objective", "?") in metrics["loops"] else ""
        obj = (m.get("objective") or "?")[:50]
        L.append(f"  {st:12s} {steps:2d} passos  {nt:2d} tools  {ne} erros  {obj}{flag}")
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(DEFAULT_LOG_DIR))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    missions = _load(Path(args.dir))
    if not missions:
        print(f"Nenhum log de missão encontrado em {args.dir}")
        return 0
    metrics = analyze(missions)
    if args.json:
        print(json.dumps(metrics, ensure_ascii=False, indent=2))
    else:
        print(render_text(metrics, missions))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
