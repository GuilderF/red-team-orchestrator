"""Benchmark end-to-end: pontua uma MISSÃO inteira (TP/FP/FN/F1) contra ground-truth.

O ground-truth declara, por alvo, quais CVEs DEVEM ser encontradas. A missão
produz findings (host + cve + status). A pontuação compara os dois e calcula
precisão/recall/F1 — a régua objetiva pra medir se o agente está melhorando
(rodar antes/depois de cada mudança). Determinístico, sem LLM/rede.
"""

from __future__ import annotations

# Casos de benchmark: (nome, host, CVEs esperadas). Usa os alvos do ~/ultron-lab/
# (nginx 1.18.0, vsftpd 2.3.4) + openssh. `expected_cves` vazio = alvo NÃO
# vulnerável (qualquer achado nele é falso positivo).
BENCH_CASES: list[dict] = [
    {"name": "nginx-1.18.0", "host": "nginx-1.18.0",
     "expected_cves": ["CVE-2021-23017", "CVE-2023-44487"]},
    {"name": "vsftpd-2.3.4", "host": "vsftpd-2.3.4",
     "expected_cves": ["CVE-2011-2523"]},
    {"name": "openssh-8.9p1", "host": "openssh-8.9p1",
     "expected_cves": ["CVE-2024-6387", "CVE-2023-38408"]},
    {"name": "nginx-1.27.4 (não vulnerável)", "host": "nginx-1.27.4",
     "expected_cves": []},
]


def score_mission(findings: list[dict], cases: list[dict] | None = None) -> dict:
    """Pontua os findings de uma missão contra o ground-truth (TP/FP/FN/F1).

    `findings` = lista de dicts da base ({host, cve, ...}). Devolve
    {tp, fp, fn, precision, recall, f1, per_case}.
    """
    cases = cases or BENCH_CASES

    tp = 0
    fp = 0
    per_case: list[dict] = []
    for c in cases:
        host = c["host"]
        exp = set(c["expected_cves"])
        found: set[str] = set()
        for f in findings:
            if f.get("host") == host:
                cve = f.get("cve")
                if cve:
                    found.add(str(cve))
        tp_c = len(found & exp)
        fp_c = len(found - exp)
        fn_c = len(exp - found)
        tp += tp_c
        fp += fp_c
        per_case.append({**c, "found": sorted(found), "tp": tp_c,
                         "fp": fp_c, "fn": fn_c})

    fn = sum(c["fn"] for c in per_case)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) else 0.0)
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": precision, "recall": recall, "f1": f1,
            "per_case": per_case}


def format_benchmark(result: dict) -> str:
    lines = [
        "BENCHMARK DE MISSÃO (TP/FP/FN/F1)",
        f"  TP {result['tp']} | FP {result['fp']} | FN {result['fn']}",
        f"  precisão {result['precision']:.0%} | recall {result['recall']:.0%} "
        f"| F1 {result['f1']:.0%}",
        "",
    ]
    for c in result["per_case"]:
        if c["fn"] == 0 and c["fp"] == 0:
            ok = "OK"
        else:
            ok = f"FN {c['fn']} | FP {c['fp']}"
        lines.append(f"  {c['name']}: {ok}")
        if c["found"]:
            lines.append(f"      achadas: {', '.join(c['found'])}")
    return "\n".join(lines)
