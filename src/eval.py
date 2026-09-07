"""Avaliação de precisão do mapeamento versão→CVE (ground truth + scoring).

Determinística (só a base local, sem LLM/rede): pega regressões no mapeamento e
confirma que versões vulneráveis conhecidas retornam as CVEs certas. A métrica
principal é RECALL (não deixar CVE crítica de fora — o problema de falso negativo
que vimos no OpenSSH 8.9p1 x CVE-2024-6387).
"""

from __future__ import annotations

import json

from src.cve_db import query_by_product

# (produto, versão, CVEs esperadas, nota). "expected" é o conjunto MÍNIMO que
# DEVE aparecer (as CVEs críticas/conhecidas). "expected" vazio + versão recente
# = alvo NÃO vulnerável (qualquer CVE retornada é falso positivo).
GROUND_TRUTH = [
    {"product": "openssh", "version": "8.9p1", "expected": ["CVE-2024-6387", "CVE-2023-38408"],
     "note": "regreSSHion RCE + PKCS#11"},
    {"product": "vsftpd", "version": "2.3.4", "expected": ["CVE-2011-2523"],
     "note": "backdoor famoso"},
    {"product": "nginx", "version": "1.18.0", "expected": ["CVE-2021-23017", "CVE-2023-44487"],
     "note": "resolver off-by-one + HTTP/2 rapid reset"},
    {"product": "nginx", "version": "1.27.4", "expected": [],
     "note": "recente — não deve ter CVE conhecida"},
]


def evaluate(ground_truth: list[dict] | None = None) -> dict:
    gt = ground_truth or GROUND_TRUTH
    results = []
    total_expected = 0
    total_found = 0
    for entry in gt:
        found = {c["cve_id"] for c in query_by_product(entry["product"], entry["version"])}
        expected = set(entry["expected"])
        found_expected = found & expected
        missed = expected - found
        # FP: para "not_vulnerable" (expected vazio), qualquer CVE retornada é FP.
        fp = (len(found) - len(found_expected)) if expected else len(found)
        total_expected += len(expected)
        total_found += len(found_expected)
        results.append({
            **entry,
            "found": sorted(found),
            "found_expected": sorted(found_expected),
            "missed": sorted(missed),
            "fp": fp,
        })
    recall = total_found / total_expected if total_expected else 1.0
    missed_all = sorted({m for r in results for m in r["missed"]})
    return {
        "recall": recall,
        "total_expected": total_expected,
        "total_found": total_found,
        "missed": missed_all,
        "results": results,
    }


def format_report(result: dict) -> str:
    lines = [
        "AVALIAÇÃO DE PRECISÃO (mapeamento versão→CVE)",
        f"  recall: {result['recall']:.0%} ({result['total_found']}/{result['total_expected']} CVEs esperadas encontradas)",
        "",
    ]
    if result["missed"]:
        lines.append("  CVEs PERDIDAS (falso negativo):")
        for m in result["missed"]:
            lines.append(f"    - {m}")
        lines.append("")
    for r in result["results"]:
        status = "OK" if not r["missed"] else f"FALTA {', '.join(r['missed'])}"
        fp_note = f" | {r['fp']} CVE(s) inesperada(s)" if r["fp"] else ""
        lines.append(f"  {r['product']} {r['version']} ({r['note']}): {status}{fp_note}")
        if r["found"]:
            lines.append(f"      encontradas: {', '.join(r['found'][:8])}{'…' if len(r['found']) > 8 else ''}")
    return "\n".join(lines)


def evaluate_mission(record: dict, findings: list[dict] | None = None) -> dict:
    """Métricas do AGENTE (estilo Ragas) derivadas de um mission_log JSON.

    `record` é o dict do mission_log (steps, status, final...). `findings`
    (opcional) é a lista de achados da base (para validade/evidência).
    """
    steps = record.get("steps", [])
    total_calls = 0
    repeated = 0
    errors = 0
    seen: set[tuple] = set()
    tool_names: dict[str, int] = {}
    for s in steps:
        for tc in s.get("tool_calls", []):
            fn = tc.get("function", {}).get("name", "?")
            args = tc.get("function", {}).get("arguments", "") or ""
            total_calls += 1
            tool_names[fn] = tool_names.get(fn, 0) + 1
            key = (fn, args)
            if key in seen:
                repeated += 1
            seen.add(key)
        for tr in s.get("tool_results", []):
            text = tr if isinstance(tr, str) else json.dumps(tr, ensure_ascii=False)
            if "ERRO" in text or "Traceback" in text:
                errors += 1

    metrics: dict = {
        "total_steps": record.get("total_steps", len(steps)),
        "total_tool_calls": total_calls,
        "repeated_calls": repeated,
        "tool_selection": 1.0 - (repeated / total_calls) if total_calls else 1.0,
        "error_rate": errors / total_calls if total_calls else 0.0,
        "objective_achievement": 1.0 if record.get("status") == "done" else 0.0,
        "tool_diversity": len(tool_names),
    }

    if findings is not None:
        n = len(findings)
        confirmed = sum(1 for f in findings if f.get("status") == "confirmed")
        unverified = sum(1 for f in findings if f.get("status") == "unverified")
        with_evidence = sum(1 for f in findings if f.get("evidence"))
        metrics["finding_validity"] = confirmed / n if n else 0.0
        metrics["evidence_quality"] = with_evidence / n if n else 0.0
        metrics["unverified_count"] = unverified
    return metrics


def format_mission_report(m: dict) -> str:
    lines = [
        "AVALIAÇÃO DE MISSÃO (métricas do agente)",
        f"  passos: {m['total_steps']} | chamadas de tool: {m['total_tool_calls']} "
        f"| tools distintas: {m['tool_diversity']}",
        f"  tool_selection (sem repetição): {m['tool_selection']:.0%} "
        f"({m['repeated_calls']} repetida(s))",
        f"  error_rate: {m['error_rate']:.0%}",
        f"  objective_achievement (DONE): {m['objective_achievement']:.0%}",
    ]
    if "finding_validity" in m:
        lines.append(f"  finding_validity (confirmados): {m['finding_validity']:.0%}")
        lines.append(
            f"  evidence_quality (com evidência): {m['evidence_quality']:.0%} "
            f"({m['unverified_count']} não verificados)"
        )
    return "\n".join(lines)
