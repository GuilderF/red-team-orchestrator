"""Avaliação de precisão do mapeamento versão→CVE (ground truth + scoring).

Determinística (só a base local, sem LLM/rede): pega regressões no mapeamento e
confirma que versões vulneráveis conhecidas retornam as CVEs certas. A métrica
principal é RECALL (não deixar CVE crítica de fora — o problema de falso negativo
que vimos no OpenSSH 8.9p1 x CVE-2024-6387).
"""

from __future__ import annotations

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
