"""Base de dados local de CVEs (SQLite) para mapear produto/versão -> CVE.

Entrada: JSON da NVD CVE API 2.0 (cada arquivo contém {"vulnerabilities":
[{"cve": {...}}]}). O build lê esses arquivos e popula um SQLite; a consulta
devolve CANDIDATOS (o matching versão->CPE é fuzzy). Confirmação é papel de
scanner determinístico (nuclei), nunca do LLM — ver regra 7 do RoE.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterable

DEFAULT_DB_PATH = Path.home() / ".redteam" / "cve.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    description TEXT,
    severity TEXT,
    cvss REAL,
    vector TEXT,
    published TEXT
);
CREATE TABLE IF NOT EXISTS cpe (
    cve_id TEXT,
    vendor TEXT,
    product TEXT,
    version TEXT,
    version_start_incl TEXT,
    version_start_excl TEXT,
    version_end_incl TEXT,
    version_end_excl TEXT
);
CREATE INDEX IF NOT EXISTS idx_cpe_product ON cpe(product);
CREATE INDEX IF NOT EXISTS idx_cpe_vendor ON cpe(vendor);
CREATE INDEX IF NOT EXISTS idx_cpe_cve ON cpe(cve_id);
"""

_WILDCARD = {"*", "-", "NA", ""}


def _version_tuple(v: str | None) -> tuple:
    """Quebra '1.18.0'/'11.1.2-h3' em tupla comparável (núm. antes de string)."""
    parts = re.split(r"[^0-9A-Za-z]+", (v or "").strip())
    out: list[tuple[int, Any]] = []
    for p in parts:
        if not p:
            continue
        out.append((0, int(p)) if p.isdigit() else (1, p.lower()))
    return tuple(out)


def _in_range(v: str, start_incl, start_excl, end_incl, end_excl) -> bool:
    tv = _version_tuple(v)
    if start_incl and tv < _version_tuple(start_incl):
        return False
    if start_excl and tv <= _version_tuple(start_excl):
        return False
    if end_incl and tv > _version_tuple(end_incl):
        return False
    if end_excl and tv >= _version_tuple(end_excl):
        return False
    return True


def _parse_criteria(criteria: str) -> dict[str, str]:
    # cpe:2.3:part:vendor:product:version:...
    parts = (criteria or "").split(":")
    if len(parts) < 6:
        return {"vendor": "", "product": "", "version": ""}
    return {"vendor": parts[3], "product": parts[4], "version": parts[5]}


def _iter_cve_records(files: Iterable[Path]) -> Iterable[dict]:
    for f in files:
        data = json.loads(Path(f).read_text(encoding="utf-8"))
        for vuln in data.get("vulnerabilities", []):
            cve = vuln.get("cve", {})
            cid = (cve.get("id") or "").strip()
            if not cid:
                continue
            desc = ""
            for d in cve.get("descriptions", []) or []:
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
            if not desc and cve.get("descriptions"):
                desc = cve["descriptions"][0].get("value", "")

            severity = cvss = vector = None
            metrics = cve.get("metrics") or {}
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                lst = metrics.get(key) or []
                if not lst:
                    continue
                cd = lst[0].get("cvssData") or {}
                severity = cd.get("baseSeverity") or severity
                if cd.get("baseScore") is not None:
                    cvss = cd.get("baseScore")
                vector = cd.get("vectorString") or vector
                break

            matches = []
            for cfg in cve.get("configurations") or []:
                for node in cfg.get("nodes") or []:
                    for m in node.get("cpeMatch") or []:
                        if m.get("vulnerable") is False:
                            continue
                        crit = _parse_criteria(m.get("criteria", ""))
                        matches.append({
                            "vendor": crit["vendor"],
                            "product": crit["product"],
                            "version": crit["version"],
                            "start_incl": m.get("versionStartIncluding"),
                            "start_excl": m.get("versionStartExcluding"),
                            "end_incl": m.get("versionEndIncluding"),
                            "end_excl": m.get("versionEndExcluding"),
                        })
            yield {
                "id": cid,
                "description": desc,
                "severity": severity,
                "cvss": cvss,
                "vector": vector,
                "published": cve.get("published", ""),
                "cpe_matches": matches,
            }


def build_db(files: Iterable[Path], db_path: Path | str | None = None) -> int:
    """Popula o SQLite a partir de arquivos JSON da NVD. Retorna nº de CVEs."""
    db_path = Path(db_path or DEFAULT_DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.executescript(_SCHEMA)
    n = 0
    try:
        for rec in _iter_cve_records(files):
            conn.execute(
                "INSERT OR REPLACE INTO cves "
                "(cve_id, description, severity, cvss, vector, published) "
                "VALUES (?,?,?,?,?,?)",
                (rec["id"], (rec["description"] or "")[:2000], rec["severity"],
                 rec["cvss"], rec["vector"], rec["published"]),
            )
            for m in rec["cpe_matches"]:
                conn.execute(
                    "INSERT INTO cpe (cve_id, vendor, product, version, "
                    "version_start_incl, version_start_excl, version_end_incl, "
                    "version_end_excl) VALUES (?,?,?,?,?,?,?,?)",
                    (rec["id"], m["vendor"], m["product"], m["version"],
                     m["start_incl"], m["start_excl"], m["end_incl"], m["end_excl"]),
                )
            n += 1
        conn.commit()
    finally:
        conn.close()
    return n


def _connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    p = Path(db_path or DEFAULT_DB_PATH)
    if not p.is_file():
        raise FileNotFoundError(
            f"Base CVE não encontrada: {p}. Rode scripts/build_cve_db.py primeiro."
        )
    return sqlite3.connect(str(p))


def query_cve(cve_id: str, db_path: Path | str | None = None) -> dict | None:
    cve_id = (cve_id or "").strip().upper()
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT cve_id, description, severity, cvss, vector, published "
            "FROM cves WHERE cve_id = ?", (cve_id,)
        ).fetchone()
    finally:
        conn.close()
    if not row:
        return None
    return dict(zip(("cve_id", "description", "severity", "cvss", "vector", "published"), row))


def _matches(ver, version, si, se, ei, ee) -> bool:
    """True se esta entrada CPE cobre a `version` consultada."""
    if ver not in _WILDCARD:
        return _version_tuple(ver) == _version_tuple(version)
    if any(b for b in (si, se, ei, ee)):
        return _in_range(version, si, se, ei, ee)
    return True  # version '*' sem faixas: afeta todas as versões


def _quality(ver, si, se, ei, ee) -> str:
    if ver not in _WILDCARD:
        return "exact"
    if any(b for b in (si, se, ei, ee)):
        return "range"
    return "product"


def _range_str(ver, si, se, ei, ee) -> str:
    """Devolve uma descrição legível da faixa/versão afetada desta CPE."""
    if ver not in _WILDCARD:
        return ver
    parts = []
    if si:
        parts.append(f">= {si}")
    if se:
        parts.append(f"> {se}")
    if ei:
        parts.append(f"<= {ei}")
    if ee:
        parts.append(f"< {ee}")
    return " ".join(parts) if parts else "*"


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, None: 4}


def query_by_product(product: str, version: str | None = None,
                     db_path: Path | str | None = None, limit: int = 50) -> list[dict]:
    """Devolve CVEs candidatos para produto (+ versão opcional).

    match: 'exact' (versão exata) > 'range' (dentro da faixa) > 'product'
    (afeta o produto sem casar versão).
    """
    product = (product or "").strip()
    if not product:
        return []
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            "SELECT cve_id, product, version, version_start_incl, version_start_excl, "
            "version_end_incl, version_end_excl FROM cpe "
            "WHERE lower(product) = lower(?) OR lower(vendor) = lower(?)",
            (product, product),
        ).fetchall()
        if not rows:
            like = f"%{product}%"
            rows = conn.execute(
                "SELECT cve_id, product, version, version_start_incl, "
                "version_start_excl, version_end_incl, version_end_excl FROM cpe "
                "WHERE lower(product) LIKE ? OR lower(vendor) LIKE ?",
                (like, like),
            ).fetchall()
    finally:
        conn.close()

    order = {"exact": 0, "range": 1, "product": 2}
    best: dict[str, dict] = {}
    for cve_id, prod, ver, si, se, ei, ee in rows:
        if version and not _matches(ver, version, si, se, ei, ee):
            continue
        q = _quality(ver, si, se, ei, ee)
        cur = best.get(cve_id)
        if cur is None or order[q] < order[cur["match"]]:
            best[cve_id] = {"match": q, "range": _range_str(ver, si, se, ei, ee)}

    if not best:
        return []

    all_ids = list(best.keys())
    conn = _connect(db_path)
    try:
        qmarks = ",".join("?" for _ in all_ids)
        desc_rows = conn.execute(
            f"SELECT cve_id, description, severity, cvss FROM cves "
            f"WHERE cve_id IN ({qmarks})", all_ids
        ).fetchall()
    finally:
        conn.close()
    meta = {r[0]: (r[1], r[2], r[3]) for r in desc_rows}

    # Ordena por severidade/CVSS ANTES de truncar, para os candidatos recentes
    # e críticos subirem (em vez de devolver os CVEs mais antigos por inserção).
    ids = sorted(
        all_ids,
        key=lambda c: (_SEVERITY_ORDER.get(meta.get(c, ("", None, None))[1]),
                       -(meta.get(c, ("", None, None))[2] or 0.0)),
    )[:limit]

    out = []
    for cve_id in ids:
        desc, sev, cvss = meta.get(cve_id, ("", None, None))
        out.append({
            "cve_id": cve_id,
            "severity": sev,
            "cvss": cvss,
            "description": (desc or "")[:300],
            "match": best[cve_id]["match"],
            "range": best[cve_id].get("range", ""),
        })
    return out
