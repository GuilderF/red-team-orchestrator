"""Findings store (SQLite): fonte de verdade dos achados do agente.

As tools determinísticas gravam achados aqui; o relatório final é gerado desta
base (não da memória do LLM), eliminando alucinação e repetição. O agente também
pode registrar achados manualmente via record_finding e consultar/emitir o
relatório via report_findings.
"""

from __future__ import annotations

import datetime
import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = Path.home() / ".redteam" / "findings.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    port TEXT,
    service TEXT,
    version TEXT,
    finding_type TEXT,
    severity TEXT,
    cve TEXT,
    title TEXT NOT NULL,
    details TEXT,
    source TEXT,
    status TEXT DEFAULT 'open',
    evidence TEXT,
    created_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(host);
CREATE TABLE IF NOT EXISTS targets (
    host TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS plan (
    step TEXT PRIMARY KEY,
    done INTEGER DEFAULT 0,
    pos INTEGER
);
CREATE TABLE IF NOT EXISTS techniques (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    technique TEXT NOT NULL,
    tactic TEXT,
    note TEXT,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS lessons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_type TEXT,
    technique TEXT,
    cve TEXT,
    outcome TEXT,
    note TEXT,
    created_at TEXT
);
"""

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _sev_key(sev: str | None) -> int:
    return _SEV_ORDER.get((sev or "").lower(), 5)


# Severidades que tornam um host "VULNERÁVEL" (low/info não contam como vuln).
_VULN_SEVS = {"critical", "high", "medium"}


def _cve_meta(cve_id: str) -> str:
    """Nota 'CVSS X.X (severity)' para uma CVE, via cve.db ('' se ausente/erro)."""
    try:
        from src.cve_db import query_cve
        m = query_cve(cve_id)
    except Exception:  # noqa: BLE001 - nunca quebrar o relatório por CVSS
        return ""
    if not m or m.get("cvss") is None:
        return ""
    sev = m.get("severity") or ""
    return f" CVSS {m['cvss']:.1f} ({sev})"


def _verdict(findings: list[dict]) -> tuple[bool, dict[str, int]]:
    """(vulnerável?, contagem por severidade). Ignora achados não verificados/refutados."""
    counts: dict[str, int] = {}
    for f in findings:
        if (f.get("status") or "open") in {"unverified", "refuted"}:
            continue
        s = (f.get("severity") or "info").lower()
        counts[s] = counts.get(s, 0) + 1
    return any(s in _VULN_SEVS for s in counts), counts


_store: "FindingsStore | None" = None


def init_store(path: Path | str | None = None) -> "FindingsStore":
    global _store
    _store = FindingsStore(path or DEFAULT_DB_PATH)
    return _store


def get_store() -> "FindingsStore":
    global _store
    if _store is None:
        _store = FindingsStore(DEFAULT_DB_PATH)
    return _store


class FindingsStore:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path or DEFAULT_DB_PATH)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self._migrate()

    def _migrate(self) -> None:
        """Adiciona colunas novas a bases antigas (status/evidence) sem recriar."""
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(findings)").fetchall()}
        if "status" not in cols:
            self._conn.execute("ALTER TABLE findings ADD COLUMN status TEXT DEFAULT 'open'")
        if "evidence" not in cols:
            self._conn.execute("ALTER TABLE findings ADD COLUMN evidence TEXT")
        self._conn.commit()

    def add_finding(
        self,
        host: str,
        title: str,
        *,
        finding_type: str | None = None,
        port: str | None = None,
        service: str | None = None,
        version: str | None = None,
        severity: str | None = None,
        cve: str | None = None,
        details: str | None = None,
        source: str | None = None,
        status: str = "open",
    ) -> int | None:
        """Insere um achado; devolve o id, ou None se duplicado.

        `status` marca o estado de verificação: 'open' (auto-detectado por tool),
        'unverified' (reivindicado pelo LLM, sem tool-receipt), 'confirmed'/
        'refuted' (após verify_finding).
        """
        host = (host or "").strip()
        title = (title or "").strip()
        if not host or not title:
            return None
        dup = self._conn.execute(
            "SELECT id FROM findings WHERE host = ? AND title = ? AND COALESCE(cve,'') = COALESCE(?,'')",
            (host, title, cve or ""),
        ).fetchone()
        if dup:
            return None
        created = datetime.datetime.now(datetime.UTC).isoformat()
        cur = self._conn.execute(
            "INSERT INTO findings (host, port, service, version, finding_type, severity, "
            "cve, title, details, source, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (host, port, service, version, finding_type, severity, cve, title, details, source, status, created),
        )
        self._conn.commit()
        return cur.lastrowid

    def list_findings(self, host: str | None = None) -> list[dict]:
        cols = ["host", "port", "service", "version", "finding_type", "severity",
                "cve", "title", "details", "source", "status", "evidence"]
        if host:
            rows = self._conn.execute(
                "SELECT " + ", ".join(cols) + " FROM findings WHERE host = ? ORDER BY id",
                (host,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT " + ", ".join(cols) + " FROM findings ORDER BY host, id"
            ).fetchall()
        return [dict(zip(cols, r)) for r in rows]

    def hosts(self) -> list[str]:
        rows = self._conn.execute("SELECT DISTINCT host FROM findings ORDER BY host").fetchall()
        return [r[0] for r in rows]

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]

    def set_status(self, host: str, title: str, status: str, cve: str | None = None) -> int:
        """Marca o achado como 'confirmed'/'refuted'/... Devolve nº de linhas afetadas."""
        q = "UPDATE findings SET status = ? WHERE host = ? AND title = ?"
        args: list = [status, host, title]
        if cve:
            q += " AND COALESCE(cve,'') = COALESCE(?,'')"
            args.append(cve)
        cur = self._conn.execute(q, args)
        self._conn.commit()
        return cur.rowcount

    def attach_evidence(self, host: str, title: str, evidence: str) -> int:
        """Vincula um arquivo de evidência (caminho) a um achado."""
        cur = self._conn.execute(
            "UPDATE findings SET evidence = ? WHERE host = ? AND title = ?",
            (evidence, host, title),
        )
        self._conn.commit()
        return cur.rowcount

    def report(self, host: str | None = None) -> str:
        """Relatório determinístico: veredito (vulnerável/não) POR HOST + achados.

        Inclui os alvos declarados (via load_targets) mesmo SEM achado, marcando-os
        explicitamente como "nenhuma vulnerabilidade identificada" — para o
        relatório responder claramente, por host, se ele é vulnerável ou não.
        """
        if host:
            hosts = [host]
        else:
            hosts: list[str] = []
            for h in self.targets() + self.hosts():
                if h not in hosts:
                    hosts.append(h)
            if not hosts:
                return "(nenhum achado registrado)"
        lines: list[str] = []
        total = 0
        vuln_hosts = 0
        for h in hosts:
            fs = self.list_findings(h)
            total += len(fs)
            if _verdict(fs)[0]:
                vuln_hosts += 1
        lines.append(
            f"Relatório de achados — {total} achado(s) em {len(hosts)} host(s) "
            f"analisado(s); {vuln_hosts} host(s) VULNERÁVEL(is):"
        )
        for h in hosts:
            findings = self.list_findings(h)
            findings.sort(key=lambda f: _sev_key(f.get("severity")))
            lines.append("")
            if not findings:
                lines.append(f"[{h}] — nenhum achado → NENHUMA VULNERABILIDADE IDENTIFICADA")
                continue
            vulnerable, counts = _verdict(findings)
            sev_str = ", ".join(
                f"{n} {s}" for s, n in sorted(counts.items(), key=lambda kv: _sev_key(kv[0]))
            )
            verdict = "VULNERÁVEL" if vulnerable else "SEM VULNERABILIDADE CRÍTICA (apenas low/info)"
            lines.append(f"[{h}] — {len(findings)} achado(s) [{sev_str}] → {verdict}")
            for f in findings:
                sev = f" [{f['severity']}]" if f.get("severity") else ""
                cve = ""
                if f.get("cve"):
                    cve = f" ({f['cve']})" + _cve_meta(f["cve"])
                port = f" porta {f['port']}" if f.get("port") else ""
                status = f.get("status") or "open"
                st = "" if status == "open" else f" [{status}]"
                line = f"  -{sev}{cve}{port}{st} {f['title']}"
                if f.get("version"):
                    line += f" — {f['version']}"
                if f.get("details"):
                    line += f" — {f['details']}"
                if f.get("evidence"):
                    line += f" — evidência: {f['evidence']}"
                lines.append(line)
        return "\n".join(lines)

    def set_targets(self, hosts) -> None:
        """Define a lista de alvos do objetivo (para acompanhar progresso)."""
        self._conn.execute("DELETE FROM targets")
        for h in hosts:
            h = str(h).strip()
            if h and h != "*":
                self._conn.execute("INSERT OR IGNORE INTO targets (host) VALUES (?)", (h,))
        self._conn.commit()

    def targets(self) -> list[str]:
        rows = self._conn.execute("SELECT host FROM targets ORDER BY host").fetchall()
        return [r[0] for r in rows]

    def pending_targets(self) -> list[str]:
        """Alvos ainda sem nenhum achado (proxy de 'não escaneado')."""
        rows = self._conn.execute(
            "SELECT t.host FROM targets t WHERE NOT EXISTS "
            "(SELECT 1 FROM findings f WHERE f.host = t.host) ORDER BY t.host"
        ).fetchall()
        return [r[0] for r in rows]

    # ------------------------------------------------------------------
    # Plano da missão (checklist plan-first)
    # ------------------------------------------------------------------
    def set_plan(self, steps: list[str]) -> None:
        self._conn.execute("DELETE FROM plan")
        for i, s in enumerate(steps):
            s = str(s).strip()
            if s:
                self._conn.execute(
                    "INSERT OR IGNORE INTO plan (step, done, pos) VALUES (?, 0, ?)", (s, i)
                )
        self._conn.commit()

    def get_plan(self) -> list[dict]:
        rows = self._conn.execute("SELECT step, done FROM plan ORDER BY pos").fetchall()
        return [{"step": r[0], "done": bool(r[1])} for r in rows]

    def mark_step_done(self, step: str) -> int:
        cur = self._conn.execute("UPDATE plan SET done = 1 WHERE step = ?", (step,))
        self._conn.commit()
        return cur.rowcount

    def clear_plan(self) -> None:
        self._conn.execute("DELETE FROM plan")
        self._conn.commit()

    def clear(self) -> None:
        self._conn.execute("DELETE FROM findings")
        self._conn.execute("DELETE FROM targets")
        self._conn.execute("DELETE FROM plan")
        self._conn.execute("DELETE FROM techniques")
        self._conn.execute("DELETE FROM lessons")
        self._conn.commit()

    # ------------------------------------------------------------------
    # Cobertura MITRE (técnicas aplicadas durante o engajamento)
    # ------------------------------------------------------------------
    def record_technique(self, technique: str, tactic: str | None = None,
                         note: str | None = None) -> int | None:
        created = datetime.datetime.now(datetime.UTC).isoformat()
        cur = self._conn.execute(
            "INSERT INTO techniques (technique, tactic, note, created_at) VALUES (?,?,?,?)",
            (technique, tactic, note, created),
        )
        self._conn.commit()
        return cur.lastrowid

    def list_techniques(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT technique, tactic, note FROM techniques ORDER BY id"
        ).fetchall()
        return [{"technique": r[0], "tactic": r[1], "note": r[2]} for r in rows]

    def clear_techniques(self) -> None:
        self._conn.execute("DELETE FROM techniques")
        self._conn.commit()

    # ------------------------------------------------------------------
    # Lições aprendidas (memória cross-missão: o que funcionou p/ reuso)
    # ------------------------------------------------------------------
    def record_lesson(self, host_type: str, technique: str | None = None,
                      cve: str | None = None, outcome: str | None = None,
                      note: str | None = None) -> int | None:
        created = datetime.datetime.now(datetime.UTC).isoformat()
        cur = self._conn.execute(
            "INSERT INTO lessons (host_type, technique, cve, outcome, note, created_at) "
            "VALUES (?,?,?,?,?,?)",
            (host_type, technique, cve, outcome, note, created),
        )
        self._conn.commit()
        return cur.lastrowid

    def list_lessons(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT host_type, technique, cve, outcome, note FROM lessons ORDER BY id DESC"
        ).fetchall()
        return [{"host_type": r[0], "technique": r[1], "cve": r[2],
                 "outcome": r[3], "note": r[4]} for r in rows]

    def query_lessons(self, host_type: str | None = None,
                      technique: str | None = None,
                      cve: str | None = None) -> list[dict]:
        q = "SELECT host_type, technique, cve, outcome, note FROM lessons WHERE 1=1"
        args: list[str] = []
        if host_type:
            q += " AND host_type = ?"
            args.append(host_type)
        if technique:
            q += " AND technique = ?"
            args.append(technique)
        if cve:
            q += " AND cve = ?"
            args.append(cve)
        q += " ORDER BY id DESC"
        rows = self._conn.execute(q, args).fetchall()
        return [{"host_type": r[0], "technique": r[1], "cve": r[2],
                 "outcome": r[3], "note": r[4]} for r in rows]

    def clear_lessons(self) -> None:
        self._conn.execute("DELETE FROM lessons")
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()
        global _store
        if _store is self:
            _store = None
