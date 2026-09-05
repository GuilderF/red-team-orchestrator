"""Testes da base CVE (build + query) com um fixture NVD API 2.0."""

import json
import tempfile
import unittest
from pathlib import Path

from src.cve_db import build_db, query_by_product, query_cve

FIXTURE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-0001",
                "descriptions": [{"lang": "en", "value": "nginx arbitrary file read."}],
                "published": "2024-01-01T00:00:00",
                "metrics": {"cvssMetricV31": [{"cvssData": {
                    "baseScore": 9.8, "baseSeverity": "CRITICAL",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                }}]},
                "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                    {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                     "versionEndExcluding": "1.18.0"},
                    {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"},
                ]}]}],
            }
        },
        {
            "cve": {
                "id": "CVE-2024-0002",
                "descriptions": [{"lang": "en", "value": "apache httpd vuln."}],
                "metrics": {"cvssMetricV31": [{"cvssData": {
                    "baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/x",
                }}]},
                "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                    {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},
                ]}]}],
            }
        },
    ]
}


class TestCveDb(unittest.TestCase):
    def _build(self, tmp):
        f = Path(tmp) / "nvd.json"
        f.write_text(json.dumps(FIXTURE), encoding="utf-8")
        db = Path(tmp) / "cve.db"
        n = build_db([f], db)
        return db, n

    def test_build_counts_cves(self):
        with tempfile.TemporaryDirectory() as d:
            db, n = self._build(d)
            self.assertEqual(n, 2)
            self.assertTrue(db.is_file())

    def test_query_cve(self):
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            c = query_cve("CVE-2024-0001", db)
            self.assertIsNotNone(c)
            self.assertEqual(c["severity"], "CRITICAL")
            self.assertEqual(c["cvss"], 9.8)

    def test_query_cve_missing(self):
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            self.assertIsNone(query_cve("CVE-9999-0000", db))

    def test_product_exact_version(self):
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            rows = query_by_product("nginx", "1.18.0", db)
            self.assertEqual([r["cve_id"] for r in rows], ["CVE-2024-0001"])
            self.assertEqual(rows[0]["match"], "exact")

    def test_product_range_version(self):
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            rows = query_by_product("nginx", "1.17.0", db)
            self.assertEqual([r["cve_id"] for r in rows], ["CVE-2024-0001"])
            self.assertEqual(rows[0]["match"], "range")

    def test_product_version_not_matching_is_excluded(self):
        # 1.19.0 > 1.18.0 (endExcluding) => fora do range; a outra entrada é pin 1.18.0
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            rows = query_by_product("nginx", "1.19.0", db)
            self.assertEqual(rows, [])

    def test_vendor_match(self):
        # 'apache' casa via vendor (product é 'http_server')
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            rows = query_by_product("apache", None, db)
            self.assertEqual([r["cve_id"] for r in rows], ["CVE-2024-0002"])

    def test_product_match(self):
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            rows = query_by_product("http_server", None, db)
            self.assertEqual([r["cve_id"] for r in rows], ["CVE-2024-0002"])

    def test_product_no_version_dedupes_multiple_cpe(self):
        # CVE-2024-0001 tem 2 CPEs (range '*' e pin '1.18.0'); sem versão, ambas
        # casam e o dedup deve escolher a melhor (exact) sem KeyError.
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            rows = query_by_product("nginx", None, db)
            self.assertEqual([r["cve_id"] for r in rows], ["CVE-2024-0001"])
            self.assertEqual(rows[0]["match"], "exact")

    def test_query_returns_range(self):
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            self.assertEqual(query_by_product("nginx", "1.17.0", db)[0]["range"], "< 1.18.0")
            self.assertEqual(query_by_product("nginx", "1.18.0", db)[0]["range"], "1.18.0")

    def test_no_results(self):
        with tempfile.TemporaryDirectory() as d:
            db, _ = self._build(d)
            self.assertEqual(query_by_product("naoexiste", None, db), [])

    def test_missing_db_raises(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError):
                query_cve("CVE-2024-0001", Path(d) / "x.db")


class TestQuerySort(unittest.TestCase):
    """query_by_product deve priorizar severidade/CVSS antes de truncar (não devolver
    os CVEs mais antigos por ordem de inserção)."""

    def _build_mix(self, tmp):
        fixture = {
            "vulnerabilities": [
                {"cve": {
                    "id": "CVE-1999-0001",
                    "descriptions": [{"lang": "en", "value": "old, sem score."}],
                    "published": "1999-01-01T00:00:00",
                    "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                        {"vulnerable": True, "criteria": "cpe:2.3:a:testprod:testprod:*:*:*:*:*:*:*:*"},
                    ]}]}],
                }},
                {"cve": {
                    "id": "CVE-2024-0001",
                    "descriptions": [{"lang": "en", "value": "recente e critico."}],
                    "published": "2024-01-01T00:00:00",
                    "metrics": {"cvssMetricV31": [{"cvssData": {
                        "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "x"}}]},
                    "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                        {"vulnerable": True, "criteria": "cpe:2.3:a:testprod:testprod:*:*:*:*:*:*:*:*"},
                    ]}]}],
                }},
            ]
        }
        f = Path(tmp) / "nvd.json"
        f.write_text(json.dumps(fixture), encoding="utf-8")
        db = Path(tmp) / "cve.db"
        build_db([f], db)
        return db

    def test_scored_sorted_before_null(self):
        with tempfile.TemporaryDirectory() as d:
            db = self._build_mix(d)
            rows = query_by_product("testprod", None, db)
            self.assertEqual([r["cve_id"] for r in rows],
                             ["CVE-2024-0001", "CVE-1999-0001"])


if __name__ == "__main__":
    unittest.main()
