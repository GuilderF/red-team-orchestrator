#!/usr/bin/env python3
"""Constrói a base SQLite de CVEs a partir de JSON da NVD CVE API 2.0.

Uso:
  python3 scripts/build_cve_db.py <arquivo.json> [<outro.json> ...]
  python3 scripts/build_cve_db.py --dir <pasta_com_jsons>
  python3 scripts/build_cve_db.py --download [--api-key CHAVE] [--out-dir data/nvd]

--download busca TODOS os CVEs da NVD API 2.0 (pagina e salva em arquivos).
Sem chave: ~12 min (rate-limit 5 req/30s). Com apiKey gratuita (nvd.nist.gov):
~3 min. A base final fica em ~/.redteam/cve.db por padrão (--db para mudar).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.cve_db import DEFAULT_DB_PATH, build_db  # noqa: E402

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_PAGE = 2000


def _fetch(url: str, timeout: int = 180) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "redteam-orchestrator/0.1"})
    last_err = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (403, 429):
                wait = 6 * (attempt + 1)
                print(f"  (HTTP {e.code}) aguardando {wait}s e tentando de novo...")
                time.sleep(wait)
                continue
            raise
    raise last_err


def download_nvd(out_dir: Path, api_key: str | None = None) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    params: dict = {"resultsPerPage": RESULTS_PER_PAGE, "startIndex": 0}
    if api_key:
        params["apiKey"] = api_key
    start = 0
    total = 0
    page_no = 0
    while True:
        params["startIndex"] = start
        url = NVD_BASE + "?" + urllib.parse.urlencode(params)
        data = _fetch(url)
        if total == 0:
            total = int(data.get("totalResults", 0))
            print(f"Total de CVEs na NVD: {total}")
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            break
        page_no += 1
        f = out_dir / f"nvd_{start:07d}.json"
        f.write_text(json.dumps({"vulnerabilities": vulns}), encoding="utf-8")
        start += len(vulns)
        print(f"  página {page_no}: {start}/{total} CVEs -> {f.name}")
        if start >= total:
            break
        time.sleep(6.0 if not api_key else 1.2)
    return start


def main() -> int:
    ap = argparse.ArgumentParser(description="Constrói a base CVE (SQLite) a partir da NVD.")
    ap.add_argument("files", nargs="*", help="Arquivo(s) JSON da NVD API 2.0.")
    ap.add_argument("--dir", help="Pasta com arquivos JSON da NVD.")
    ap.add_argument("--download", action="store_true", help="Baixa todos os CVEs da NVD API 2.0.")
    ap.add_argument("--api-key", help="apiKey da NVD (opcional; acelera o download).")
    ap.add_argument("--out-dir", default="data/nvd", help="Pasta das páginas baixadas (default: data/nvd).")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Caminho do SQLite de saída.")
    args = ap.parse_args()

    files: list[Path] = []
    if args.download:
        n = download_nvd(Path(args.out_dir), args.api_key)
        files = sorted(Path(args.out_dir).glob("*.json"))
        if not files:
            print("Nenhum arquivo baixado.")
            return 1
        print(f"Baixados {n} CVEs em {len(files)} arquivo(s).")
    elif args.dir:
        files = sorted(Path(args.dir).glob("*.json"))
    else:
        files = [Path(f) for f in args.files]

    if not files:
        ap.print_help()
        return 1

    print(f"Construindo base a partir de {len(files)} arquivo(s)...")
    count = build_db(files, Path(args.db))
    print(f"OK: {count} CVE(s) gravados em {args.db}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
