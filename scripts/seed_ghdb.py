#!/usr/bin/env python3
"""Baixa o Google Hacking Database (GHDB) oficial do Exploit-DB p/ ~/.redteam/ghdb.xml.

Fonte: https://gitlab.com/exploit-database/exploitdb/-/raw/main/ghdb.xml
(OffSec, GPL-2+). É um snapshot estático (~7,9 mil dorks categorizados); rode
de novo quando quiser atualizar.

Uso:
  python3 scripts/seed_ghdb.py
  python3 scripts/seed_ghdb.py --out /caminho/custom/ghdb.xml
"""

from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.tools.ghdb import GHDB_XML, parse_ghdb  # noqa: E402

GHDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/ghdb.xml"


def main() -> int:
    ap = argparse.ArgumentParser(description="Baixa o GHDB oficial do Exploit-DB.")
    ap.add_argument("--out", default=str(GHDB_XML), help="Caminho de saída do XML.")
    args = ap.parse_args()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    print(f"Baixando GHDB de {GHDB_URL} ...")
    req = urllib.request.Request(GHDB_URL, headers={"User-Agent": "curl/8.0"})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            data = r.read()
    except urllib.error.URLError as e:
        print(f"ERRO ao baixar: {e}")
        return 1
    out.write_bytes(data)

    try:
        n = len(parse_ghdb(out))
    except Exception as e:  # noqa: BLE001
        print(f"ERRO: XML baixado inválido: {e}")
        return 1
    print(f"OK: {n} dorks salvos em {out} ({len(data) // 1024} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
