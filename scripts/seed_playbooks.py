"""Semeia os playbooks iniciais em ~/.redteam/playbooks/.

Uso: python3 scripts/seed_playbooks.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.playbooks import DEFAULT_PLAYBOOKS, Playbooks


def main() -> None:
    pb = Playbooks()
    for name, content in DEFAULT_PLAYBOOKS.items():
        pb.save(name, content)
        print(f"seeded: {name}")


if __name__ == "__main__":
    main()
