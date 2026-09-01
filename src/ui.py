"""Elementos de UI para o CLI do agente (spinner e formatação)."""

from __future__ import annotations

import itertools
import sys
import threading
import time


class Spinner:
    """Spinner animado que roda numa thread enquanto uma operação bloqueia."""

    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, message: str = "Pensando"):
        self.message = message
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _spin(self) -> None:
        for c in itertools.cycle(self.FRAMES):
            if self._stop.is_set():
                break
            sys.stdout.write(f"\r  {c} {self.message}   ")
            sys.stdout.flush()
            time.sleep(0.08)

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=0.5)
        sys.stdout.write("\r" + " " * 70 + "\r")
        sys.stdout.flush()


def truncate(text: str, limit: int = 400) -> str:
    text = (text or "").strip()
    if len(text) > limit:
        return text[:limit] + f"\n  ... [truncado, {len(text) - limit} chars]"
    return text


def make_progress(animated: bool = True):
    """Retorna um callback de progresso para o loop ReAct.

    animated=True: spinner girando (ideal em TTY interativo).
    animated=False: só prints (ideal para logs/não-TTY, como a demo).
    """
    spinner = Spinner()

    def progress(event: str, detail: str) -> None:
        if animated:
            if event == "thinking":
                spinner.message = f"Planejando passo {detail}"
                spinner.start()
            elif event == "tool_call":
                spinner.stop()
                print(f"\n  → [ferramenta] {detail}")
                spinner.message = "Executando"
                spinner.start()
            elif event == "tool_result":
                spinner.stop()
                print(f"    ↳ {truncate(detail)}")
            elif event == "final":
                spinner.stop()
                print("\n  ✓ resposta final")
        else:
            if event == "thinking":
                print(f"\n[passo {detail}] planejando...")
            elif event == "tool_call":
                print(f"  → [ferramenta] {detail}")
            elif event == "tool_result":
                print(f"    ↳ {truncate(detail)}")
            elif event == "final":
                print("  ✓ resposta final")

    return progress
