"""Fuzzing para descoberta de bugs (0-days) — complemento à análise estática.

Suporta duas engines:
- libFuzzer (clang -fsanitize=fuzzer,address): o harness define
  `LLVMFuzzerTestOneInput(const uint8_t*, size_t)`; o binário resultante É o
  fuzzer. Zero dependência extra (clang já vem no Kali).
- AFL++ (afl-clang-fast + afl-fuzz): mais versátil (inclusive binários SEM
  source via modo QEMU `afl-fuzz -Q`), usa `@@` como placeholder do input.

Fluxo típico: write_file (harness C) -> fuzz_build -> fuzz_run -> fuzz_triage.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from src.tools.registry import Tool, ToolRegistry

MAX_OUTPUT = 6000
_TIMEOUT = 900


def _run(cmd: list[str], timeout: int = _TIMEOUT, env: dict | None = None) -> str:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, encoding="utf-8", errors="replace",
            timeout=timeout, env=env,
        )
    except FileNotFoundError:
        return f"ERRO: binário '{cmd[0]}' não encontrado."
    except subprocess.TimeoutExpired:
        return f"ERRO: timeout ({timeout}s)."
    out = ((proc.stdout or "") + (proc.stderr or "")).strip()
    return out[:MAX_OUTPUT]


def _resolve(lab_root: Path, p: str) -> Path:
    path = Path(p).expanduser()
    if not path.is_absolute():
        path = lab_root / path
    return path


def _require_file(path: Path) -> str | None:
    try:
        if not path.exists():
            return f"ERRO: arquivo não encontrado: {path}"
        if path.is_dir():
            return f"ERRO: '{path}' é um diretório."
    except OSError as e:
        return f"ERRO: não foi possível acessar {path} ({e})."
    return None


def _crash_files(outdir: Path) -> list[Path]:
    """Arquivos de crash (libFuzzer: crash-*; afl: crashes/id:*) no diretório."""
    if not outdir.exists():
        return []
    found: list[Path] = []
    for p in outdir.rglob("*"):
        if not p.is_file():
            continue
        if p.name.startswith("crash-") or "crashes" in p.parts or p.name.startswith("id:"):
            found.append(p)
    return found


# --------------------------------------------------------------------------
# Tools
# --------------------------------------------------------------------------

def fuzz_build_tool(args: dict[str, Any], lab_root: Path) -> str:
    """Compila um harness C/C++ com instrumentação (libFuzzer ou AFL++)."""
    source = _resolve(lab_root, str(args.get("source", "")))
    if err := _require_file(source):
        return err
    engine = str(args.get("engine", "libfuzzer")).strip().lower()
    out_arg = str(args.get("output", "")).strip()
    if out_arg:
        output = _resolve(lab_root, out_arg)
    else:
        output = lab_root / "fuzz" / source.stem
    output.parent.mkdir(parents=True, exist_ok=True)

    if engine == "afl":
        cc = shutil.which("afl-clang-fast")
        if not cc:
            return "ERRO: afl-clang-fast não instalado ('sudo apt install afl++')."
        cmd = [cc, "-g", "-O1", "-o", str(output), str(source)]
        env = {**os.environ, "AFL_USE_ASAN": "1"}
    else:  # libfuzzer
        cc = shutil.which("clang")
        if not cc:
            return "ERRO: clang não instalado."
        cmd = [cc, "-g", "-O1", "-fsanitize=fuzzer,address", "-o", str(output), str(source)]
        env = None

    out = _run(cmd, env=env)
    if not output.exists():
        return "ERRO ao compilar o harness:\n" + (out or "(sem saída do compilador)")
    return (
        f"Harness compilado com sucesso: {output} (engine={engine}).\n"
        f"Rode fuzz_run(target='{output}', engine='{engine}').\n" + (out or "")
    )


def fuzz_run_tool(args: dict[str, Any], lab_root: Path) -> str:
    """Roda o fuzzer por `timeout` segundos e reporta execs/crashes."""
    target = _resolve(lab_root, str(args.get("target", "")))
    if err := _require_file(target):
        return err
    timeout = int(args.get("timeout", 60))
    timeout = max(5, min(timeout, 600))
    engine = str(args.get("engine", "libfuzzer")).strip().lower()

    seeds_arg = str(args.get("seeds", "")).strip()
    seeds = _resolve(lab_root, seeds_arg) if seeds_arg else (lab_root / "fuzz" / "seeds")
    seeds.mkdir(parents=True, exist_ok=True)
    if not any(seeds.iterdir()):
        (seeds / "seed").write_bytes(b"hello world\n")

    if engine == "afl":
        outdir = lab_root / "fuzz" / "afl_out"
        outdir.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "AFL_NO_UI": "1", "AFL_SKIP_CPUFREQ": "1"}
        cmd = [
            "timeout", str(timeout + 15), "afl-fuzz",
            "-V", str(timeout), "-i", str(seeds), "-o", str(outdir),
            "--", str(target), "@@",
        ]
        out = _run(cmd, timeout=timeout + 30, env=env)
    else:  # libfuzzer
        outdir = lab_root / "fuzz" / "crashes"
        outdir.mkdir(parents=True, exist_ok=True)
        cmd = [
            "timeout", str(timeout + 15), str(target),
            f"-max_total_time={timeout}",
            f"-artifact_prefix={outdir}/",
            "-print_final_stats=1",
            str(seeds),
        ]
        out = _run(cmd, timeout=timeout + 30)

    crashes = _crash_files(outdir)
    lines = [
        f"Fuzzing concluído (engine={engine}, {timeout}s).",
        f"Diretório de saída: {outdir}",
        f"Crashes encontrados: {len(crashes)}",
    ]
    for c in crashes[:20]:
        lines.append(f"  - {c} ({c.stat().st_size} bytes)")
    if crashes:
        lines.append("Use fuzz_triage(target=..., crash=...) para analisar cada crash.")
    lines.append("--- saída do fuzzer ---")
    lines.append(out[-3000:] if out else "(sem saída)")
    return "\n".join(lines)


def fuzz_triage_tool(args: dict[str, Any], lab_root: Path) -> str:
    """Reproduz um crash e devolve o relatório (ASAN stack trace)."""
    target = _resolve(lab_root, str(args.get("target", "")))
    if err := _require_file(target):
        return err
    crash = _resolve(lab_root, str(args.get("crash", "")))
    if err := _require_file(crash):
        return err
    env = {**os.environ, "ASAN_OPTIONS": "abort_on_error=1:symbolize=1:detect_leaks=0"}
    # libFuzzer reproduz um crash passando o arquivo como argumento.
    out = _run([str(target), str(crash)], timeout=60, env=env)
    if not out:
        out = "(sem saída — o binário não crashou na reprodução?)"
    return "Reprodução do crash (ASAN):\n" + out


_BUG_RE = re.compile(r"ERROR: AddressSanitizer: ([a-z-]+)", re.IGNORECASE)
_FRAME_RE = re.compile(r"#0\s+0x[0-9a-f]+\s+in\s+(\S+)")


def _bug_class(asan: str) -> str:
    m = _BUG_RE.search(asan)
    return m.group(1) if m else "unknown"


def _crash_frame(asan: str) -> str:
    m = _FRAME_RE.search(asan)
    return m.group(1) if m else "?"


def crash_analyze_tool(args: dict[str, Any], lab_root: Path) -> str:
    """Analisa um crash de fuzzing: classe do bug, local, registradores e exploitabilidade."""
    target = _resolve(lab_root, str(args.get("target", "")))
    if err := _require_file(target):
        return err
    crash = _resolve(lab_root, str(args.get("crash", "")))
    if err := _require_file(crash):
        return err

    env = {**os.environ, "ASAN_OPTIONS": "abort_on_error=1:symbolize=1:detect_leaks=0"}
    asan = _run([str(target), str(crash)], timeout=60, env=env)

    gdb_out = ""
    gdb = shutil.which("gdb")
    if gdb:
        gdb_out = _run(
            [gdb, "-batch", "-nx",
             "-ex", "set env ASAN_OPTIONS=abort_on_error=1",
             "-ex", "run", "-ex", "bt 8",
             "-ex", "info registers rip rsp rax rbx rcx rdx rsi rdi",
             "-ex", "x/5i $rip",
             "--args", str(target), str(crash)],
            timeout=120,
        )

    bug = _bug_class(asan)
    frame = _crash_frame(asan)
    # Sinal de exploitabilidade: o registro RIP veio de um valor controlado?
    rip_controlled = bool(re.search(r"rip\s+0x4141|rip\s+0x6161|rip\s+0x4242", gdb_out, re.IGNORECASE))
    lines = [
        "ANÁLISE DE CRASH — dados reunidos (o modelo deve julgar exploitabilidade e escrever o PoC).",
        "",
        f"Classe do bug (ASAN): {bug}",
        f"Frame do crash: {frame}",
        f"Sinal de RIP controlado (0x41/0x61): {'SIM' if rip_controlled else 'não detectado'}",
        f"Arquivo de crash (entrada que dispara o bug): {crash}",
        "",
        "--- ASAN ---",
        asan[:3000] or "(sem ASAN)",
    ]
    if gdb_out:
        lines += ["", "--- gdb (registradores + disasm no ponto do crash) ---", gdb_out[:3000]]
    lines += [
        "",
        "PRÓXIMO PASSO: registre o bug com record_finding (finding_type=0-day) e, se "
        "explorável, escreva um PoC em ~/.redteam/exploits/ via write_file que reproduza "
        "o crash (a entrada acima já é o trigger). Valide com exploit_test contra o lab.",
    ]
    return "\n".join(lines)


def build_fuzz_tools(registry: ToolRegistry, lab_root: Path) -> None:
    """Registra as tools de fuzzing (fuzz_build, fuzz_run, fuzz_triage)."""
    lab_root = Path(lab_root)
    registry.register(
        Tool(
            name="fuzz_build",
            description=(
                "Compila um harness C/C++ com instrumentação de fuzzing. engine='libfuzzer' "
                "(default, usa clang -fsanitize=fuzzer,address) ou 'afl' (afl-clang-fast). "
                "O harness deve ler input de stdin/arquivo e processar (libFuzzer: definir "
                "LLVMFuzzerTestOneInput). Escreva o harness com write_file e compile com esta tool."
            ),
            parameters={"type": "object", "properties": {
                "source": {"type": "string", "description": "Caminho do harness .c/.cpp (relativo ao lab ou absoluto)."},
                "output": {"type": "string", "description": "Caminho do binário (default: <lab>/fuzz/<nome>)."},
                "engine": {"type": "string", "description": "'libfuzzer' (default) ou 'afl'."},
            }, "required": ["source"]},
            func=lambda a, lr=lab_root: fuzz_build_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="fuzz_run",
            description=(
                "Roda o fuzzer (libFuzzer ou AFL++) por 'timeout' segundos contra um "
                "alvo compilado por fuzz_build, usando as seeds do diretório. Retorna "
                "execs, cobertura e CRASHES encontrados. Use para caçar bugs de memória "
                "(overflow, use-after-free, OOB) que a análise estática não pega."
            ),
            parameters={"type": "object", "properties": {
                "target": {"type": "string", "description": "Binário fuzz target (saída de fuzz_build)."},
                "timeout": {"type": "integer", "description": "Segundos de fuzzing (default 60, máx 600)."},
                "engine": {"type": "string", "description": "'libfuzzer' (default) ou 'afl'."},
                "seeds": {"type": "string", "description": "Diretório de seeds (default: <lab>/fuzz/seeds)."},
            }, "required": ["target"]},
            func=lambda a, lr=lab_root: fuzz_run_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="fuzz_triage",
            description=(
                "Reproduz um arquivo de crash contra o alvo e devolve o relatório ASAN "
                "(stack trace do bug). Use para confirmar se um crash é um bug REAL de "
                "memória (e classificar severidade) antes de registrar em findings/."
            ),
            parameters={"type": "object", "properties": {
                "target": {"type": "string", "description": "Binário fuzz target."},
                "crash": {"type": "string", "description": "Caminho do arquivo de crash (saída de fuzz_run)."},
            }, "required": ["target", "crash"]},
            func=lambda a, lr=lab_root: fuzz_triage_tool(a, lr),
        )
    )
    registry.register(
        Tool(
            name="crash_analyze",
            description=(
                "Analisa um crash de fuzzing para EXPLOITABILIDADE: re-executa o crash "
                "(relatório ASAN: classe do bug + stack trace) e roda gdb (backtrace, "
                "registradores rip/rsp/rax e disasm no ponto do crash) para julgar se o "
                "RIP é controlável (primitiva de hijack) ou se é leitura/escrita fora de "
                "limite. Devolve os dados estruturados para o modelo avaliar e escrever o "
                "PoC. Use DEPOIS do fuzz_triage para transformar um crash em um candidato "
                "a 0-day."
            ),
            parameters={"type": "object", "properties": {
                "target": {"type": "string", "description": "Binário fuzz target."},
                "crash": {"type": "string", "description": "Caminho do arquivo de crash."},
            }, "required": ["target", "crash"]},
            func=lambda a, lr=lab_root: crash_analyze_tool(a, lr),
        )
    )
