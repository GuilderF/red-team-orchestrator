"""Testes do módulo de vuln research (tools de engenharia reversa)."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.registry import ToolRegistry
from src.tools.research import (
    _find_ghidra,
    _match_dangerous,
    _require_file,
    _resolve,
    bin_info_tool,
    build_lab_tools,
    build_research_tools,
    check_hardening_tool,
    find_dangerous_calls_tool,
    ghidra_decompile_tool,
    lab_status_tool,
    search_strings_tool,
)


def _armed_gate():
    gate = AuthorizationGate()
    gate.declare_objective("analisar binario")
    gate.confirm_objective()
    gate.confirm_authorization(scope={"hosts": ["127.0.0.1"]})
    return gate


class TestResolve(unittest.TestCase):
    def test_relative_resolves_against_lab(self):
        self.assertEqual(_resolve(Path("/lab"), "targets/foo/foo.bin"), Path("/lab/targets/foo/foo.bin"))

    def test_absolute_unchanged(self):
        self.assertEqual(_resolve(Path("/lab"), "/etc/passwd"), Path("/etc/passwd"))


class TestRequireFile(unittest.TestCase):
    def test_missing_file(self):
        self.assertIn("não encontrado", _require_file(Path("/nonexistent/xyz.bin")))

    def test_directory(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIn("diretório", _require_file(Path(d)))

    def test_io_error_returns_clean_message(self):
        # Pendrive desconectado no meio da chamada -> mensagem limpa, não exceção.
        with mock.patch("pathlib.Path.exists", side_effect=OSError(5, "Input/output error")):
            out = _require_file(Path("/mnt/ultron-lab/tools"))
        self.assertIn("desconectado", out)


class TestBinInfo(unittest.TestCase):
    def test_missing_file_errors(self):
        self.assertIn("não encontrado", bin_info_tool({"path": "nao_existe"}, Path("/lab")))


class TestDangerousCalls(unittest.TestCase):
    def _bin(self, d):
        p = Path(d, "alvo.bin")
        p.write_bytes(b"\x7fELF")
        return str(p)

    def test_detects_system_and_strcpy(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._bin(d)
            imports = "0x1000 0 0 GLOBAL FUNC sym.imp.system\n0x2000 0 0 GLOBAL FUNC sym.imp.strcpy\n"
            with mock.patch("src.tools.research._r2", return_value=imports):
                out = find_dangerous_calls_tool({"path": p}, Path("/lab"))
            self.assertIn("system", out)
            self.assertIn("strcpy", out)

    def test_none_found(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._bin(d)
            with mock.patch("src.tools.research._r2", return_value="0x1000 0 0 GLOBAL FUNC sym.imp.foo\n"):
                out = find_dangerous_calls_tool({"path": p}, Path("/lab"))
            self.assertIn("Nenhuma", out)


class TestMatchDangerous(unittest.TestCase):
    """Regressão: match por palavra inteira (sem falso positivo por substring)."""

    def test_gets_nao_casa_getsockopt(self):
        self.assertEqual(_match_dangerous("sym.imp.getsockopt"), [])
        self.assertEqual(_match_dangerous("sym.imp.gets"), ["gets"])

    def test_read_nao_casa_palavras_compostas(self):
        self.assertEqual(_match_dangerous("sym.ngx_read_file"), [])
        self.assertEqual(_match_dangerous("sym.imp.pread"), [])
        self.assertIn("read", _match_dangerous("sym.imp.read"))

    def test_scanf_nao_casa_sscanf(self):
        self.assertEqual(_match_dangerous("sym.imp.sscanf"), ["sscanf"])
        self.assertEqual(_match_dangerous("sym.imp.scanf"), ["scanf"])

    def test_execv_nao_casa_execve(self):
        self.assertEqual(_match_dangerous("sym.imp.execve"), ["execve"])
        self.assertNotIn("execv", _match_dangerous("sym.imp.execve"))

    def test_perigosos_reais_casam(self):
        esperados = ["system", "execve", "strcpy", "sprintf", "gets",
                     "memcpy", "realpath", "getenv", "recvfrom"]
        imports = "\n".join(f"sym.imp.{d}" for d in esperados)
        found = _match_dangerous(imports)
        for d in esperados:
            self.assertIn(d, found)

    def test_dedupe_preserva_ordem(self):
        imports = "sym.imp.getenv\nsym.imp.getenv\nsym.imp.system"
        self.assertEqual(_match_dangerous(imports), ["getenv", "system"])


class TestHardening(unittest.TestCase):
    def test_reports_mitigations(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "alvo.bin")
            p.write_bytes(b"\x7fELF")
            hdr = "ELF Header:\n  Class: ELF64\n  Type: DYN (Position-Independent Executable file)"
            prog = "  GNU_STACK 0x0 RW 0x0\n  GNU_RELRO 0x0 0x2d000"
            sym = "  1: 0x0 0 FUNC GLOBAL __stack_chk_fail\n  2: 0x0 0 FUNC GLOBAL __printf_chk"
            # ordem das chamadas a _run: readelf -h, -lW, -d (BIND_NOW), -s, -d (RPATH)
            with mock.patch("src.tools.research.shutil.which", return_value=None), \
                 mock.patch("src.tools.research._run", side_effect=[hdr, prog, "", sym, ""]):
                out = check_hardening_tool({"path": str(p)}, Path("/lab"))
            self.assertIn("PIE: SIM", out)
            self.assertIn("CANARY: SIM", out)


class TestLabStatus(unittest.TestCase):
    def test_disconnected(self):
        with mock.patch("src.lab.find_lab", return_value=None):
            out = lab_status_tool({})
        self.assertIn("INDISPONÍVEL", out)

    def test_connected(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".ultron-lab").write_text(json.dumps({"name": "ultron-lab"}), encoding="utf-8")
            with mock.patch("src.lab.find_lab", return_value=Path(d)):
                out = lab_status_tool({})
        self.assertIn("DISPONÍVEL", out)


class TestSearchStrings(unittest.TestCase):
    def test_pattern_with_pipe_does_not_execute_shell(self):
        # Regressão: padrão com '|' era interpolado no comando r2 e o radare2
        # interpretava '|' como execução de shell (injeção de comando).
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "alvo.bin")
            p.write_bytes(b"\x7fELF")
            with mock.patch("src.tools.research._run", return_value="/bin/sh\nhello\nsystem\n"):
                out = search_strings_tool(
                    {"path": str(p), "pattern": "/bin/|system"}, Path("/lab")
                )
            self.assertIn("string(s)", out)
            self.assertIn("/bin/sh", out)
            self.assertNotIn("command not found", out)
            self.assertNotIn("zsh", out)

    def test_invalid_regex_returns_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "alvo.bin")
            p.write_bytes(b"\x7fELF")
            with mock.patch("src.tools.research._run", return_value="x"):
                out = search_strings_tool(
                    {"path": str(p), "pattern": "(sem fechar"}, Path("/lab")
                )
            self.assertIn("inválido", out)


class TestFindGhidra(unittest.TestCase):
    def test_decompile_requires_function(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "alvo.bin")
            p.write_bytes(b"\x7fELF")
            out = ghidra_decompile_tool({"path": str(p), "function": ""}, Path("/lab"))
        self.assertIn("informe o nome", out)

    def test_finds_portable_ghidra_in_lab_tools(self):
        with tempfile.TemporaryDirectory() as d:
            lab = Path(d)
            ah = lab / "tools" / "ghidra_12.1.3_PUBLIC" / "support" / "analyzeHeadless"
            ah.parent.mkdir(parents=True)
            ah.write_text("#!/bin/sh\n", encoding="utf-8")
            with mock.patch("src.tools.research.shutil.which", return_value=None):
                found = _find_ghidra(lab)
            self.assertIsNotNone(found)
            self.assertIn("analyzeHeadless", found)

    def test_prefers_path_over_portable(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("src.tools.research.shutil.which", return_value="/usr/bin/analyzeHeadless"):
                self.assertEqual(_find_ghidra(Path(d)), "/usr/bin/analyzeHeadless")

    def test_none_without_ghidra(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("src.tools.research.shutil.which", return_value=None):
                self.assertIsNone(_find_ghidra(Path(d)))


class TestBuildTools(unittest.TestCase):
    def test_lab_status_always_registered(self):
        reg = ToolRegistry(_armed_gate())
        build_lab_tools(reg)
        self.assertIn("lab_status", reg.names())

    def test_research_tools_registered(self):
        reg = ToolRegistry(_armed_gate())
        build_research_tools(reg, Path("/lab"))
        for n in ("bin_info", "check_hardening", "list_functions", "find_dangerous_calls",
                  "disassemble", "search_strings", "r2_cmd", "ghidra_analyze",
                  "ghidra_decompile"):
            self.assertIn(n, reg.names())

    def test_research_tools_not_registered_without_build(self):
        reg = ToolRegistry(_armed_gate())
        # sem build_research_tools, as tools de RE não devem existir
        self.assertNotIn("bin_info", reg.names())
        self.assertNotIn("disassemble", reg.names())


if __name__ == "__main__":
    unittest.main()
