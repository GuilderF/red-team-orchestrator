"""Testes do módulo de fuzzing (fuzz_build/fuzz_run/fuzz_triage)."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.registry import ToolRegistry
from src.tools.fuzz import (
    _crash_files,
    _resolve,
    build_fuzz_tools,
    fuzz_build_tool,
    fuzz_run_tool,
    fuzz_triage_tool,
)


def _armed_gate():
    gate = AuthorizationGate()
    gate.declare_objective("fuzzar alvo")
    gate.confirm_objective()
    gate.confirm_authorization(scope={"hosts": ["127.0.0.1"]})
    return gate


class TestResolve(unittest.TestCase):
    def test_relative_and_absolute(self):
        self.assertEqual(_resolve(Path("/lab"), "fuzz/h.c"), Path("/lab/fuzz/h.c"))
        self.assertEqual(_resolve(Path("/lab"), "/tmp/h.c"), Path("/tmp/h.c"))


class TestCrashFiles(unittest.TestCase):
    def test_finds_crash_files(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "crash-abc123").write_bytes(b"x")
            (out / "normal.txt").write_bytes(b"y")
            self.assertEqual(len(_crash_files(out)), 1)

    def test_missing_dir(self):
        self.assertEqual(_crash_files(Path("/nonexistent/xyz")), [])


class TestFuzzBuild(unittest.TestCase):
    def test_missing_source(self):
        self.assertIn("não encontrado", fuzz_build_tool({"source": "nao_existe.c"}, Path("/lab")))

    def test_builds_with_mocked_compiler(self):
        with tempfile.TemporaryDirectory() as d:
            lab = Path(d)
            src = lab / "h.c"
            src.write_text("int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n){return 0;}\n", encoding="utf-8")

            def fake_run(cmd, **kw):
                # cmd = [clang, -g, -O1, -fsanitize=fuzzer,address, -o, <output>, <source>]
                out_path = cmd[cmd.index("-o") + 1]
                Path(out_path).write_bytes(b"\x7fELF")
                return "ok"

            with mock.patch("src.tools.fuzz.shutil.which", return_value="/usr/bin/clang"), \
                 mock.patch("src.tools.fuzz._run", side_effect=fake_run):
                out = fuzz_build_tool({"source": str(src)}, lab)
            self.assertIn("compilado", out)

    def test_missing_compiler(self):
        with tempfile.TemporaryDirectory() as d:
            lab = Path(d)
            src = lab / "h.c"
            src.write_text("int main(){}\n", encoding="utf-8")
            with mock.patch("src.tools.fuzz.shutil.which", return_value=None):
                out = fuzz_build_tool({"source": str(src)}, lab)
            self.assertIn("não instalado", out)


class TestFuzzRun(unittest.TestCase):
    def test_missing_target(self):
        self.assertIn("não encontrado", fuzz_run_tool({"target": "nao_existe"}, Path("/lab")))


class TestFuzzTriage(unittest.TestCase):
    def test_missing_crash(self):
        with tempfile.TemporaryDirectory() as d:
            t = Path(d, "t")
            t.write_bytes(b"\x7fELF")
            self.assertIn("não encontrado", fuzz_triage_tool({"target": str(t), "crash": "nao_existe"}, Path("/lab")))


class TestBuildFuzzTools(unittest.TestCase):
    def test_registers_three_tools(self):
        reg = ToolRegistry(_armed_gate())
        build_fuzz_tools(reg, Path("/lab"))
        for n in ("fuzz_build", "fuzz_run", "fuzz_triage"):
            self.assertIn(n, reg.names())


if __name__ == "__main__":
    unittest.main()
