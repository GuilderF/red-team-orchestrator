"""Testes da ferramenta run_command (shell livre + sudo + denylist mínima)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.registry import ToolRegistry
from src.tools.system import (
    DENYLIST,
    append_file_tool,
    build_system_tools,
    run_command_tool,
    write_file_tool,
)


def _running_gate():
    gate = AuthorizationGate()
    gate.declare_objective("x")
    gate.confirm_objective()
    gate.confirm_authorization(scope={"hosts": ["127.0.0.1"]})
    return gate


class TestRunCommand(unittest.TestCase):
    def test_free_command_runs(self):
        out = run_command_tool({"command": "whoami"})
        self.assertIn("valhalascorp", out)

    def test_destructive_blocked(self):
        for cmd in ("dd if=/dev/zero of=/tmp/x", "mkfs.ext4 /dev/sda1",
                    "shutdown -h now", "reboot", "poweroff"):
            out = run_command_tool({"command": cmd})
            self.assertIn("bloqueado", out)

    def test_sudo_and_pipe_denylist(self):
        # Regressão: 'sudo dd' / 'x | dd' também devem ser bloqueados (não só o
        # primeiro token), e 'sudo rm -rf /etc' também.
        for cmd in ("sudo dd if=/dev/zero of=/dev/sda",
                    "cat x | dd of=/dev/sda",
                    "sudo mkfs.ext4 /dev/sda1",
                    "sudo rm -rf /etc"):
            out = run_command_tool({"command": cmd})
            self.assertIn("bloqueado", out)

    def test_rm_rf_dangerous_paths_blocked(self):
        for cmd in ("rm -rf /", "rm -rf ~", "rm -rf /etc", "rm -rf /home"):
            self.assertIn("bloqueado", run_command_tool({"command": cmd}))

    def test_shell_operators_allowed(self):
        with mock.patch("src.tools.system.subprocess.run",
                        return_value=mock.Mock(stdout="b\n", stderr="")) as m:
            out = run_command_tool({"command": "echo a && echo b | grep b"})
        self.assertEqual(out, "b")
        self.assertTrue(m.call_args[1].get("shell", False))

    def test_sudo_uses_askpass(self):
        with mock.patch("src.tools.system.subprocess.run",
                        return_value=mock.Mock(stdout="root\n", stderr="")) as m, \
             mock.patch("src.tools.system._read_sudo_pass", return_value="SECRET"), \
             mock.patch("src.tools.system._write_askpass") as wa:
            out = run_command_tool({"command": "sudo whoami"})
        self.assertEqual(out, "root")
        cmd = m.call_args[0][0]
        self.assertIn("sudo -A", cmd)
        env = m.call_args[1].get("env")
        self.assertIn("SUDO_ASKPASS", env)
        wa.assert_called_once_with("SECRET")

    def test_sudo_in_pipe_also_transformed(self):
        with mock.patch("src.tools.system.subprocess.run",
                        return_value=mock.Mock(stdout="x\n", stderr="")), \
             mock.patch("src.tools.system._read_sudo_pass", return_value="SECRET"), \
             mock.patch("src.tools.system._write_askpass"):
            run_command_tool({"command": "cat /tmp/x | sudo tee /etc/y"})
        # (a chamada de subprocess foi mockada; aqui só validamos que não explodiu)

    def test_sudo_without_password_errors(self):
        with mock.patch("src.tools.system._read_sudo_pass", return_value=None):
            out = run_command_tool({"command": "sudo whoami"})
        self.assertIn("senha sudo", out)

    def test_empty_command(self):
        self.assertIn("vazio", run_command_tool({"command": "   "}))

    def test_non_utf8_output_does_not_crash(self):
        # Regressão: bytes não-UTF-8 no output (ex.: banner web em latin-1 ou
        # resposta binária) não podem derrubar a tool com UnicodeDecodeError.
        # 'printf \250\377\376' emite os bytes 0xa8 0xff 0xfe (UTF-8 inválido).
        out = run_command_tool({"command": "printf '\\250\\377\\376'"})
        self.assertIsInstance(out, str)
        self.assertNotIn("ERRO:", out)

    def test_registered_and_host_scan(self):
        reg = ToolRegistry(_running_gate())
        build_system_tools(reg)
        self.assertIn("run_command", reg.names())
        self.assertIsNone(reg._tools["run_command"].target_arg)
        self.assertEqual(reg._tools["run_command"].host_scan_args, ["command"])


class TestFileTools(unittest.TestCase):
    def test_write_file_creates(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            out = write_file_tool({"path": f"{d}/a.py", "content": "print('oi')\n"})
            self.assertIn("Arquivo escrito", out)
            self.assertEqual(Path(f"{d}/a.py").read_text(), "print('oi')\n")

    def test_append_file_appends(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            write_file_tool({"path": f"{d}/a.py", "content": "linha1\n"})
            append_file_tool({"path": f"{d}/a.py", "content": "linha2\n"})
            self.assertEqual(Path(f"{d}/a.py").read_text(), "linha1\nlinha2\n")

    def test_write_file_empty_path(self):
        self.assertIn("vazio", write_file_tool({"path": "  ", "content": "x"}))

    def test_file_tools_registered(self):
        reg = ToolRegistry(_running_gate())
        build_system_tools(reg)
        self.assertIn("write_file", reg.names())
        self.assertIn("append_file", reg.names())


class TestDenylist(unittest.TestCase):
    def test_denylist_contains_catastrophic(self):
        for c in ("dd", "mkfs", "shutdown", "reboot"):
            self.assertIn(c, DENYLIST)

    def test_sudo_and_su_not_denylisted(self):
        self.assertNotIn("sudo", DENYLIST)
        self.assertNotIn("su", DENYLIST)


if __name__ == "__main__":
    unittest.main()
