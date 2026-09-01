"""Testes do gate de autorização (máquina de estados)."""

import unittest

from src.gate import AuthorizationGate, GateError, GateState


class TestGateInitialState(unittest.TestCase):
    def test_starts_idle(self):
        gate = AuthorizationGate()
        self.assertEqual(gate.state, GateState.IDLE)

    def test_tools_blocked_when_idle(self):
        gate = AuthorizationGate()
        self.assertFalse(gate.can_execute_tools())
        with self.assertRaises(GateError):
            gate.assert_can_execute()


class TestObjectiveConfirmation(unittest.TestCase):
    def test_declare_objective_moves_to_objective_confirming(self):
        gate = AuthorizationGate()
        gate.declare_objective("enumerar serviços em 10.0.0.5")
        self.assertEqual(gate.state, GateState.OBJECTIVE_CONFIRMING)
        self.assertEqual(gate.objective, "enumerar serviços em 10.0.0.5")

    def test_echo_contains_objective_and_no_action_warning(self):
        gate = AuthorizationGate()
        echo = gate.declare_objective("enumerar serviços em 10.0.0.5")
        self.assertIn("enumerar serviços em 10.0.0.5", echo)
        self.assertIn("Nada será executado", echo)

    def test_tools_still_blocked_in_objective_confirming(self):
        gate = AuthorizationGate()
        gate.declare_objective("enumerar serviços em 10.0.0.5")
        self.assertFalse(gate.can_execute_tools())

    def test_declare_objective_rejects_empty(self):
        gate = AuthorizationGate()
        with self.assertRaises(GateError):
            gate.declare_objective("   ")


class TestAuthorizationConfirmation(unittest.TestCase):
    def test_confirm_objective_moves_to_running(self):
        gate = AuthorizationGate()
        gate.declare_objective("enumerar serviços em 10.0.0.5")
        gate.confirm_objective()
        self.assertEqual(gate.state, GateState.RUNNING)
        self.assertTrue(gate.can_execute_tools())

    def test_tools_still_blocked_before_confirm(self):
        gate = AuthorizationGate()
        gate.declare_objective("enumerar serviços em 10.0.0.5")
        self.assertFalse(gate.can_execute_tools())


class TestRunningAndExecution(unittest.TestCase):
    def test_full_happy_path_unlocks_tools(self):
        gate = AuthorizationGate()
        gate.declare_objective("enumerar serviços em 10.0.0.5")
        gate.confirm_objective()
        gate.confirm_authorization(scope={"hosts": ["10.0.0.5"]})
        self.assertEqual(gate.state, GateState.RUNNING)
        self.assertTrue(gate.can_execute_tools())
        self.assertEqual(gate.scope["hosts"], ["10.0.0.5"])

    def test_scope_recorded(self):
        gate = AuthorizationGate()
        gate.declare_objective("scan em 10.0.0.5")
        gate.confirm_objective()
        gate.confirm_authorization(scope={"hosts": ["10.0.0.5"], "ports": ["22", "80"]})
        self.assertEqual(gate.scope["ports"], ["22", "80"])


class TestInvalidTransitions(unittest.TestCase):
    def _armed_gate(self):
        gate = AuthorizationGate()
        gate.declare_objective("x")
        return gate

    def test_cannot_declare_twice(self):
        gate = self._armed_gate()
        with self.assertRaises(GateError):
            gate.declare_objective("outro objetivo")

    def test_cannot_confirm_objective_before_declare(self):
        gate = AuthorizationGate()
        with self.assertRaises(GateError):
            gate.confirm_objective()

    def test_cannot_confirm_authorization_before_objective(self):
        gate = AuthorizationGate()
        with self.assertRaises(GateError):
            gate.confirm_authorization()

    def test_cannot_mark_done_from_idle(self):
        gate = AuthorizationGate()
        with self.assertRaises(GateError):
            gate.mark_done()


class TestRejectionAndTerminal(unittest.TestCase):
    def test_reject_objective_returns_to_idle(self):
        gate = AuthorizationGate()
        gate.declare_objective("x")
        gate.reject_objective()
        self.assertEqual(gate.state, GateState.IDLE)
        self.assertIsNone(gate.objective)

    def test_running_to_done(self):
        gate = AuthorizationGate()
        gate.declare_objective("x")
        gate.confirm_objective()
        gate.confirm_authorization()
        gate.mark_done()
        self.assertEqual(gate.state, GateState.DONE)
        self.assertFalse(gate.can_execute_tools())

    def test_running_to_stopped(self):
        gate = AuthorizationGate()
        gate.declare_objective("x")
        gate.confirm_objective()
        gate.confirm_authorization()
        gate.stop()
        self.assertEqual(gate.state, GateState.STOPPED)
        self.assertFalse(gate.can_execute_tools())

    def test_terminal_states_are_terminal(self):
        gate = AuthorizationGate()
        gate.declare_objective("x")
        gate.confirm_objective()
        gate.confirm_authorization()
        gate.mark_done()
        with self.assertRaises(GateError):
            gate.declare_objective("novo objetivo")


class TestResumeAndReset(unittest.TestCase):
    def _done_gate(self):
        gate = AuthorizationGate()
        gate.declare_objective("x")
        gate.confirm_objective()
        gate.confirm_authorization(scope={"hosts": ["10.0.0.5"]})
        gate.mark_done()
        return gate

    def test_resume_keeps_scope(self):
        gate = self._done_gate()
        gate.resume()
        self.assertEqual(gate.state, GateState.RUNNING)
        self.assertTrue(gate.can_execute_tools())
        self.assertEqual(gate.scope["hosts"], ["10.0.0.5"])

    def test_reset_clears_scope(self):
        gate = self._done_gate()
        gate.reset()
        self.assertEqual(gate.state, GateState.IDLE)
        self.assertIsNone(gate.objective)
        self.assertEqual(gate.scope, {})

    def test_resume_only_from_done(self):
        gate = AuthorizationGate()
        with self.assertRaises(GateError):
            gate.resume()

    def test_reset_then_new_objective(self):
        gate = self._done_gate()
        gate.reset()
        gate.declare_objective("novo objetivo")
        self.assertEqual(gate.state, GateState.OBJECTIVE_CONFIRMING)


if __name__ == "__main__":
    unittest.main()
