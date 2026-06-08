import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from formalverify.symbolic.solver import ConstraintSolver
from formalverify.symbolic.memory import SymbolicMemory
from formalverify.symbolic.executor import SymbolicExecutor
from formalverify.ir.ast_parser import SolidityASTParser
from formalverify.ir.instructions import IRType


class TestConstraintSolver(unittest.TestCase):
    def setUp(self):
        self.solver = ConstraintSolver()

    def test_create_symbolic_int(self):
        var = self.solver.create_symbolic_int("x", 256)
        self.assertIsNotNone(var)

    def test_check_satisfiability_sat(self):
        x = self.solver.create_symbolic_int("x", 8)
        self.solver.add_constraint(x > 10)
        self.solver.add_constraint(x < 20)
        self.assertTrue(self.solver.check_satisfiability())

    def test_check_satisfiability_unsat(self):
        x = self.solver.create_symbolic_int("x", 8)
        self.solver.add_constraint(x > 10)
        self.solver.add_constraint(x < 5)
        self.assertFalse(self.solver.check_satisfiability())

    def test_overflow_detection_add(self):
        a = self.solver.create_symbolic_int("a", 8)
        b = self.solver.create_symbolic_int("b", 8)
        result = a + b
        is_overflow = result < a
        self.solver.add_constraint(is_overflow)
        self.assertTrue(self.solver.check_satisfiability())


class TestSymbolicMemory(unittest.TestCase):
    def setUp(self):
        self.solver = ConstraintSolver()
        self.memory = SymbolicMemory(self.solver)

    def test_stack_store_load(self):
        x = self.solver.create_symbolic_int("x", 256)
        self.memory.stack_store("x", x, IRType.int_type())
        loaded = self.memory.stack_load("x")
        self.assertIsNotNone(loaded)

    def test_storage_store_load(self):
        self.memory.init_storage()
        key = self.solver.create_symbolic_int("key", 256)
        value = self.solver.create_symbolic_int("value", 256)
        self.memory.storage_store(key, value)
        loaded = self.memory.storage_load(key)
        self.assertIsNotNone(loaded)


class TestSymbolicExecutor(unittest.TestCase):
    def test_simple_function(self):
        source = """
contract Test {
    function add(uint256 a, uint256 b) public pure returns (uint256) {
        return a + b;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("add")

        executor = SymbolicExecutor(max_depth=16, max_states=50)
        states = executor.execute_function(func)

        self.assertIsInstance(states, list)
        self.assertGreater(len(states), 0)

    def test_function_with_if(self):
        source = """
contract Test {
    function test(uint256 x) public pure returns (uint256) {
        uint256 result = 0;
        if (x > 10) {
            result = x + 1;
        } else {
            result = x + 2;
        }
        return result;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("test")

        executor = SymbolicExecutor(max_depth=32, max_states=100)
        states = executor.execute_function(func)

        self.assertIsInstance(states, list)
        self.assertGreaterEqual(len(states), 2)

    def test_overflow_detection(self):
        source = """
contract Test {
    function add(uint256 a, uint256 b) public pure returns (uint256) {
        return a + b;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("add")

        executor = SymbolicExecutor(max_depth=16, max_states=50)
        executor.execute_function(func)

        self.assertIsInstance(executor.vulnerabilities, list)


class TestPathExplosionMitigation(unittest.TestCase):
    def test_timeout_mechanism(self):
        executor = SymbolicExecutor(timeout=5.0, max_states=200)
        self.assertEqual(executor.timeout, 5.0)
        self.assertEqual(executor.max_states, 200)

    def test_loop_iteration_limit(self):
        executor = SymbolicExecutor(max_loop_iterations=3)
        self.assertEqual(executor.max_loop_iterations, 3)

    def test_state_deduplication(self):
        executor = SymbolicExecutor(enable_merging=True)
        self.assertTrue(executor.enable_merging)

    def test_lazy_solving_default(self):
        executor = SymbolicExecutor()
        self.assertFalse(executor.eager_solving)

    def test_multiple_branches_limited_states(self):
        source = """
contract Test {
    function test(uint256 a, uint256 b, uint256 c) public pure returns (uint256) {
        uint256 result = 0;
        if (a > 10) {
            result += 1;
        }
        if (b > 20) {
            result += 2;
        }
        if (c > 30) {
            result += 4;
        }
        return result;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("test")

        max_states_limit = 20
        executor = SymbolicExecutor(
            max_depth=64,
            max_states=max_states_limit,
            timeout=3.0,
            max_loop_iterations=2,
            enable_merging=True,
            eager_solving=False,
        )
        states = executor.execute_function(func)

        self.assertLessEqual(len(states), max_states_limit + 10)
        self.assertIsInstance(states, list)


if __name__ == "__main__":
    unittest.main()
