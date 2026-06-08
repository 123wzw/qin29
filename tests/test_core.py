import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from formalverify.ir.ast_parser import SolidityASTParser
from formalverify.ir.ssa import SSABuilder
from formalverify.ir.builder import IRBuilder
from formalverify.ir.instructions import IRType, Opcode
from formalverify.analysis.cfg import CFGBuilder
from formalverify.analysis.ddg import DDGBuilder
from formalverify.analysis.dataflow import DataFlowAnalyzer


class TestIRBuilder(unittest.TestCase):
    def setUp(self):
        self.builder = IRBuilder()

    def test_create_module(self):
        module = self.builder.create_module("test_module")
        self.assertIsNotNone(module)
        self.assertEqual(module.name, "test_module")

    def test_create_contract(self):
        self.builder.create_module("test")
        contract = self.builder.create_contract("TestContract")
        self.assertIsNotNone(contract)
        self.assertEqual(contract.name, "TestContract")

    def test_create_function(self):
        self.builder.create_module("test")
        self.builder.create_contract("Test")
        func = self.builder.create_function(
            "testFunc",
            IRType.int_type(),
            [],
            "public",
            False,
        )
        self.assertIsNotNone(func)
        self.assertEqual(func.name, "testFunc")

    def test_binary_operations(self):
        self.builder.create_module("test")
        self.builder.create_contract("Test")
        func = self.builder.create_function("test", IRType.int_type(), [])
        bb = self.builder.create_basic_block("entry")
        self.builder.set_insert_point(bb)

        a = self.builder.create_constant(10)
        b = self.builder.create_constant(20)

        result_add = self.builder.build_add(a, b)
        result_sub = self.builder.build_sub(a, b)
        result_mul = self.builder.build_mul(a, b)

        self.assertIsNotNone(result_add)
        self.assertIsNotNone(result_sub)
        self.assertIsNotNone(result_mul)


class TestSolidityParser(unittest.TestCase):
    def test_parse_simple_contract(self):
        source = """
contract Simple {
    uint256 public value;
    
    function setValue(uint256 newValue) public {
        value = newValue;
    }
    
    function getValue() public view returns (uint256) {
        return value;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        self.assertIsNotNone(module)
        self.assertEqual(len(module.contracts), 1)

        contract = list(module.contracts.values())[0]
        self.assertGreaterEqual(len(contract.functions), 2)

    def test_parse_with_if_statement(self):
        source = """
contract Test {
    function test(uint256 x) public pure returns (uint256) {
        if (x > 10) {
            return x + 1;
        } else {
            return x - 1;
        }
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("test")
        self.assertIsNotNone(func)
        self.assertGreaterEqual(len(func.basic_blocks), 3)


class TestSSA(unittest.TestCase):
    def test_ssa_conversion(self):
        source = """
contract Test {
    function test(uint256 a, uint256 b) public pure returns (uint256) {
        uint256 x = a + b;
        if (x > 100) {
            x = x * 2;
        } else {
            x = x + 10;
        }
        return x;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        ssa_builder = SSABuilder()
        ssa_module = ssa_builder.convert_module(module)

        self.assertIsNotNone(ssa_module)


class TestCFG(unittest.TestCase):
    def test_cfg_build(self):
        source = """
contract Test {
    function test(uint256 x) public pure returns (uint256) {
        if (x > 10) {
            return x + 1;
        }
        return x;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("test")

        cfg_builder = CFGBuilder()
        cfg = cfg_builder.build(func)

        self.assertIsNotNone(cfg)
        self.assertGreater(len(cfg.nodes), 0)

    def test_cfg_dominators(self):
        source = """
contract Test {
    function test(uint256 x) public pure returns (uint256) {
        uint256 result = 0;
        if (x > 10) {
            result = x * 2;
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

        cfg_builder = CFGBuilder()
        cfg = cfg_builder.build(func)

        doms = cfg.dominators()
        self.assertIsInstance(doms, dict)


class TestDDG(unittest.TestCase):
    def test_ddg_build(self):
        source = """
contract Test {
    function test(uint256 a, uint256 b) public pure returns (uint256) {
        uint256 sum = a + b;
        uint256 product = a * b;
        return sum + product;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("test")

        ddg_builder = DDGBuilder()
        ddg = ddg_builder.build(func)

        self.assertIsNotNone(ddg)


class TestDataFlow(unittest.TestCase):
    def test_reaching_definitions(self):
        source = """
contract Test {
    function test(uint256 a, uint256 b) public pure returns (uint256) {
        uint256 x = a + b;
        x = x * 2;
        return x;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("test")

        analyzer = DataFlowAnalyzer()
        reaching_defs = analyzer.reaching_definitions(func)

        self.assertIsInstance(reaching_defs, dict)

    def test_live_variables(self):
        source = """
contract Test {
    function test(uint256 a, uint256 b) public pure returns (uint256) {
        uint256 sum = a + b;
        return sum;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("test")

        analyzer = DataFlowAnalyzer()
        live_vars = analyzer.live_variables(func)

        self.assertIsInstance(live_vars, dict)


if __name__ == "__main__":
    unittest.main()
