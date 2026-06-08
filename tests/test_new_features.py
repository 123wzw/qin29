import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from formalverify.ir.vyper_parser import VyperParser
from formalverify.ir.builder import IRBuilder
from formalverify.poc_generator import PoCGenerator, PoCType
from formalverify.analysis.cfg import CFGBuilder
from formalverify.analysis.hierarchical_cfg import CFGCollapser, HierarchicalCFG, HierarchyNode, NodeType


class TestVyperParser(unittest.TestCase):
    def test_parse_simple_contract(self):
        source = """
balances: HashMap[address, uint256]

@external
@payable
def deposit():
    self.balances[msg.sender] += msg.value

@external
def withdraw(amount: uint256):
    assert self.balances[msg.sender] >= amount
    self.balances[msg.sender] -= amount
    send(msg.sender, amount)
"""
        parser = VyperParser()
        module = parser.parse_source(source)

        self.assertIsNotNone(module)
        self.assertGreater(len(module.contracts), 0)

        contract = list(module.contracts.values())[0]
        self.assertIn("deposit", contract.functions)
        self.assertIn("withdraw", contract.functions)

        deposit_func = contract.functions["deposit"]
        self.assertTrue(deposit_func.is_payable)
        self.assertEqual(deposit_func.visibility, "external")

    def test_parse_if_statement(self):
        source = """
@external
def test(x: uint256) -> uint256:
    result: uint256 = 0
    if x > 10:
        result = x + 1
    else:
        result = x + 2
    return result
"""
        parser = VyperParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("test")
        self.assertIsNotNone(func)
        self.assertGreater(len(func.basic_blocks), 1)

    def test_parse_for_loop(self):
        source = """
@external
def sum_n(n: uint256) -> uint256:
    total: uint256 = 0
    for i in range(n):
        total += i
    return total
"""
        parser = VyperParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        func = contract.functions.get("sum_n")
        self.assertIsNotNone(func)

    def test_parse_storage_variables(self):
        source = """
owner: public(address)
totalSupply: uint256
balances: HashMap[address, uint256]
"""
        parser = VyperParser()
        module = parser.parse_source(source)

        contract = list(module.contracts.values())[0]
        self.assertIn("owner", contract.storage_vars)
        self.assertIn("totalSupply", contract.storage_vars)

    def test_type_parsing(self):
        parser = VyperParser()

        test_cases = [
            ("uint256", "int", 256, False),
            ("uint128", "int", 128, False),
            ("int256", "int", 256, True),
            ("address", "address", 160, False),
            ("bool", "bool", 1, False),
            ("HashMap[address, uint256]", "int", 256, False),
        ]

        for type_str, kind, bits, signed in test_cases:
            parsed = parser._parse_type(type_str)
            self.assertEqual(parsed.kind, kind, f"Failed for {type_str}")
            self.assertEqual(parsed.bits, bits, f"Failed bits for {type_str}")
            self.assertEqual(parsed.signed, signed, f"Failed signed for {type_str}")


class TestPoCGenerator(unittest.TestCase):
    def setUp(self):
        self.generator = PoCGenerator()

    def test_generate_reentrancy_poc(self):
        from formalverify.vulnerabilities.base import VulnerabilityFinding, Severity

        finding = VulnerabilityFinding(
            id="reentrancy_1",
            name="重入攻击风险",
            type="reentrancy",
            severity=Severity.HIGH,
            description="测试重入漏洞",
            function="withdraw",
        )

        poc = self.generator.generate_poc(finding, "TestContract")
        self.assertEqual(poc.vuln_type, PoCType.REENTRANCY)
        self.assertEqual(poc.contract_name, "TestContract")
        self.assertGreater(len(poc.attack_steps), 0)
        self.assertGreater(len(poc.transactions), 0)
        self.assertGreater(len(poc.attack_steps), 2)

        step1 = poc.attack_steps[0]
        self.assertEqual(step1.step_number, 1)
        self.assertIsNotNone(step1.description)

    def test_generate_overflow_poc(self):
        from formalverify.vulnerabilities.base import VulnerabilityFinding, Severity

        finding = VulnerabilityFinding(
            id="overflow_1",
            name="整数溢出",
            type="integer_overflow",
            severity=Severity.MEDIUM,
            description="测试溢出漏洞",
        )

        poc = self.generator.generate_poc(finding, "OverflowContract")
        self.assertEqual(poc.vuln_type, PoCType.INTEGER_OVERFLOW)
        self.assertGreater(len(poc.attack_steps), 0)
        self.assertIn("溢出", poc.description)

    def test_generate_access_control_poc(self):
        from formalverify.vulnerabilities.base import VulnerabilityFinding, Severity

        finding = VulnerabilityFinding(
            id="access_1",
            name="访问控制缺失",
            type="access_control",
            severity=Severity.HIGH,
            description="测试权限漏洞",
        )

        poc = self.generator.generate_poc(finding, "AccessContract")
        self.assertEqual(poc.vuln_type, PoCType.ACCESS_CONTROL)
        self.assertGreater(len(poc.prerequisites), 0)
        self.assertIsNotNone(poc.mitigation_hint)

    def test_generate_solidity_exploit(self):
        from formalverify.vulnerabilities.base import VulnerabilityFinding, Severity

        finding = VulnerabilityFinding(
            id="re_1",
            name="重入",
            type="reentrancy",
            severity=Severity.HIGH,
            description="test",
        )

        code = self.generator.generate_solidity_exploit(finding, "Victim")
        self.assertIn("contract", code)
        self.assertIn("ReentrancyAttack", code)
        self.assertIn("receive()", code)

    def test_poc_to_dict(self):
        from formalverify.vulnerabilities.base import VulnerabilityFinding, Severity

        finding = VulnerabilityFinding(
            id="test_1",
            name="测试",
            type="integer_overflow",
            severity=Severity.LOW,
            description="test",
        )

        poc = self.generator.generate_poc(finding, "Test")
        poc_dict = poc.to_dict()

        self.assertIn("vuln_type", poc_dict)
        self.assertIn("attack_steps", poc_dict)
        self.assertIn("transactions", poc_dict)
        self.assertIn("funds_flow", poc_dict)
        self.assertIsInstance(poc_dict["attack_steps"], list)


class TestHierarchicalCFG(unittest.TestCase):
    def setUp(self):
        from formalverify.ir.ast_parser import SolidityASTParser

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

    function loop_test(uint256 n) public pure returns (uint256) {
        uint256 sum = 0;
        for (uint256 i = 0; i < n; i++) {
            sum += i;
        }
        return sum;
    }
}
"""
        parser = SolidityASTParser()
        self.module = parser.parse_source(source)
        self.cfg_builder = CFGBuilder()
        self.collapser = CFGCollapser()

    def test_build_hierarchical(self):
        contract = list(self.module.contracts.values())[0]
        func = contract.functions["test"]
        cfg = self.cfg_builder.build(func)

        hcfg = self.collapser.build_hierarchical(cfg)
        self.assertIsInstance(hcfg, HierarchicalCFG)
        self.assertEqual(hcfg.function, func)

    def test_collapsed_view_level0(self):
        contract = list(self.module.contracts.values())[0]
        func = contract.functions["test"]
        cfg = self.cfg_builder.build(func)

        hcfg = self.collapser.build_hierarchical(cfg)
        view0 = hcfg.get_collapsed_view(0)
        self.assertEqual(len(view0.nodes), len(cfg.nodes))

    def test_collapsed_view_level1(self):
        contract = list(self.module.contracts.values())[0]
        func = contract.functions["test"]
        cfg = self.cfg_builder.build(func)

        hcfg = self.collapser.build_hierarchical(cfg)
        view1 = hcfg.get_collapsed_view(1)
        self.assertLessEqual(len(view1.nodes), len(cfg.nodes))

    def test_get_super_nodes(self):
        contract = list(self.module.contracts.values())[0]
        func = contract.functions["test"]
        cfg = self.cfg_builder.build(func)

        hcfg = self.collapser.build_hierarchical(cfg)
        super_nodes = hcfg.get_super_nodes()
        self.assertIsInstance(super_nodes, list)

    def test_expand_node(self):
        contract = list(self.module.contracts.values())[0]
        func = contract.functions["test"]
        cfg = self.cfg_builder.build(func)

        hcfg = self.collapser.build_hierarchical(cfg)
        super_nodes = hcfg.get_super_nodes()

        if super_nodes:
            expanded = hcfg.expand_node(super_nodes[0].node_id)
            self.assertGreater(len(expanded.nodes), 0)

    def test_to_dict(self):
        contract = list(self.module.contracts.values())[0]
        func = contract.functions["test"]
        cfg = self.cfg_builder.build(func)

        hcfg = self.collapser.build_hierarchical(cfg)
        result = hcfg.to_dict(level=1)

        self.assertIn("nodes", result)
        self.assertIn("edges", result)
        self.assertIn("super_nodes", result)
        self.assertIn("function_name", result)
        self.assertEqual(result["level"], 1)

    def test_node_types(self):
        self.assertEqual(NodeType.BASIC.value, "basic")
        self.assertEqual(NodeType.LOOP.value, "loop")
        self.assertEqual(NodeType.CONDITIONAL.value, "conditional")
        self.assertEqual(NodeType.SUPER.value, "super")


class TestIncrementalCache(unittest.TestCase):
    def test_cache_functions(self):
        import tempfile
        import json
        import hashlib

        from formalverify.cli.main import (
            _get_file_hash, _load_cache, _save_cache,
            CACHE_DIR, CACHE_FILE,
        )

        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write("test content")
            temp_path = f.name

        try:
            h1 = _get_file_hash(temp_path)
            self.assertEqual(len(h1), 64)

            h2 = _get_file_hash(temp_path)
            self.assertEqual(h1, h2)

        finally:
            os.unlink(temp_path)

    def test_detect_language(self):
        from formalverify.cli.main import _detect_language

        self.assertEqual(_detect_language("test.sol"), "solidity")
        self.assertEqual(_detect_language("test.vy"), "vyper")
        self.assertEqual(_detect_language("Contract.sol"), "solidity")
        self.assertEqual(_detect_language("contract.vy"), "vyper")


if __name__ == "__main__":
    unittest.main()
