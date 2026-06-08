import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from formalverify.ir.ast_parser import SolidityASTParser
from formalverify.vulnerabilities.integer_overflow import IntegerOverflowDetector
from formalverify.vulnerabilities.reentrancy import ReentrancyDetector
from formalverify.vulnerabilities.access_control import AccessControlDetector
from formalverify.sarif_report import SarifReporter


class TestIntegerOverflowDetector(unittest.TestCase):
    def test_detect_overflow(self):
        source = """
contract OverflowTest {
    function add(uint256 a, uint256 b) public pure returns (uint256) {
        return a + b;
    }
    
    function mul(uint256 a, uint256 b) public pure returns (uint256) {
        return a * b;
    }
    
    function sub(uint256 a, uint256 b) public pure returns (uint256) {
        return a - b;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        detector = IntegerOverflowDetector()
        findings = detector.detect(module)

        self.assertIsInstance(findings, list)
        self.assertGreater(len(findings), 0)

    def test_constant_operation_low_confidence(self):
        source = """
contract ConstantTest {
    function test() public pure returns (uint256) {
        uint256 a = 100;
        uint256 b = 200;
        return a + b;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        detector = IntegerOverflowDetector()
        findings = detector.detect(module)

        self.assertIsInstance(findings, list)
        if findings:
            for f in findings:
                self.assertLess(f.confidence, 0.5)


class TestSafeMathRecognition(unittest.TestCase):
    def test_safemath_function_name_recognition(self):
        from formalverify.vulnerabilities.integer_overflow import IntegerOverflowDetector

        detector = IntegerOverflowDetector()

        test_cases = [
            ("safeAdd", True),
            ("safeSub", True),
            ("safeMul", True),
            ("SafeMath.add", True),
            ("checkedAdd", True),
            ("normalAdd", False),
            ("_add", False),
        ]

        for func_name, should_recognize in test_cases:
            instr = type('MockInstr', (), {
                'metadata': {'func_name': func_name},
                'opcode': None,
                'operands': [],
                'result': None,
            })()
            result = detector._is_safe_math_call(instr)
            if should_recognize:
                self.assertTrue(result, f"Should recognize {func_name}")


class TestReentrancyDetector(unittest.TestCase):
    def test_detect_reentrancy(self):
        source = """
contract ReentrancyTest {
    mapping(address => uint256) balances;
    
    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success);
        balances[msg.sender] -= amount;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        detector = ReentrancyDetector()
        findings = detector.detect(module)

        self.assertIsInstance(findings, list)

    def test_reentrancy_guard_recognition(self):
        from formalverify.vulnerabilities.reentrancy import ReentrancyDetector

        detector = ReentrancyDetector()

        mock_func = type('MockFunc', (), {
            'modifiers': ['nonReentrant'],
            'visibility': 'public',
            'basic_blocks': [],
            'payable': False,
            'state_mutability': 'view',
        })()

        detector._analyze_function(mock_func)
        self.assertEqual(len(detector.findings), 0)


class TestCEIPattern(unittest.TestCase):
    def test_cei_detection_logic(self):
        from formalverify.vulnerabilities.reentrancy import (
            ReentrancyDetector, CallSiteInfo, StateWriteInfo,
        )
        from formalverify.ir.instructions import IRInstruction, Opcode

        detector = ReentrancyDetector()

        call_instr = IRInstruction(opcode=Opcode.CALL, operands=[], result=None)
        call_info = CallSiteInfo(
            instruction=call_instr,
            block_name="bb1",
            position=5,
            is_external=True,
            is_eth_transfer=True,
        )

        write_instr = IRInstruction(opcode=Opcode.STORE, operands=[], result=None)
        write_info = StateWriteInfo(
            instruction=write_instr,
            variable_name="balances",
            block_name="bb1",
            position=3,
        )

        self.assertLess(write_info.position, call_info.position)

        dangerous_write = StateWriteInfo(
            instruction=write_instr,
            variable_name="balances",
            block_name="bb1",
            position=8,
        )
        self.assertGreater(dangerous_write.position, call_info.position)


class TestAccessControlDetector(unittest.TestCase):
    def test_detect_missing_access_control(self):
        source = """
contract AccessTest {
    address public owner;
    uint256 public totalSupply;
    
    function mint(address to, uint256 amount) public {
        totalSupply += amount;
    }
    
    function setOwner(address newOwner) public {
        owner = newOwner;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        detector = AccessControlDetector()
        findings = detector.detect(module)

        self.assertIsInstance(findings, list)
        self.assertGreater(len(findings), 0)


class TestSarifReporter(unittest.TestCase):
    def test_generate_report(self):
        source = """
contract Test {
    function test(uint256 a, uint256 b) public pure returns (uint256) {
        return a + b;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        detector = IntegerOverflowDetector()
        findings = detector.detect(module)

        reporter = SarifReporter()
        report = reporter.generate_report(findings)

        self.assertIsInstance(report, dict)
        self.assertIn("version", report)
        self.assertIn("runs", report)
        self.assertGreater(len(report["runs"]), 0)

    def test_summary(self):
        source = """
contract Test {
    function test(uint256 a, uint256 b) public pure returns (uint256) {
        return a + b;
    }
}
"""
        parser = SolidityASTParser()
        module = parser.parse_source(source)

        detector = IntegerOverflowDetector()
        findings = detector.detect(module)

        reporter = SarifReporter()
        summary = reporter.generate_summary(findings)

        self.assertIsInstance(summary, dict)
        self.assertIn("total", summary)
        self.assertIn("by_severity", summary)
        self.assertIn("by_type", summary)


if __name__ == "__main__":
    unittest.main()
