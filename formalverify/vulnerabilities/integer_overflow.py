from .base import BaseDetector, Severity
from ..symbolic import SymbolicExecutor, ConstraintSolver
from ..ir.instructions import (
    IRFunction, IRInstruction, IRBasicBlock, Opcode, IRType,
    IRVariable, IRValue, IRConstant,
)
from ..analysis.cfg import CFGBuilder
from typing import Set, Dict, List, Tuple
import z3


class IntegerOverflowDetector(BaseDetector):
    def __init__(self):
        super().__init__()
        self.cfg_builder = CFGBuilder()
        self._safe_math_functions = {
            "add", "sub", "mul", "div", "safeAdd", "safeSub", "safeMul",
            "add_safe", "sub_safe", "mul_safe",
            "tryAdd", "trySub", "tryMul",
        }
        self._checked_operations: Set[Tuple[str, str]] = set()

    def _analyze_contract(self, contract):
        self._checked_operations = set()
        super()._analyze_contract(contract)

    def _analyze_function(self, func: IRFunction):
        guarded_ops = self._find_safe_math_patterns(func)

        for bb in func.basic_blocks:
            for instr in bb.instructions:
                if instr.opcode in {Opcode.ADD, Opcode.SUB, Opcode.MUL}:
                    if self._is_protected_by_require(instr, bb, guarded_ops):
                        continue

                    if self._is_safe_math_call(instr):
                        continue

                    src_loc = None
                    if instr.source_loc:
                        from .base import SourceLocation as SL
                        src_loc = SL(
                            file=instr.source_loc.file,
                            line=instr.source_loc.line,
                            column=instr.source_loc.column,
                        )

                    op_name = {
                        Opcode.ADD: "加法",
                        Opcode.SUB: "减法",
                        Opcode.MUL: "乘法",
                    }[instr.opcode]

                    confidence = self._calculate_confidence(instr, bb)

                    self._add_finding(
                        name=f"潜在整数溢出 - {op_name}操作",
                        vuln_type="integer_overflow",
                        severity=Severity.MEDIUM if confidence < 0.7 else Severity.HIGH,
                        description=f"{op_name}操作可能存在整数溢出风险。建议使用 SafeMath 库或 Solidity 0.8+ 内置溢出检查，或通过 require 语句显式验证运算边界。",
                        source_loc=src_loc,
                        trigger_condition=f"当操作数取值超过类型范围时触发溢出。{op_name}运算结果可能回绕",
                        recommendations=[
                            "使用 Solidity 0.8+ 版本的内置溢出检查",
                            "使用 OpenZeppelin 的 SafeMath 或 SignedMath 库",
                            "在运算前后添加 require 语句进行边界检查",
                            f"例如: require(a + b >= a, 'overflow')",
                        ],
                        confidence=confidence,
                        cwe=["CWE-190", "CWE-682"],
                    )

        self._symbolic_overflow_analysis(func)

    def _find_safe_math_patterns(self, func: IRFunction) -> Set[int]:
        guarded = set()

        cfg = self.cfg_builder.build(func)

        for bb in func.basic_blocks:
            require_conditions = []
            for instr in bb.instructions:
                if instr.opcode == Opcode.REQUIRE and instr.operands:
                    cond = instr.operands[0]
                    require_conditions.append(str(cond))

            if require_conditions:
                for succ in bb.successors:
                    for succ_instr in succ.instructions:
                        if succ_instr.opcode in {Opcode.ADD, Opcode.SUB, Opcode.MUL}:
                            if self._condition_protects_against_overflow(
                                require_conditions, succ_instr
                            ):
                                guarded.add(id(succ_instr))

        return guarded

    def _condition_protects_against_overflow(
        self, conditions: List[str], instr: IRInstruction
    ) -> bool:
        for cond in conditions:
            cond_lower = cond.lower()

            if instr.opcode == Opcode.ADD:
                if "add" in cond_lower and "overflow" in cond_lower:
                    return True
                if any(pattern in cond_lower for pattern in ["a + b", "c = a + b"]):
                    return True

            if instr.opcode == Opcode.SUB:
                if "sub" in cond_lower and "underflow" in cond_lower:
                    return True

            if instr.opcode == Opcode.MUL:
                if "mul" in cond_lower and "overflow" in cond_lower:
                    return True

        return False

    def _is_protected_by_require(
        self, instr: IRInstruction, bb: IRBasicBlock, guarded_ops: Set[int]
    ) -> bool:
        if id(instr) in guarded_ops:
            return True

        found_require_before = False
        for prev_instr in bb.instructions:
            if prev_instr is instr:
                break
            if prev_instr.opcode == Opcode.REQUIRE:
                found_require_before = True
                break

        if found_require_before:
            if self._require_guards_overflow(instr, bb):
                return True

        return False

    def _require_guards_overflow(self, instr: IRInstruction, bb: IRBasicBlock) -> bool:
        operands = instr.operands
        if len(operands) < 2:
            return False

        operand_names = set()
        for op in operands:
            if isinstance(op, IRVariable):
                base = op.name
                if "_" in base:
                    base = base.rsplit("_", 1)[0]
                operand_names.add(base.lower())

        for prev_instr in bb.instructions:
            if prev_instr is instr:
                break
            if prev_instr.opcode == Opcode.REQUIRE:
                cond_str = ""
                if prev_instr.operands:
                    cond_str = str(prev_instr.operands[0]).lower()

                if instr.opcode == Opcode.ADD:
                    if any(w in cond_str for w in ["overflow", "safe", "check"]) and "add" in cond_str:
                        return True
                    if ">= " in cond_str or "=>" in cond_str:
                        for op_name in operand_names:
                            if op_name in cond_str:
                                return True

                if instr.opcode == Opcode.SUB:
                    if any(w in cond_str for w in ["underflow", "safe", "check"]) and "sub" in cond_str:
                        return True
                    if "<= " in cond_str or "=<" in cond_str:
                        for op_name in operand_names:
                            if op_name in cond_str:
                                return True

                if instr.opcode == Opcode.MUL:
                    if any(w in cond_str for w in ["overflow", "safe", "check"]) and "mul" in cond_str:
                        return True

        return False

    def _is_safe_math_call(self, instr: IRInstruction) -> bool:
        func_name = instr.metadata.get("func_name", "")
        if not func_name:
            return False

        func_lower = func_name.lower()

        for safe_func in self._safe_math_functions:
            if safe_func.lower() in func_lower:
                return True

        if "safemath" in func_lower:
            return True

        if "checked" in func_lower:
            return True

        return False

    def _calculate_confidence(self, instr: IRInstruction, bb: IRBasicBlock) -> float:
        confidence = 0.5

        operands = instr.operands
        has_constant = False
        has_symbolic = False

        for op in operands:
            if isinstance(op, IRConstant):
                has_constant = True
            else:
                has_symbolic = True

        if has_constant and not has_symbolic:
            return 0.1

        if has_symbolic:
            confidence += 0.2

        if instr.opcode == Opcode.MUL:
            confidence += 0.1

        has_require_before = False
        for prev_instr in bb.instructions:
            if prev_instr is instr:
                break
            if prev_instr.opcode == Opcode.REQUIRE:
                has_require_before = True
                break

        if has_require_before:
            confidence -= 0.2

        return max(0.1, min(0.95, confidence))

    def _symbolic_overflow_analysis(self, func: IRFunction):
        if func.visibility not in ["public", "external"]:
            return

        try:
            executor = SymbolicExecutor(
                max_depth=32,
                max_states=50,
                timeout=5.0,
                max_loop_iterations=2,
                enable_merging=True,
                eager_solving=False,
            )
            executor.execute_function(func)
        except Exception:
            return


class PreciseOverflowChecker:
    def __init__(self):
        self.solver = ConstraintSolver()

    def check_overflow(
        self, instr: IRInstruction, function: IRFunction
    ) -> Tuple[bool, dict]:
        if instr.opcode not in {Opcode.ADD, Opcode.SUB, Opcode.MUL}:
            return False, {}

        lhs = self.solver.make_symbolic("lhs", IRType.int_type())
        rhs = self.solver.make_symbolic("rhs", IRType.int_type())

        self.solver.push()

        if instr.opcode == Opcode.ADD:
            result = lhs + rhs
            overflow = z3.ULT(result, lhs)
        elif instr.opcode == Opcode.SUB:
            result = lhs - rhs
            overflow = z3.UGT(result, lhs)
        elif instr.opcode == Opcode.MUL:
            result = lhs * rhs
            overflow = z3.And(rhs != 0, z3.UDiv(result, rhs) != lhs)
        else:
            self.solver.pop()
            return False, {}

        self.solver.add_constraint(overflow)

        is_vuln = self.solver.check_satisfiability()
        counterexample = {}

        if is_vuln:
            model = self.solver.get_model()
            if model:
                counterexample = {
                    "lhs": str(model.eval(lhs)),
                    "rhs": str(model.eval(rhs)),
                    "result": str(model.eval(result)),
                }

        self.solver.pop()

        return is_vuln, counterexample
