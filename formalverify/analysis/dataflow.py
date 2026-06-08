from typing import Dict, List, Set, Optional, Any
from collections import defaultdict
from enum import Enum
from ..ir.instructions import (
    IRFunction, IRBasicBlock, IRInstruction, IRVariable,
    IRValue, IRConstant, Opcode, IRType,
)


class LatticeValue(Enum):
    BOTTOM = "bottom"
    TOP = "top"
    CONSTANT = "constant"
    UNKNOWN = "unknown"


class DataFlowAnalyzer:
    def __init__(self):
        pass

    def reaching_definitions(self, function: IRFunction) -> Dict[IRBasicBlock, Dict[str, IRInstruction]]:
        in_defs: Dict[IRBasicBlock, Dict[str, IRInstruction]] = {}
        out_defs: Dict[IRBasicBlock, Dict[str, IRInstruction]] = {}

        for bb in function.basic_blocks:
            in_defs[bb] = {}
            out_defs[bb] = {}

        changed = True
        iterations = 0
        max_iterations = 100

        while changed and iterations < max_iterations:
            changed = False
            iterations += 1

            for bb in function.basic_blocks:
                new_in = {}
                for pred in bb.predecessors:
                    pred_out = out_defs.get(pred, {})
                    for var, instr in pred_out.items():
                        if var not in new_in:
                            new_in[var] = instr

                in_defs[bb] = new_in

                new_out = dict(new_in)
                for instr in bb.instructions:
                    if instr.result and isinstance(instr.result, IRVariable):
                        new_out[instr.result.name] = instr

                if new_out != out_defs.get(bb, {}):
                    out_defs[bb] = new_out
                    changed = True

        return out_defs

    def live_variables(self, function: IRFunction) -> Dict[IRBasicBlock, Set[str]]:
        in_live: Dict[IRBasicBlock, Set[str]] = {}
        out_live: Dict[IRBasicBlock, Set[str]] = {}

        for bb in function.basic_blocks:
            in_live[bb] = set()
            out_live[bb] = set()

        changed = True
        iterations = 0
        max_iterations = 100

        while changed and iterations < max_iterations:
            changed = False
            iterations += 1

            for bb in reversed(function.basic_blocks):
                use_set = set()
                def_set = set()

                for instr in bb.instructions:
                    for op in instr.operands:
                        if isinstance(op, IRVariable) and op.name not in def_set:
                            use_set.add(op.name)

                    if instr.result and isinstance(instr.result, IRVariable):
                        def_set.add(instr.result.name)

                new_out = set()
                for succ in bb.successors:
                    new_out |= in_live.get(succ, set())

                new_in = use_set | (new_out - def_set)

                if new_in != in_live.get(bb, set()) or new_out != out_live.get(bb, set()):
                    in_live[bb] = new_in
                    out_live[bb] = new_out
                    changed = True

        return in_live

    def constant_propagation(self, function: IRFunction) -> Dict[IRBasicBlock, Dict[str, Any]]:
        in_values: Dict[IRBasicBlock, Dict[str, Any]] = {}
        out_values: Dict[IRBasicBlock, Dict[str, Any]] = {}

        for bb in function.basic_blocks:
            in_values[bb] = {}
            out_values[bb] = {}

        changed = True
        iterations = 0
        max_iterations = 100

        while changed and iterations < max_iterations:
            changed = False
            iterations += 1

            for bb in function.basic_blocks:
                new_in = {}
                for pred in bb.predecessors:
                    pred_out = out_values.get(pred, {})
                    for var, val in pred_out.items():
                        if var not in new_in:
                            new_in[var] = val
                        elif new_in[var] != val:
                            new_in[var] = LatticeValue.TOP

                in_values[bb] = new_in

                new_out = dict(new_in)
                for instr in bb.instructions:
                    if instr.result and isinstance(instr.result, IRVariable):
                        value = self._evaluate_instruction(instr, new_out)
                        new_out[instr.result.name] = value

                if new_out != out_values.get(bb, {}):
                    out_values[bb] = new_out
                    changed = True

        return out_values

    def _evaluate_instruction(self, instr: IRInstruction, env: Dict[str, Any]) -> Any:
        if instr.opcode == Opcode.CONST:
            if isinstance(instr.operands[0], IRConstant):
                return instr.operands[0].value
            return LatticeValue.UNKNOWN

        operands_values = []
        for op in instr.operands:
            if isinstance(op, IRConstant):
                operands_values.append(op.value)
            elif isinstance(op, IRVariable):
                val = env.get(op.name, LatticeValue.UNKNOWN)
                operands_values.append(val)
            else:
                operands_values.append(LatticeValue.UNKNOWN)

        if any(v == LatticeValue.TOP or v == LatticeValue.UNKNOWN for v in operands_values):
            return LatticeValue.TOP

        if len(operands_values) < 2:
            return LatticeValue.UNKNOWN

        lhs, rhs = operands_values[0], operands_values[1]

        try:
            if instr.opcode == Opcode.ADD:
                return lhs + rhs
            elif instr.opcode == Opcode.SUB:
                return lhs - rhs
            elif instr.opcode == Opcode.MUL:
                return lhs * rhs
            elif instr.opcode == Opcode.DIV:
                return lhs // rhs if rhs != 0 else LatticeValue.TOP
            elif instr.opcode == Opcode.EXP:
                return lhs ** rhs
            elif instr.opcode == Opcode.LT:
                return lhs < rhs
            elif instr.opcode == Opcode.GT:
                return lhs > rhs
            elif instr.opcode == Opcode.EQ:
                return lhs == rhs
            elif instr.opcode == Opcode.LE:
                return lhs <= rhs
            elif instr.opcode == Opcode.GE:
                return lhs >= rhs
        except (TypeError, ValueError):
            return LatticeValue.TOP

        return LatticeValue.UNKNOWN

    def taint_analysis(
        self, function: IRFunction,
        sources: Set[str], sinks: Set[str],
    ) -> Dict[str, bool]:
        results: Dict[str, bool] = {}

        in_taint: Dict[IRBasicBlock, Set[str]] = {}
        out_taint: Dict[IRBasicBlock, Set[str]] = {}

        for bb in function.basic_blocks:
            in_taint[bb] = set()
            out_taint[bb] = set()

        changed = True
        iterations = 0
        max_iterations = 100

        while changed and iterations < max_iterations:
            changed = False
            iterations += 1

            for bb in function.basic_blocks:
                new_in = set()
                for pred in bb.predecessors:
                    new_in |= out_taint.get(pred, set())

                for param in function.params:
                    if param.name in sources:
                        new_in.add(param.name)

                in_taint[bb] = new_in

                new_taint = set(new_in)
                for instr in bb.instructions:
                    has_tainted_operand = False
                    for op in instr.operands:
                        if isinstance(op, IRVariable) and op.name in new_taint:
                            has_tainted_operand = True
                            break

                    if instr.result and isinstance(instr.result, IRVariable):
                        if has_tainted_operand:
                            new_taint.add(instr.result.name)

                out_taint[bb] = new_taint

                if new_taint != out_taint.get(bb, set()):
                    changed = True

        for bb in function.basic_blocks:
            taint = out_taint.get(bb, set())
            for instr in bb.instructions:
                func_name = instr.metadata.get("func_name", "")
                if func_name in sinks:
                    for op in instr.operands:
                        if isinstance(op, IRVariable) and op.name in taint:
                            results[func_name] = True
                            break

        return results
