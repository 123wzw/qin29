import z3
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from ..ir.instructions import IRType, IRValue, IRVariable, IRConstant


class ConstraintSolver:
    def __init__(self):
        self.solver = z3.Solver()
        self._z3_vars: Dict[str, z3.ExprRef] = {}
        self._constraints: List[z3.BoolRef] = []
        self._path_constraints: List[z3.BoolRef] = []
        self._var_counter = 0

    def reset(self):
        self.solver.reset()
        self._z3_vars = {}
        self._constraints = []
        self._path_constraints = []
        self._var_counter = 0

    def _make_var_name(self, prefix: str) -> str:
        self._var_counter += 1
        return f"{prefix}_{self._var_counter}"

    def create_symbolic_int(self, name: str, bits: int = 256) -> z3.BitVecRef:
        if name in self._z3_vars:
            return self._z3_vars[name]
        var = z3.BitVec(name, bits)
        self._z3_vars[name] = var
        return var

    def create_symbolic_bool(self, name: str) -> z3.BoolRef:
        if name in self._z3_vars:
            return self._z3_vars[name]
        var = z3.Bool(name)
        self._z3_vars[name] = var
        return var

    def ir_type_to_z3_sort(self, ir_type: IRType):
        if ir_type.kind == "int":
            return z3.BitVecSort(ir_type.bits)
        elif ir_type.kind == "bool":
            return z3.BoolSort()
        elif ir_type.kind == "address":
            return z3.BitVecSort(160)
        else:
            return z3.BitVecSort(256)

    def make_symbolic(self, name: str, ir_type: IRType) -> z3.ExprRef:
        if name in self._z3_vars:
            return self._z3_vars[name]
        sort = self.ir_type_to_z3_sort(ir_type)
        if isinstance(sort, z3.BoolSortRef):
            var = z3.Bool(name)
        else:
            var = z3.BitVec(name, sort.size())
        self._z3_vars[name] = var
        return var

    def value_to_z3(self, value: IRValue) -> z3.ExprRef:
        if isinstance(value, IRConstant):
            return self._constant_to_z3(value)
        elif isinstance(value, IRVariable):
            return self.make_symbolic(value.name, value.type)
        else:
            return self.make_symbolic(str(value), IRType.int_type())

    def _constant_to_z3(self, const: IRConstant) -> z3.ExprRef:
        if const.type.kind == "bool":
            return z3.BoolVal(bool(const.value))
        elif const.type.kind == "int":
            bits = const.type.bits
            val = const.value
            if val < 0 and const.type.signed:
                return z3.BitVecVal(val, bits)
            return z3.BitVecVal(val & ((1 << bits) - 1), bits)
        elif const.type.kind == "address":
            return z3.BitVecVal(const.value, 160)
        else:
            return z3.BitVecVal(const.value, 256)

    def add_constraint(self, constraint: z3.BoolRef):
        self._constraints.append(constraint)
        self.solver.add(constraint)

    def add_path_constraint(self, constraint: z3.BoolRef):
        self._path_constraints.append(constraint)
        self.solver.add(constraint)

    def check_satisfiability(self) -> bool:
        result = self.solver.check()
        return result == z3.sat

    def check_with_assumptions(self, assumptions: List[z3.BoolRef]) -> bool:
        result = self.solver.check(assumptions)
        return result == z3.sat

    def get_model(self) -> Optional[z3.ModelRef]:
        if self.solver.check() == z3.sat:
            return self.solver.model()
        return None

    def get_value(self, var: z3.ExprRef) -> Optional[Any]:
        model = self.get_model()
        if model:
            return model.eval(var)
        return None

    def push(self):
        self.solver.push()

    def pop(self):
        self.solver.pop()

    def clone(self) -> "ConstraintSolver":
        new_solver = ConstraintSolver()
        new_solver._z3_vars = dict(self._z3_vars)
        new_solver._constraints = list(self._constraints)
        new_solver._path_constraints = list(self._path_constraints)
        new_solver._var_counter = self._var_counter
        for c in self._constraints:
            new_solver.solver.add(c)
        for c in self._path_constraints:
            new_solver.solver.add(c)
        return new_solver

    def is_overflow(self, expr: z3.BitVecRef, operation: str, bits: int) -> z3.BoolRef:
        if operation == "add":
            return z3.ULT(expr, z3.BitVecVal(0, bits))
        elif operation == "mul":
            return z3.ULT(expr, z3.BitVecVal(0, bits))
        elif operation == "sub":
            return z3.UGT(expr, z3.BitVecVal(2**bits - 1, bits))
        return z3.BoolVal(False)

    def check_uint_overflow(
        self, a: z3.BitVecRef, b: z3.BitVecRef, op: str, bits: int = 256
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        self.push()

        if op == "add":
            result = z3.BitVec("overflow_result", bits)
            self.add_constraint(result == a + b)
            overflow = z3.ULT(result, a)
        elif op == "sub":
            result = z3.BitVec("overflow_result", bits)
            self.add_constraint(result == a - b)
            overflow = z3.UGT(result, a)
        elif op == "mul":
            result = z3.BitVec("overflow_result", bits)
            self.add_constraint(result == a * b)
            overflow = z3.And(b != 0, z3.UDiv(result, b) != a)
        else:
            self.pop()
            return False, None

        self.add_constraint(overflow)
        is_sat = self.check_satisfiability()

        counterexample = None
        if is_sat:
            model = self.get_model()
            if model:
                counterexample = {
                    "a": model.eval(a),
                    "b": model.eval(b),
                    "result": model.eval(result),
                }

        self.pop()
        return is_sat, counterexample
