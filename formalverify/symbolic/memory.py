import z3
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from ..ir.instructions import IRType, IRValue, IRVariable, IRConstant


@dataclass
class MemoryCell:
    value: z3.ExprRef
    type: IRType


class SymbolicMemory:
    def __init__(self, solver):
        self.solver = solver
        self._stack: Dict[str, MemoryCell] = {}
        self._storage: Dict[int, MemoryCell] = {}
        self._storage_array: Optional[z3.ArrayRef] = None
        self._call_stack: List[Dict[str, MemoryCell]] = []
        self._storage_symbolic = True

    def init_storage(self):
        if self._storage_symbolic:
            self._storage_array = z3.Array(
                "storage", z3.BitVecSort(256), z3.BitVecSort(256)
            )

    def clone(self) -> "SymbolicMemory":
        new_mem = SymbolicMemory(self.solver)
        new_mem._stack = dict(self._stack)
        new_mem._storage = dict(self._storage)
        new_mem._storage_array = self._storage_array
        new_mem._storage_symbolic = self._storage_symbolic
        return new_mem

    def stack_store(self, name: str, value: z3.ExprRef, var_type: IRType):
        self._stack[name] = MemoryCell(value=value, type=var_type)

    def stack_load(self, name: str) -> Optional[z3.ExprRef]:
        if name in self._stack:
            return self._stack[name].value
        return None

    def storage_store(self, key: z3.ExprRef, value: z3.ExprRef):
        if isinstance(key, z3.BitVecNumRef):
            key_val = key.as_long()
            self._storage[key_val] = MemoryCell(
                value=value, type=IRType.int_type()
            )
        else:
            if self._storage_array is not None:
                self._storage_array = z3.Store(self._storage_array, key, value)

    def storage_load(self, key: z3.ExprRef) -> z3.ExprRef:
        if isinstance(key, z3.BitVecNumRef):
            key_val = key.as_long()
            if key_val in self._storage:
                return self._storage[key_val].value

        if self._storage_array is not None:
            return z3.Select(self._storage_array, key)

        var_name = f"storage_{key}"
        return self.solver.make_symbolic(var_name, IRType.int_type())

    def push_frame(self):
        self._call_stack.append(dict(self._stack))

    def pop_frame(self):
        if self._call_stack:
            self._stack = self._call_stack.pop()

    def get_all_stack_vars(self) -> Dict[str, z3.ExprRef]:
        return {name: cell.value for name, cell in self._stack.items()}

    def merge(self, other: "SymbolicMemory", condition: z3.BoolRef):
        for name, cell in other._stack.items():
            if name in self._stack:
                self._stack[name].value = z3.If(
                    condition, cell.value, self._stack[name].value
                )
            else:
                self._stack[name] = cell
