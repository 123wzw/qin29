import z3
import time
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass, field
from collections import deque, defaultdict

from .solver import ConstraintSolver
from .memory import SymbolicMemory
from ..ir.instructions import (
    IRFunction, IRBasicBlock, IRInstruction, IRVariable,
    IRValue, IRConstant, IRType, Opcode, SourceLocation,
)


@dataclass
class PathConstraint:
    condition: z3.BoolRef
    source_loc: Optional[SourceLocation] = None


@dataclass
class SymbolicState:
    pc: int
    basic_block: Optional[IRBasicBlock]
    memory: SymbolicMemory
    solver: ConstraintSolver
    path_constraints: List[PathConstraint] = field(default_factory=list)
    return_value: Optional[z3.ExprRef] = None
    is_terminated: bool = False
    is_reverted: bool = False
    depth: int = 0
    state_id: int = 0
    loop_counts: Dict[str, int] = field(default_factory=dict)

    def clone(self) -> "SymbolicState":
        new_solver = self.solver.clone()
        new_memory = self.memory.clone()
        new_memory.solver = new_solver
        return SymbolicState(
            pc=self.pc,
            basic_block=self.basic_block,
            memory=new_memory,
            solver=new_solver,
            path_constraints=list(self.path_constraints),
            return_value=self.return_value,
            is_terminated=self.is_terminated,
            is_reverted=self.is_reverted,
            depth=self.depth,
            state_id=self.state_id,
            loop_counts=dict(self.loop_counts),
        )

    def get_state_key(self) -> str:
        if not self.basic_block:
            return "terminated"
        return f"{self.basic_block.name}_{len(self.path_constraints)}"


class SymbolicExecutor:
    def __init__(
        self,
        max_depth: int = 128,
        max_states: int = 200,
        timeout: float = 30.0,
        max_loop_iterations: int = 3,
        enable_merging: bool = True,
        eager_solving: bool = False,
    ):
        self.max_depth = max_depth
        self.max_states = max_states
        self.timeout = timeout
        self.max_loop_iterations = max_loop_iterations
        self.enable_merging = enable_merging
        self.eager_solving = eager_solving

        self._states: List[SymbolicState] = []
        self._final_states: List[SymbolicState] = []
        self._vulnerabilities: List[Dict[str, Any]] = []
        self._state_counter = 0
        self._start_time = 0.0
        self._visited_states: Set[str] = set()
        self._merge_cache: Dict[str, List[SymbolicState]] = defaultdict(list)

    @property
    def final_states(self) -> List[SymbolicState]:
        return self._final_states

    @property
    def vulnerabilities(self) -> List[Dict[str, Any]]:
        return self._vulnerabilities

    def _timeout_exceeded(self) -> bool:
        return (time.time() - self._start_time) > self.timeout

    def execute_function(self, function: IRFunction) -> List[SymbolicState]:
        self._states = []
        self._final_states = []
        self._vulnerabilities = []
        self._state_counter = 0
        self._start_time = time.time()
        self._visited_states = set()
        self._merge_cache = defaultdict(list)

        if not function.entry_block:
            return []

        initial_state = self._create_initial_state(function)
        self._states.append(initial_state)

        worklist = deque([initial_state])
        states_explored = 0

        while worklist and states_explored < self.max_states:
            if self._timeout_exceeded():
                break

            state = worklist.popleft()

            state_key = self._get_state_signature(state)
            if state_key in self._visited_states:
                continue
            self._visited_states.add(state_key)

            states_explored += 1

            new_states = self._execute_basic_block(state)

            for new_state in new_states:
                if new_state.is_terminated or new_state.is_reverted:
                    self._final_states.append(new_state)
                elif new_state.depth < self.max_depth:
                    if self.enable_merging:
                        merged = self._try_merge_state(new_state)
                        if merged:
                            continue
                    worklist.append(new_state)
                else:
                    self._final_states.append(new_state)

            self._states.extend(new_states)

        while worklist:
            state = worklist.popleft()
            if not state.is_terminated and not state.is_reverted:
                state.is_terminated = True
            self._final_states.append(state)

        return self._final_states

    def _get_state_signature(self, state: SymbolicState) -> str:
        if not state.basic_block:
            return "terminated"
        return f"{state.basic_block.name}_{state.depth}_{len(state.path_constraints)}"

    def _try_merge_state(self, state: SymbolicState) -> bool:
        if not state.basic_block:
            return False

        bb_name = state.basic_block.name
        existing_states = self._merge_cache.get(bb_name, [])

        if not existing_states:
            self._merge_cache[bb_name].append(state)
            return False

        for existing in existing_states:
            if self._states_equivalent(existing, state):
                return True

        self._merge_cache[bb_name].append(state)
        return False

    def _states_equivalent(self, s1: SymbolicState, s2: SymbolicState) -> bool:
        if s1.basic_block != s2.basic_block:
            return False
        if len(s1.path_constraints) != len(s2.path_constraints):
            return False
        if s1.depth != s2.depth:
            return False
        return False

    def _create_initial_state(self, function: IRFunction) -> SymbolicState:
        solver = ConstraintSolver()
        memory = SymbolicMemory(solver)
        memory.init_storage()

        for param in function.params:
            sym_var = solver.make_symbolic(f"param_{param.name}", param.type)
            memory.stack_store(param.name, sym_var, param.type)

        sender_var = solver.make_symbolic("msg_sender", IRType.address_type())
        memory.stack_store("msg_sender", sender_var, IRType.address_type())

        value_var = solver.make_symbolic("msg_value", IRType.int_type())
        memory.stack_store("msg_value", value_var, IRType.int_type())

        self._state_counter += 1
        state = SymbolicState(
            pc=0,
            basic_block=function.entry_block,
            memory=memory,
            solver=solver,
            depth=0,
            state_id=self._state_counter,
        )
        return state

    def _execute_basic_block(self, state: SymbolicState) -> List[SymbolicState]:
        if not state.basic_block:
            state.is_terminated = True
            return [state]

        if self._check_loop_limit(state):
            state.is_terminated = True
            return [state]

        current_states = [state]

        for instr in state.basic_block.instructions:
            if self._timeout_exceeded():
                for s in current_states:
                    s.is_terminated = True
                return current_states

            next_states = []
            for s in current_states:
                result = self._execute_instruction(s, instr)
                next_states.extend(result)
            current_states = next_states

            if all(s.is_terminated or s.is_reverted for s in current_states):
                break

            if len(current_states) > 50:
                current_states = current_states[:50]

        return current_states

    def _check_loop_limit(self, state: SymbolicState) -> bool:
        if not state.basic_block:
            return False

        bb_name = state.basic_block.name
        count = state.loop_counts.get(bb_name, 0)

        if count >= self.max_loop_iterations:
            return True

        state.loop_counts[bb_name] = count + 1
        return False

    def _execute_instruction(
        self, state: SymbolicState, instr: IRInstruction
    ) -> List[SymbolicState]:
        opcode = instr.opcode

        if opcode in {Opcode.ADD, Opcode.SUB, Opcode.MUL, Opcode.DIV,
                      Opcode.MOD, Opcode.EXP}:
            return self._execute_binary_op(state, instr)
        elif opcode in {Opcode.LT, Opcode.GT, Opcode.EQ, Opcode.NE,
                        Opcode.LE, Opcode.GE}:
            return self._execute_comparison(state, instr)
        elif opcode in {Opcode.AND, Opcode.OR, Opcode.XOR}:
            return self._execute_logical_op(state, instr)
        elif opcode == Opcode.NOT:
            return self._execute_not_op(state, instr)
        elif opcode == Opcode.ALLOCA:
            return self._execute_alloca(state, instr)
        elif opcode == Opcode.LOAD:
            return self._execute_load(state, instr)
        elif opcode == Opcode.STORE:
            return self._execute_store(state, instr)
        elif opcode == Opcode.SLOAD:
            return self._execute_sload(state, instr)
        elif opcode == Opcode.SSTORE:
            return self._execute_sstore(state, instr)
        elif opcode == Opcode.PHI:
            return self._execute_phi(state, instr)
        elif opcode == Opcode.BR:
            return self._execute_br(state, instr)
        elif opcode == Opcode.COND_BR:
            return self._execute_cond_br(state, instr)
        elif opcode == Opcode.RETURN:
            return self._execute_return(state, instr)
        elif opcode == Opcode.REVERT:
            return self._execute_revert(state, instr)
        elif opcode == Opcode.REQUIRE:
            return self._execute_require(state, instr)
        elif opcode == Opcode.ASSERT:
            return self._execute_assert(state, instr)
        elif opcode == Opcode.CALL:
            return self._execute_call(state, instr)
        elif opcode == Opcode.CALL_EXTERNAL:
            return self._execute_call_external(state, instr)
        elif opcode == Opcode.SEND:
            return self._execute_send(state, instr)
        elif opcode == Opcode.CONST:
            return self._execute_const(state, instr)
        else:
            return [state]

    def _execute_binary_op(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        lhs = state.solver.value_to_z3(instr.operands[0])
        rhs = state.solver.value_to_z3(instr.operands[1])

        if instr.opcode == Opcode.ADD:
            result = lhs + rhs
        elif instr.opcode == Opcode.SUB:
            result = lhs - rhs
        elif instr.opcode == Opcode.MUL:
            result = lhs * rhs
        elif instr.opcode == Opcode.DIV:
            result = z3.UDiv(lhs, rhs) if not self._is_signed(lhs) else lhs / rhs
        elif instr.opcode == Opcode.MOD:
            result = z3.URem(lhs, rhs) if not self._is_signed(lhs) else lhs % rhs
        elif instr.opcode == Opcode.EXP:
            result = self._symbolic_exp(lhs, rhs)
        else:
            result = lhs + rhs

        if instr.result:
            state.memory.stack_store(instr.result.name, result, instr.result.type)

        if self.eager_solving:
            self._check_overflow(state, instr, lhs, rhs, result)

        return [state]

    def _is_signed(self, expr: z3.ExprRef) -> bool:
        return False

    def _symbolic_exp(self, base: z3.BitVecRef, exp: z3.BitVecRef) -> z3.BitVecRef:
        if isinstance(exp, z3.BitVecNumRef):
            exp_val = exp.as_long()
            if exp_val > 16:
                return z3.BitVec("exp_result", base.size())
            result = z3.BitVecVal(1, base.size())
            for _ in range(min(exp_val, 16)):
                result = result * base
            return result
        return z3.BitVec("exp_result", base.size())

    def _execute_comparison(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        lhs = state.solver.value_to_z3(instr.operands[0])
        rhs = state.solver.value_to_z3(instr.operands[1])

        if instr.opcode == Opcode.LT:
            result = z3.ULT(lhs, rhs)
        elif instr.opcode == Opcode.GT:
            result = z3.UGT(lhs, rhs)
        elif instr.opcode == Opcode.EQ:
            result = lhs == rhs
        elif instr.opcode == Opcode.NE:
            result = lhs != rhs
        elif instr.opcode == Opcode.LE:
            result = z3.ULE(lhs, rhs)
        elif instr.opcode == Opcode.GE:
            result = z3.UGE(lhs, rhs)
        else:
            result = lhs == rhs

        if instr.result:
            state.memory.stack_store(instr.result.name, result, IRType.bool_type())

        return [state]

    def _execute_logical_op(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        lhs = state.solver.value_to_z3(instr.operands[0])
        rhs = state.solver.value_to_z3(instr.operands[1])

        if instr.opcode == Opcode.AND:
            if isinstance(lhs, z3.BoolRef) and isinstance(rhs, z3.BoolRef):
                result = z3.And(lhs, rhs)
            else:
                result = lhs & rhs
        elif instr.opcode == Opcode.OR:
            if isinstance(lhs, z3.BoolRef) and isinstance(rhs, z3.BoolRef):
                result = z3.Or(lhs, rhs)
            else:
                result = lhs | rhs
        elif instr.opcode == Opcode.XOR:
            result = lhs ^ rhs
        else:
            result = lhs & rhs

        if instr.result:
            state.memory.stack_store(instr.result.name, result, instr.result.type)

        return [state]

    def _execute_not_op(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        operand = state.solver.value_to_z3(instr.operands[0])

        if isinstance(operand, z3.BoolRef):
            result = z3.Not(operand)
        else:
            result = ~operand

        if instr.result:
            state.memory.stack_store(instr.result.name, result, instr.result.type)

        return [state]

    def _execute_alloca(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        if instr.result:
            var_name = instr.result.name
            default_val = z3.BitVecVal(0, instr.result.type.bits)
            state.memory.stack_store(var_name, default_val, instr.result.type)
        return [state]

    def _execute_load(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        ptr = instr.operands[0]
        if isinstance(ptr, IRVariable):
            value = state.memory.stack_load(ptr.name)
            if value is None:
                value = state.solver.make_symbolic(f"load_{ptr.name}", ptr.type)
                state.memory.stack_store(ptr.name, value, ptr.type)

            if instr.result:
                state.memory.stack_store(instr.result.name, value, instr.result.type)

        return [state]

    def _execute_store(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        value = state.solver.value_to_z3(instr.operands[0])
        ptr = instr.operands[1]

        if isinstance(ptr, IRVariable):
            state.memory.stack_store(ptr.name, value, ptr.type)

        return [state]

    def _execute_sload(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        key = state.solver.value_to_z3(instr.operands[0])
        value = state.memory.storage_load(key)

        if instr.result:
            state.memory.stack_store(instr.result.name, value, instr.result.type)

        return [state]

    def _execute_sstore(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        key = state.solver.value_to_z3(instr.operands[0])
        value = state.solver.value_to_z3(instr.operands[1])
        state.memory.storage_store(key, value)
        return [state]

    def _execute_phi(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        return [state]

    def _execute_br(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        dest_name = instr.metadata.get("dest", "")
        if state.basic_block and state.basic_block.function:
            dest_bb = state.basic_block.function.get_basic_block(dest_name)
            if dest_bb:
                state.basic_block = dest_bb
                state.depth += 1
                return [state]

        state.is_terminated = True
        return [state]

    def _execute_cond_br(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        cond = state.solver.value_to_z3(instr.operands[0])

        then_name = instr.metadata.get("then_dest", "")
        else_name = instr.metadata.get("else_dest", "")

        if not state.basic_block or not state.basic_block.function:
            state.is_terminated = True
            return [state]

        then_bb = state.basic_block.function.get_basic_block(then_name)
        else_bb = state.basic_block.function.get_basic_block(else_name)

        cond_simplified = z3.simplify(cond)

        if isinstance(cond_simplified, z3.BoolRef):
            if z3.is_true(cond_simplified):
                state.basic_block = then_bb
                state.depth += 1
                return [state]
            if z3.is_false(cond_simplified):
                state.basic_block = else_bb
                state.depth += 1
                return [state]

        then_sat = True
        else_sat = True

        if self.eager_solving:
            state.solver.push()
            state.solver.add_constraint(cond)
            then_sat = state.solver.check_satisfiability()
            state.solver.pop()

            state.solver.push()
            state.solver.add_constraint(z3.Not(cond))
            else_sat = state.solver.check_satisfiability()
            state.solver.pop()

        results = []

        if then_sat and then_bb:
            then_state = state.clone()
            then_state.solver.add_path_constraint(cond)
            then_state.path_constraints.append(
                PathConstraint(condition=cond, source_loc=instr.source_loc)
            )
            then_state.basic_block = then_bb
            then_state.depth += 1
            self._state_counter += 1
            then_state.state_id = self._state_counter
            results.append(then_state)

        if else_sat and else_bb:
            else_state = state.clone()
            else_state.solver.add_path_constraint(z3.Not(cond))
            else_state.path_constraints.append(
                PathConstraint(condition=z3.Not(cond), source_loc=instr.source_loc)
            )
            else_state.basic_block = else_bb
            else_state.depth += 1
            self._state_counter += 1
            else_state.state_id = self._state_counter
            results.append(else_state)

        if not results:
            state.is_terminated = True
            return [state]

        return results

    def _execute_return(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        if instr.operands:
            state.return_value = state.solver.value_to_z3(instr.operands[0])
        state.is_terminated = True
        return [state]

    def _execute_revert(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        state.is_reverted = True
        state.is_terminated = True
        return [state]

    def _execute_require(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        cond = state.solver.value_to_z3(instr.operands[0])

        cond_simplified = z3.simplify(cond)
        if isinstance(cond_simplified, z3.BoolRef) and z3.is_true(cond_simplified):
            return [state]

        state.solver.add_path_constraint(cond)
        state.path_constraints.append(
            PathConstraint(condition=cond, source_loc=instr.source_loc)
        )

        if self.eager_solving:
            if not state.solver.check_satisfiability():
                state.is_reverted = True
                state.is_terminated = True

        return [state]

    def _execute_assert(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        if not self.eager_solving:
            state.solver.add_path_constraint(state.solver.value_to_z3(instr.operands[0]))
            return [state]

        cond = state.solver.value_to_z3(instr.operands[0])

        state.solver.push()
        state.solver.add_constraint(z3.Not(cond))

        if state.solver.check_satisfiability():
            model = state.solver.get_model()
            self._vulnerabilities.append({
                "type": "assertion_violation",
                "severity": "high",
                "source_loc": instr.source_loc,
                "condition": str(cond),
                "counterexample": str(model) if model else None,
                "message": "断言可能失败",
            })

        state.solver.pop()
        state.solver.add_path_constraint(cond)

        return [state]

    def _execute_call(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        if instr.result:
            result_var = state.solver.make_symbolic(
                f"call_result_{instr.result.name}", instr.result.type
            )
            state.memory.stack_store(instr.result.name, result_var, instr.result.type)
        return [state]

    def _execute_call_external(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        if instr.result:
            result_var = state.solver.make_symbolic(
                f"extcall_result", IRType.bool_type()
            )
            state.memory.stack_store(instr.result.name, result_var, IRType.bool_type())
        return [state]

    def _execute_send(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        if instr.result:
            result_var = state.solver.make_symbolic(
                f"send_result", IRType.bool_type()
            )
            state.memory.stack_store(instr.result.name, result_var, IRType.bool_type())
        return [state]

    def _execute_const(self, state: SymbolicState, instr: IRInstruction) -> List[SymbolicState]:
        if instr.result and len(instr.operands) > 0:
            value = state.solver.value_to_z3(instr.operands[0])
            state.memory.stack_store(instr.result.name, value, instr.result.type)
        return [state]

    def _check_overflow(
        self, state: SymbolicState, instr: IRInstruction,
        lhs: z3.ExprRef, rhs: z3.ExprRef, result: z3.ExprRef,
    ):
        pass

    def get_path_conditions(self) -> List[List[PathConstraint]]:
        return [state.path_constraints for state in self._final_states]
