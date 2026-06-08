import re
from typing import Dict, List, Optional, Tuple, Any
from .instructions import (
    IRModule, IRContract, IRFunction, IRBasicBlock,
    IRInstruction, IRVariable, IRValue, IRConstant,
    IRType, Opcode, SourceLocation
)


class IRBuilder:
    def __init__(self):
        self.current_module: Optional[IRModule] = None
        self.current_contract: Optional[IRContract] = None
        self.current_function: Optional[IRFunction] = None
        self.current_block: Optional[IRBasicBlock] = None
        self._var_counter = 0
        self._bb_counter = 0
        self._insert_point: Optional[Tuple[IRBasicBlock, int]] = None

    def create_module(self, name: str) -> IRModule:
        self.current_module = IRModule(name=name)
        return self.current_module

    def create_contract(self, name: str) -> IRContract:
        assert self.current_module is not None
        contract = IRContract(name=name)
        self.current_module.add_contract(contract)
        self.current_contract = contract
        return contract

    def create_function(
        self, name: str, return_type: IRType,
        params: Optional[List[IRVariable]] = None,
        visibility: str = "public", is_payable: bool = False,
        source_loc: Optional[SourceLocation] = None,
    ) -> IRFunction:
        assert self.current_contract is not None
        func = IRFunction(
            name=name,
            return_type=return_type,
            params=params or [],
            visibility=visibility,
            is_payable=is_payable,
            source_loc=source_loc,
        )
        self.current_contract.add_function(func)
        self.current_function = func
        self._var_counter = 0
        self._bb_counter = 0
        return func

    def create_basic_block(self, name: Optional[str] = None) -> IRBasicBlock:
        assert self.current_function is not None
        if name is None:
            name = f"bb{self._bb_counter}"
            self._bb_counter += 1
        bb = IRBasicBlock(name=name)
        self.current_function.add_basic_block(bb)
        return bb

    def set_insert_point(self, block: IRBasicBlock, position: Optional[int] = None):
        self.current_block = block
        if position is None:
            position = len(block.instructions)
        self._insert_point = (block, position)

    def _new_var(self, name_hint: str = "", var_type: Optional[IRType] = None) -> IRVariable:
        self._var_counter += 1
        name = f"{name_hint}_{self._var_counter}" if name_hint else f"v{self._var_counter}"
        return IRVariable(name=name, type=var_type or IRType.int_type(), version=0)

    def _insert(self, instr: IRInstruction) -> IRInstruction:
        assert self._insert_point is not None
        block, pos = self._insert_point
        block.instructions.insert(pos, instr)
        self._insert_point = (block, pos + 1)
        return instr

    def create_constant(self, value: Any, var_type: Optional[IRType] = None) -> IRConstant:
        if var_type is None:
            if isinstance(value, bool):
                var_type = IRType.bool_type()
            elif isinstance(value, int):
                var_type = IRType.int_type()
            else:
                var_type = IRType.int_type()
        return IRConstant(name=f"c_{value}", type=var_type, value=value)

    def build_binary_op(
        self, opcode: Opcode, lhs: IRValue, rhs: IRValue,
        result_type: Optional[IRType] = None,
        source_loc: Optional[SourceLocation] = None,
    ) -> IRVariable:
        result_type = result_type or lhs.type
        result = self._new_var(opcode.value, result_type)
        self._insert(IRInstruction(
            opcode=opcode,
            result=result,
            operands=[lhs, rhs],
            source_loc=source_loc,
        ))
        return result

    def build_add(self, lhs: IRValue, rhs: IRValue, source_loc=None) -> IRVariable:
        return self.build_binary_op(Opcode.ADD, lhs, rhs, source_loc=source_loc)

    def build_sub(self, lhs: IRValue, rhs: IRValue, source_loc=None) -> IRVariable:
        return self.build_binary_op(Opcode.SUB, lhs, rhs, source_loc=source_loc)

    def build_mul(self, lhs: IRValue, rhs: IRValue, source_loc=None) -> IRVariable:
        return self.build_binary_op(Opcode.MUL, lhs, rhs, source_loc=source_loc)

    def build_div(self, lhs: IRValue, rhs: IRValue, source_loc=None) -> IRVariable:
        return self.build_binary_op(Opcode.DIV, lhs, rhs, source_loc=source_loc)

    def build_mul(self, lhs: IRValue, rhs: IRValue, source_loc=None) -> IRVariable:
        return self.build_binary_op(Opcode.MUL, lhs, rhs, source_loc=source_loc)

    def build_cmp(
        self, opcode: Opcode, lhs: IRValue, rhs: IRValue,
        source_loc: Optional[SourceLocation] = None,
    ) -> IRVariable:
        result = self._new_var(opcode.value, IRType.bool_type())
        self._insert(IRInstruction(
            opcode=opcode,
            result=result,
            operands=[lhs, rhs],
            source_loc=source_loc,
        ))
        return result

    def build_alloca(self, var_type: IRType, name: str = "", source_loc=None) -> IRVariable:
        result = self._new_var(name or "alloca", var_type)
        self._insert(IRInstruction(
            opcode=Opcode.ALLOCA,
            result=result,
            operands=[],
            source_loc=source_loc,
            metadata={"alloc_type": var_type},
        ))
        return result

    def build_load(self, ptr: IRValue, source_loc=None) -> IRVariable:
        result = self._new_var("load", ptr.type)
        self._insert(IRInstruction(
            opcode=Opcode.LOAD,
            result=result,
            operands=[ptr],
            source_loc=source_loc,
        ))
        return result

    def build_store(self, value: IRValue, ptr: IRValue, source_loc=None):
        self._insert(IRInstruction(
            opcode=Opcode.STORE,
            result=None,
            operands=[value, ptr],
            source_loc=source_loc,
        ))

    def build_call(
        self, func_name: str, args: List[IRValue],
        return_type: Optional[IRType] = None,
        is_external: bool = False,
        source_loc: Optional[SourceLocation] = None,
    ) -> Optional[IRVariable]:
        result = None
        if return_type and return_type.kind != "void":
            result = self._new_var("call", return_type)
        opcode = Opcode.CALL_EXTERNAL if is_external else Opcode.CALL
        self._insert(IRInstruction(
            opcode=opcode,
            result=result,
            operands=args,
            source_loc=source_loc,
            metadata={"func_name": func_name, "is_external": is_external},
        ))
        return result

    def build_return(self, value: Optional[IRValue] = None, source_loc=None):
        operands = [value] if value else []
        self._insert(IRInstruction(
            opcode=Opcode.RETURN,
            result=None,
            operands=operands,
            source_loc=source_loc,
        ))

    def build_br(self, dest: IRBasicBlock, source_loc=None):
        self._insert(IRInstruction(
            opcode=Opcode.BR,
            result=None,
            operands=[],
            source_loc=source_loc,
            metadata={"dest": dest.name},
        ))
        if self.current_block:
            dest.predecessors.append(self.current_block)
            self.current_block.successors.append(dest)

    def build_cond_br(
        self, cond: IRValue, then_dest: IRBasicBlock, else_dest: IRBasicBlock,
        source_loc=None,
    ):
        self._insert(IRInstruction(
            opcode=Opcode.COND_BR,
            result=None,
            operands=[cond],
            source_loc=source_loc,
            metadata={"then_dest": then_dest.name, "else_dest": else_dest.name},
        ))
        if self.current_block:
            then_dest.predecessors.append(self.current_block)
            else_dest.predecessors.append(self.current_block)
            self.current_block.successors.extend([then_dest, else_dest])

    def build_phi(
        self, incoming: List[Tuple[IRValue, IRBasicBlock]],
        name_hint: str = "phi",
        source_loc=None,
    ) -> IRVariable:
        assert len(incoming) > 0
        result_type = incoming[0][0].type
        result = self._new_var(name_hint, result_type)
        self._insert(IRInstruction(
            opcode=Opcode.PHI,
            result=result,
            operands=[v for v, _ in incoming],
            source_loc=source_loc,
            metadata={"incoming_blocks": [bb.name for _, bb in incoming]},
        ))
        return result

    def build_require(self, condition: IRValue, source_loc=None):
        self._insert(IRInstruction(
            opcode=Opcode.REQUIRE,
            result=None,
            operands=[condition],
            source_loc=source_loc,
        ))

    def build_revert(self, source_loc=None):
        self._insert(IRInstruction(
            opcode=Opcode.REVERT,
            result=None,
            operands=[],
            source_loc=source_loc,
        ))

    def build_sload(self, key: IRValue, source_loc=None) -> IRVariable:
        result = self._new_var("sload", IRType.int_type())
        self._insert(IRInstruction(
            opcode=Opcode.SLOAD,
            result=result,
            operands=[key],
            source_loc=source_loc,
        ))
        return result

    def build_sstore(self, key: IRValue, value: IRValue, source_loc=None):
        self._insert(IRInstruction(
            opcode=Opcode.SSTORE,
            result=None,
            operands=[key, value],
            source_loc=source_loc,
        ))

    def build_send(self, to: IRValue, amount: IRValue, source_loc=None) -> IRVariable:
        result = self._new_var("send", IRType.bool_type())
        self._insert(IRInstruction(
            opcode=Opcode.SEND,
            result=result,
            operands=[to, amount],
            source_loc=source_loc,
        ))
        return result

    def build_call_external(
        self, to: IRValue, value: IRValue, data: IRValue,
        source_loc=None,
    ) -> IRVariable:
        result = self._new_var("call_ext", IRType.bool_type())
        self._insert(IRInstruction(
            opcode=Opcode.CALL_EXTERNAL,
            result=result,
            operands=[to, value, data],
            source_loc=source_loc,
        ))
        return result

    def build_assert(self, condition: IRValue, source_loc=None):
        self._insert(IRInstruction(
            opcode=Opcode.ASSERT,
            result=None,
            operands=[condition],
            source_loc=source_loc,
        ))
