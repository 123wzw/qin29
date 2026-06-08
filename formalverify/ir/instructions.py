from enum import Enum
from typing import List, Optional, Dict, Any
from dataclasses import dataclass, field


class Opcode(Enum):
    ADD = "add"
    SUB = "sub"
    MUL = "mul"
    DIV = "div"
    MOD = "mod"
    EXP = "exp"
    LT = "lt"
    GT = "gt"
    EQ = "eq"
    NE = "ne"
    LE = "le"
    GE = "ge"
    AND = "and"
    OR = "or"
    NOT = "not"
    XOR = "xor"
    SHL = "shl"
    SHR = "shr"
    
    LOAD = "load"
    STORE = "store"
    ALLOCA = "alloca"
    GEP = "gep"
    
    CONST = "const"
    PHI = "phi"
    
    CALL = "call"
    RETURN = "return"
    BR = "br"
    COND_BR = "cond_br"
    SWITCH = "switch"
    
    ASSERT = "assert"
    ASSUME = "assume"
    
    SLOAD = "sload"
    SSTORE = "sstore"
    BALANCE = "balance"
    SEND = "send"
    CALL_EXTERNAL = "call_external"
    DELEGATE_CALL = "delegate_call"
    
    REQUIRE = "require"
    REVERT = "revert"


class IRType:
    def __init__(self, kind: str, bits: int = 256, signed: bool = False):
        self.kind = kind
        self.bits = bits
        self.signed = signed

    def __repr__(self):
        if self.kind == "int":
            sign = "i" if self.signed else "u"
            return f"{sign}{self.bits}"
        elif self.kind == "bool":
            return "bool"
        elif self.kind == "address":
            return "address"
        elif self.kind == "bytes":
            return "bytes"
        elif self.kind == "void":
            return "void"
        elif self.kind == "struct":
            return f"struct({self.name})"
        return f"type({self.kind})"

    def __eq__(self, other):
        if not isinstance(other, IRType):
            return False
        return (self.kind, self.bits, self.signed) == (other.kind, other.bits, other.signed)

    def __hash__(self):
        return hash((self.kind, self.bits, self.signed))

    @staticmethod
    def int_type(bits: int = 256, signed: bool = False) -> "IRType":
        return IRType("int", bits, signed)

    @staticmethod
    def bool_type() -> "IRType":
        return IRType("bool", 1, False)

    @staticmethod
    def address_type() -> "IRType":
        return IRType("address", 160, False)

    @staticmethod
    def void_type() -> "IRType":
        return IRType("void", 0, False)


@dataclass
class IRValue:
    name: str
    type: IRType

    def __repr__(self):
        return f"{self.type} {self.name}"


@dataclass
class IRVariable(IRValue):
    version: int = 0

    def __repr__(self):
        return f"{self.type} %{self.name}.{self.version}"


@dataclass
class IRConstant(IRValue):
    value: Any = None

    def __repr__(self):
        return f"{self.type} {repr(self.value)}"


@dataclass
class SourceLocation:
    file: str
    line: int
    column: int = 0
    end_line: int = 0
    end_column: int = 0

    def __repr__(self):
        return f"{self.file}:{self.line}:{self.column}"


@dataclass
class IRInstruction:
    opcode: Opcode
    result: Optional[IRVariable] = None
    operands: List[IRValue] = field(default_factory=list)
    label: Optional[str] = None
    source_loc: Optional[SourceLocation] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __repr__(self):
        parts = []
        if self.result:
            parts.append(f"{self.result} =")
        parts.append(self.opcode.value)
        if self.operands:
            parts.append(", ".join(repr(op) for op in self.operands))
        if self.label:
            parts.append(f"[label: {self.label}]")
        return " ".join(parts)

    def __hash__(self):
        return id(self)

    def __eq__(self, other):
        return self is other


@dataclass
class IRBasicBlock:
    name: str
    instructions: List[IRInstruction] = field(default_factory=list)
    predecessors: List["IRBasicBlock"] = field(default_factory=list)
    successors: List["IRBasicBlock"] = field(default_factory=list)
    function: Optional["IRFunction"] = None

    def __repr__(self):
        return f"BB {self.name} ({len(self.instructions)} instrs)"

    def add_instruction(self, instr: IRInstruction):
        self.instructions.append(instr)

    @property
    def terminator(self) -> Optional[IRInstruction]:
        if not self.instructions:
            return None
        last = self.instructions[-1]
        if last.opcode in (Opcode.BR, Opcode.COND_BR, Opcode.RETURN, Opcode.SWITCH, Opcode.REVERT):
            return last
        return None

    def __hash__(self):
        return hash(self.name)

    def __eq__(self, other):
        if not isinstance(other, IRBasicBlock):
            return False
        return self.name == other.name and self.function is other.function


@dataclass
class IRFunction:
    name: str
    return_type: IRType
    params: List[IRVariable] = field(default_factory=list)
    basic_blocks: List[IRBasicBlock] = field(default_factory=list)
    entry_block: Optional[IRBasicBlock] = None
    module: Optional["IRModule"] = None
    visibility: str = "public"
    is_payable: bool = False
    source_loc: Optional[SourceLocation] = None

    def __repr__(self):
        return f"Function {self.name}({', '.join(repr(p) for p in self.params)}) -> {self.return_type}"

    def add_basic_block(self, bb: IRBasicBlock):
        bb.function = self
        if self.entry_block is None:
            self.entry_block = bb
        self.basic_blocks.append(bb)

    def get_basic_block(self, name: str) -> Optional[IRBasicBlock]:
        for bb in self.basic_blocks:
            if bb.name == name:
                return bb
        return None


@dataclass
class IRContract:
    name: str
    functions: Dict[str, IRFunction] = field(default_factory=dict)
    storage_vars: Dict[str, IRVariable] = field(default_factory=dict)
    module: Optional["IRModule"] = None

    def __repr__(self):
        return f"Contract {self.name} ({len(self.functions)} functions)"

    def add_function(self, func: IRFunction):
        func.module = self.module
        self.functions[func.name] = func


@dataclass
class IRModule:
    name: str
    contracts: Dict[str, IRContract] = field(default_factory=dict)
    global_vars: Dict[str, IRVariable] = field(default_factory=dict)

    def __repr__(self):
        return f"Module {self.name} ({len(self.contracts)} contracts)"

    def add_contract(self, contract: IRContract):
        contract.module = self
        self.contracts[contract.name] = contract

    def get_function(self, contract_name: str, func_name: str) -> Optional[IRFunction]:
        if contract_name in self.contracts:
            return self.contracts[contract_name].functions.get(func_name)
        return None
