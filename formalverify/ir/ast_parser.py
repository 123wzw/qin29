import json
import re
from typing import Optional, Dict, List, Any, Tuple
from .instructions import (
    IRModule, IRContract, IRFunction, IRBasicBlock,
    IRVariable, IRValue, IRConstant, IRType,
    SourceLocation, Opcode,
)
from .builder import IRBuilder


class SolidityASTParser:
    def __init__(self):
        self.builder = IRBuilder()
        self._current_source = ""
        self._line_offsets: List[int] = []
        self._var_map: Dict[str, IRVariable] = {}
        self._storage_map: Dict[str, IRValue] = {}
        self._block_stack: List[IRBasicBlock] = []

    def parse_source(self, source_code: str, contract_name: Optional[str] = None) -> IRModule:
        self._current_source = source_code
        self._compute_line_offsets()

        self.builder.create_module("contract_module")
        self.builder.create_contract(contract_name or "Contract")

        self._parse_simple_solidity(source_code)

        return self.builder.current_module

    def _compute_line_offsets(self):
        self._line_offsets = [0]
        for i, ch in enumerate(self._current_source):
            if ch == '\n':
                self._line_offsets.append(i + 1)

    def _offset_to_line_col(self, offset: int) -> Tuple[int, int]:
        line = 0
        for i, lo in enumerate(self._line_offsets):
            if lo <= offset:
                line = i
            else:
                break
        col = offset - self._line_offsets[line] if line < len(self._line_offsets) else 0
        return line + 1, col

    def _make_loc(self, line: int, col: int = 0) -> SourceLocation:
        return SourceLocation(file="contract.sol", line=line, column=col)

    def _parse_simple_solidity(self, source: str):
        lines = source.split('\n')
        in_contract = False
        in_function = False
        current_func_name = ""
        current_func_body = []
        brace_depth = 0
        func_brace_start = 0

        contract_name = "Contract"
        storage_vars: Dict[str, str] = {}

        for line_idx, line in enumerate(lines):
            stripped = line.strip()

            if not in_contract:
                match = re.match(r'contract\s+(\w+)', stripped)
                if match:
                    contract_name = match.group(1)
                    self.builder.current_contract.name = contract_name
                    in_contract = True
                    brace_depth = 0
                continue

            if in_contract and not in_function:
                storage_match = re.match(
                    r'(uint\d*|int\d*|address|bool|string|bytes\d*)\s+(\w+)\s*;',
                    stripped
                )
                if storage_match:
                    var_type_str = storage_match.group(1)
                    var_name = storage_match.group(2)
                    var_type = self._parse_type(var_type_str)
                    storage_vars[var_name] = var_type_str
                    storage_var = IRVariable(
                        name=var_name, type=var_type, version=0
                    )
                    self.builder.current_contract.storage_vars[var_name] = storage_var

                func_match = re.match(
                    r'(function|function\s+(\w+))',
                    stripped
                )
                if func_match or stripped.startswith('function '):
                    func_name_match = re.match(r'function\s+(\w+)', stripped)
                    if func_name_match:
                        current_func_name = func_name_match.group(1)
                    else:
                        current_func_name = "fallback"

                    return_type = IRType.void_type()
                    returns_match = re.search(r'returns\s*\(([^)]+)\)', stripped)
                    if returns_match:
                        return_type = self._parse_type(returns_match.group(1).strip())

                    is_payable = 'payable' in stripped
                    visibility = 'public'
                    if 'private' in stripped:
                        visibility = 'private'
                    elif 'internal' in stripped:
                        visibility = 'internal'
                    elif 'external' in stripped:
                        visibility = 'external'

                    params_str = re.search(r'function\s+\w*\s*\(([^)]*)\)', stripped)
                    params = []
                    if params_str:
                        params = self._parse_params(params_str.group(1))

                    self.builder.create_function(
                        name=current_func_name,
                        return_type=return_type,
                        params=params,
                        visibility=visibility,
                        is_payable=is_payable,
                        source_loc=self._make_loc(line_idx + 1),
                    )
                    self._var_map = {}
                    for p in params:
                        self._var_map[p.name] = p

                    in_function = True
                    current_func_body = []
                    func_brace_start = brace_depth

            if in_function:
                brace_depth += stripped.count('{')
                brace_depth -= stripped.count('}')

                if brace_depth == func_brace_start and stripped.startswith('}'):
                    self._build_function_body('\n'.join(current_func_body))
                    in_function = False
                    current_func_body = []
                else:
                    if not stripped.startswith('function ') and not stripped.startswith('{'):
                        current_func_body.append(line)

    def _parse_type(self, type_str: str) -> IRType:
        type_str = type_str.strip()
        if type_str.startswith('uint'):
            bits = 256
            if len(type_str) > 4:
                bits = int(type_str[4:])
            return IRType.int_type(bits, signed=False)
        elif type_str.startswith('int'):
            bits = 256
            if len(type_str) > 3:
                bits = int(type_str[3:])
            return IRType.int_type(bits, signed=True)
        elif type_str == 'bool':
            return IRType.bool_type()
        elif type_str == 'address':
            return IRType.address_type()
        elif type_str.startswith('bytes'):
            return IRType("bytes", 256)
        else:
            return IRType.int_type()

    def _parse_params(self, params_str: str) -> List[IRVariable]:
        params = []
        if not params_str.strip():
            return params
        param_parts = [p.strip() for p in params_str.split(',')]
        for i, part in enumerate(param_parts):
            parts = part.split()
            if len(parts) >= 2:
                type_str = parts[-2]
                name = parts[-1]
            elif len(parts) == 1:
                type_str = parts[0]
                name = f"param_{i}"
            else:
                type_str = "uint256"
                name = f"param_{i}"
            var_type = self._parse_type(type_str)
            params.append(IRVariable(name=name, type=var_type, version=0))
        return params

    def _build_function_body(self, body_str: str):
        if not self.builder.current_function:
            return

        entry_bb = self.builder.create_basic_block("entry")
        self.builder.set_insert_point(entry_bb)
        self._block_stack = [entry_bb]

        lines = [l.strip() for l in body_str.split('\n') if l.strip()]
        self._build_statements(lines)

        current_bb = self._block_stack[-1]
        if not current_bb.terminator:
            self.builder.set_insert_point(current_bb)
            void_type = IRType.void_type()
            if self.builder.current_function.return_type.kind != "void":
                ret_val = self.builder.create_constant(0, self.builder.current_function.return_type)
                self.builder.build_return(ret_val)
            else:
                self.builder.build_return()

    def _build_statements(self, lines: List[str]):
        i = 0
        while i < len(lines):
            line = lines[i]
            if not line or line == '{':
                i += 1
                continue

            if line.startswith('if '):
                i = self._build_if(lines, i)
            elif line.startswith('while '):
                i = self._build_while(lines, i)
            elif line.startswith('for '):
                i = self._build_for(lines, i)
            elif '=' in line and not line.startswith('return'):
                self._build_assignment(line)
                i += 1
            elif line.startswith('require('):
                self._build_require(line)
                i += 1
            elif line.startswith('assert('):
                self._build_assert(line)
                i += 1
            elif line.startswith('revert'):
                self._build_revert(line)
                i += 1
            elif line.startswith('return'):
                self._build_return(line)
                i += 1
            elif line.startswith('msg.sender') or 'msg.sender' in line:
                self._build_sender_access(line)
                i += 1
            elif line.startswith('//'):
                i += 1
            else:
                i += 1

    def _build_assignment(self, line: str):
        if '[' in line and ']' in line and '=' in line:
            self._build_store(line)
            return

        if line.startswith('uint') or line.startswith('int') or line.startswith('bool') or line.startswith('address'):
            parts = line.split(None, 1)
            type_str = parts[0]
            rest = parts[1] if len(parts) > 1 else ""
            var_type = self._parse_type(type_str)

            eq_pos = rest.find('=')
            if eq_pos != -1:
                var_name = rest[:eq_pos].strip()
                expr_str = rest[eq_pos + 1:].strip().rstrip(';')
            else:
                var_name = rest.strip().rstrip(';')
                expr_str = "0"

            alloca_var = self.builder.build_alloca(var_type, var_name)
            self._var_map[var_name] = alloca_var

            value = self._build_expression(expr_str)
            self.builder.build_store(value, alloca_var)
        else:
            eq_pos = line.find('=')
            if eq_pos != -1:
                var_name = line[:eq_pos].strip()
                expr_str = line[eq_pos + 1:].strip().rstrip(';')

                if var_name.startswith('balances['):
                    self._build_map_store('balances', var_name, expr_str)
                    return

                if var_name in self.builder.current_contract.storage_vars:
                    value = self._build_expression(expr_str)
                    key = self.builder.create_constant(hash(var_name) % (2**160))
                    self.builder.build_sstore(key, value)
                elif var_name in self._var_map:
                    value = self._build_expression(expr_str)
                    self.builder.build_store(value, self._var_map[var_name])
                else:
                    value = self._build_expression(expr_str)
                    alloca_var = self.builder.build_alloca(value.type, var_name)
                    self._var_map[var_name] = alloca_var
                    self.builder.build_store(value, alloca_var)

    def _build_expression(self, expr_str: str) -> IRValue:
        expr_str = expr_str.strip().rstrip(';')

        if expr_str.startswith('(') and expr_str.endswith(')'):
            return self._build_expression(expr_str[1:-1])

        if '+' in expr_str and '-' not in expr_str:
            parts = expr_str.split('+', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_add(lhs, rhs)
        if '-' in expr_str:
            parts = expr_str.split('-', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_sub(lhs, rhs)
        if '*' in expr_str:
            parts = expr_str.split('*', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_mul(lhs, rhs)
        if '/' in expr_str:
            parts = expr_str.split('/', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_div(lhs, rhs)

        if '>' in expr_str and '=' not in expr_str:
            parts = expr_str.split('>', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_cmp(Opcode.GT, lhs, rhs)
        if '<' in expr_str and '=' not in expr_str:
            parts = expr_str.split('<', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_cmp(Opcode.LT, lhs, rhs)
        if '>=' in expr_str:
            parts = expr_str.split('>=', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_cmp(Opcode.GE, lhs, rhs)
        if '<=' in expr_str:
            parts = expr_str.split('<=', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_cmp(Opcode.LE, lhs, rhs)
        if '==' in expr_str:
            parts = expr_str.split('==', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_cmp(Opcode.EQ, lhs, rhs)
        if '!=' in expr_str:
            parts = expr_str.split('!=', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_cmp(Opcode.NE, lhs, rhs)

        if expr_str.startswith('balances['):
            return self._build_map_load('balances', expr_str)

        if expr_str == 'msg.sender':
            return IRVariable(name="msg_sender", type=IRType.address_type(), version=0)

        if expr_str == 'msg.value':
            return IRVariable(name="msg_value", type=IRType.int_type(), version=0)

        if expr_str in self._var_map:
            return self.builder.build_load(self._var_map[expr_str])

        if expr_str in self.builder.current_contract.storage_vars:
            key = self.builder.create_constant(hash(expr_str) % (2**160))
            return self.builder.build_sload(key)

        try:
            val = int(expr_str)
            return self.builder.create_constant(val)
        except ValueError:
            pass

        if expr_str == 'true':
            return self.builder.create_constant(True)
        if expr_str == 'false':
            return self.builder.create_constant(False)

        if expr_str.startswith('address('):
            inner = expr_str[8:-1]
            return self._build_expression(inner)

        return IRVariable(name=expr_str, type=IRType.int_type(), version=0)

    def _build_if(self, lines: List[str], start_idx: int) -> int:
        cond_match = re.match(r'if\s*\((.+)\)', lines[start_idx])
        if not cond_match:
            return start_idx + 1

        cond_str = cond_match.group(1)
        cond = self._build_expression(cond_str)

        then_bb = self.builder.create_basic_block("if_then")
        else_bb = self.builder.create_basic_block("if_else")
        merge_bb = self.builder.create_basic_block("if_merge")

        current_bb = self._block_stack[-1]
        self.builder.set_insert_point(current_bb)
        self.builder.build_cond_br(cond, then_bb, else_bb)

        self.builder.set_insert_point(then_bb)
        self._block_stack.append(then_bb)
        end_idx = self._find_block_end(lines, start_idx + 1)
        body_lines = lines[start_idx + 1:end_idx]
        self._build_statements(body_lines)
        self.builder.build_br(merge_bb)
        self._block_stack.pop()

        self.builder.set_insert_point(else_bb)
        self._block_stack.append(else_bb)
        if end_idx < len(lines) and lines[end_idx].startswith('else'):
            if lines[end_idx].startswith('else if'):
                end_idx = self._build_else_if(lines, end_idx, merge_bb)
            else:
                else_end = self._find_block_end(lines, end_idx + 1)
                else_body = lines[end_idx + 1:else_end]
                self._build_statements(else_body)
                end_idx = else_end
        self.builder.build_br(merge_bb)
        self._block_stack.pop()

        self._block_stack.append(merge_bb)
        self.builder.set_insert_point(merge_bb)

        return end_idx

    def _build_else_if(self, lines: List[str], start_idx: int, merge_bb: IRBasicBlock) -> int:
        cond_match = re.match(r'else\s+if\s*\((.+)\)', lines[start_idx])
        if not cond_match:
            return start_idx

        cond = self._build_expression(cond_match.group(1))

        then_bb = self.builder.create_basic_block("elseif_then")
        else_bb = self.builder.create_basic_block("elseif_else")

        current_bb = self._block_stack[-1]
        self.builder.set_insert_point(current_bb)
        self.builder.build_cond_br(cond, then_bb, else_bb)

        self.builder.set_insert_point(then_bb)
        self._block_stack.append(then_bb)
        end_idx = self._find_block_end(lines, start_idx + 1)
        body_lines = lines[start_idx + 1:end_idx]
        self._build_statements(body_lines)
        self.builder.build_br(merge_bb)
        self._block_stack.pop()

        self.builder.set_insert_point(else_bb)
        self._block_stack.append(else_bb)
        end_idx2 = self._find_block_end(lines, end_idx)
        if end_idx < len(lines) and lines[end_idx].startswith('else'):
            if lines[end_idx].startswith('else if'):
                end_idx2 = self._build_else_if(lines, end_idx, merge_bb)
            else:
                else_end = self._find_block_end(lines, end_idx + 1)
                else_body = lines[end_idx + 1:else_end]
                self._build_statements(else_body)
                end_idx2 = else_end
        self.builder.build_br(merge_bb)
        self._block_stack.pop()

        return max(end_idx, end_idx2)

    def _build_while(self, lines: List[str], start_idx: int) -> int:
        cond_match = re.match(r'while\s*\((.+)\)', lines[start_idx])
        if not cond_match:
            return start_idx + 1

        cond_str = cond_match.group(1)

        header_bb = self.builder.create_basic_block("while_header")
        body_bb = self.builder.create_basic_block("while_body")
        exit_bb = self.builder.create_basic_block("while_exit")

        current_bb = self._block_stack[-1]
        self.builder.set_insert_point(current_bb)
        self.builder.build_br(header_bb)

        self.builder.set_insert_point(header_bb)
        cond = self._build_expression(cond_str)
        self.builder.build_cond_br(cond, body_bb, exit_bb)

        self.builder.set_insert_point(body_bb)
        self._block_stack.append(body_bb)
        end_idx = self._find_block_end(lines, start_idx + 1)
        body_lines = lines[start_idx + 1:end_idx]
        self._build_statements(body_lines)
        self.builder.build_br(header_bb)
        self._block_stack.pop()

        self._block_stack.append(exit_bb)
        self.builder.set_insert_point(exit_bb)

        return end_idx

    def _build_for(self, lines: List[str], start_idx: int) -> int:
        for_match = re.match(r'for\s*\(([^;]*);([^;]*);([^)]*)\)', lines[start_idx])
        if not for_match:
            return start_idx + 1

        init_str = for_match.group(1).strip()
        cond_str = for_match.group(2).strip()
        inc_str = for_match.group(3).strip()

        if init_str:
            self._build_assignment(init_str + ';')

        header_bb = self.builder.create_basic_block("for_header")
        body_bb = self.builder.create_basic_block("for_body")
        inc_bb = self.builder.create_basic_block("for_inc")
        exit_bb = self.builder.create_basic_block("for_exit")

        current_bb = self._block_stack[-1]
        self.builder.set_insert_point(current_bb)
        self.builder.build_br(header_bb)

        self.builder.set_insert_point(header_bb)
        cond = self._build_expression(cond_str)
        self.builder.build_cond_br(cond, body_bb, exit_bb)

        self.builder.set_insert_point(body_bb)
        self._block_stack.append(body_bb)
        end_idx = self._find_block_end(lines, start_idx + 1)
        body_lines = lines[start_idx + 1:end_idx]
        self._build_statements(body_lines)
        self.builder.build_br(inc_bb)
        self._block_stack.pop()

        self.builder.set_insert_point(inc_bb)
        if inc_str:
            self._build_assignment(inc_str + ';')
        self.builder.build_br(header_bb)

        self._block_stack.append(exit_bb)
        self.builder.set_insert_point(exit_bb)

        return end_idx

    def _find_block_end(self, lines: List[str], start_idx: int) -> int:
        depth = 0
        for i in range(start_idx, len(lines)):
            depth += lines[i].count('{')
            depth -= lines[i].count('}')
            if depth <= 0 and lines[i].strip() == '}':
                return i + 1
        return len(lines)

    def _build_require(self, line: str):
        match = re.match(r'require\((.+)\)', line)
        if match:
            cond = self._build_expression(match.group(1))
            self.builder.build_require(cond)

    def _build_assert(self, line: str):
        match = re.match(r'assert\((.+)\)', line)
        if match:
            cond = self._build_expression(match.group(1))
            self.builder.build_assert(cond)

    def _build_revert(self, line: str):
        self.builder.build_revert()

    def _build_return(self, line: str):
        if line.strip() == 'return' or line.strip() == 'return;':
            self.builder.build_return()
        else:
            match = re.match(r'return\s+(.+)\s*;?', line)
            if match:
                value = self._build_expression(match.group(1))
                self.builder.build_return(value)

    def _build_store(self, line: str):
        eq_pos = line.find('=')
        if eq_pos == -1:
            return

        ptr_str = line[:eq_pos].strip()
        val_str = line[eq_pos + 1:].strip().rstrip(';')

        value = self._build_expression(val_str)

        match = re.match(r'(\w+)\[(.+)\]', ptr_str)
        if match:
            arr_name = match.group(1)
            idx_str = match.group(2)
            idx = self._build_expression(idx_str)
            if arr_name in self.builder.current_contract.storage_vars:
                key_hash = self.builder.create_constant(hash(arr_name) % (2**160))
                combined = self.builder.build_add(key_hash, idx)
                self.builder.build_sstore(combined, value)
            elif arr_name in self._var_map:
                arr_ptr = self._var_map[arr_name]
                gep = IRVariable(name=f"{arr_name}_gep", type=arr_ptr.type, version=0)
                self.builder.build_store(value, gep)

    def _build_map_load(self, map_name: str, expr_str: str) -> IRValue:
        match = re.match(r'(\w+)\[(.+)\]', expr_str)
        if match:
            idx_str = match.group(2)
            idx = self._build_expression(idx_str)
            key_hash = self.builder.create_constant(hash(map_name) % (2**160))
            combined = self.builder.build_add(key_hash, idx)
            return self.builder.build_sload(combined)
        return self.builder.create_constant(0)

    def _build_map_store(self, map_name: str, ptr_str: str, val_str: str):
        match = re.match(r'(\w+)\[(.+)\]', ptr_str)
        if match:
            idx_str = match.group(2)
            idx = self._build_expression(idx_str)
            value = self._build_expression(val_str)
            key_hash = self.builder.create_constant(hash(map_name) % (2**160))
            combined = self.builder.build_add(key_hash, idx)
            self.builder.build_sstore(combined, value)

    def _build_sender_access(self, line: str):
        pass
