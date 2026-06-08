import re
from typing import Optional, Dict, List, Any, Tuple
from .instructions import (
    IRModule, IRContract, IRFunction, IRBasicBlock,
    IRVariable, IRValue, IRConstant, IRType,
    SourceLocation, Opcode,
)
from .builder import IRBuilder


class VyperParser:
    def __init__(self):
        self.builder = IRBuilder()
        self._current_source = ""
        self._lines: List[str] = []
        self._var_map: Dict[str, IRVariable] = {}
        self._storage_map: Dict[str, IRValue] = {}
        self._block_stack: List[IRBasicBlock] = []
        self._indent_stack: List[int] = [0]

    def parse_source(self, source_code: str, contract_name: Optional[str] = None) -> IRModule:
        self._current_source = source_code
        self._lines = source_code.split('\n')

        self.builder.create_module("vyper_module")
        self.builder.create_contract(contract_name or "VyperContract")

        self._parse_vyper()

        return self.builder.current_module

    def _get_indent_level(self, line: str) -> int:
        return len(line) - len(line.lstrip())

    def _line_idx_to_loc(self, line_idx: int, col: int = 0) -> SourceLocation:
        return SourceLocation(file="contract.vy", line=line_idx + 1, column=col)

    def _parse_vyper(self):
        i = 0
        storage_vars: Dict[str, IRType] = {}
        functions_info: List[Dict] = []

        while i < len(self._lines):
            line = self._lines[i].strip()

            if not line or line.startswith('#'):
                i += 1
                continue

            if line.startswith('@'):
                decorators = []
                while i < len(self._lines) and self._lines[i].strip().startswith('@'):
                    decorators.append(self._lines[i].strip())
                    i += 1

                if i < len(self._lines):
                    func_info = self._parse_function_decl(i, decorators)
                    if func_info:
                        functions_info.append(func_info)
                        i = func_info['end_idx']
                        continue

            if ': HashMap[' in line or ': public(' in line or ': uint' in line or ': int' in line or ': address' in line or ': bool' in line or ': bytes' in line:
                storage_var = self._parse_storage_decl(i)
                if storage_var:
                    storage_vars[storage_var['name']] = storage_var['type']
                i += 1
                continue

            if line.startswith('def '):
                func_info = self._parse_function_decl(i, [])
                if func_info:
                    functions_info.append(func_info)
                    i = func_info['end_idx']
                    continue

            i += 1

        for name, var_type in storage_vars.items():
            storage_var = IRVariable(name=name, type=var_type, version=0)
            self.builder.current_contract.storage_vars[name] = storage_var

        for func_info in functions_info:
            self._build_function(func_info)

    def _parse_storage_decl(self, line_idx: int) -> Optional[Dict]:
        line = self._lines[line_idx].strip()

        if ': ' not in line:
            return None

        name_part, type_part = line.split(': ', 1)
        var_name = name_part.strip()
        type_str = type_part.strip().rstrip(':').strip()

        if 'public(' in type_str:
            type_match = re.search(r'public\((.+)\)', type_str)
            if type_match:
                type_str = type_match.group(1).strip()

        var_type = self._parse_type(type_str)

        if var_name.startswith('self.'):
            var_name = var_name[5:]

        return {'name': var_name, 'type': var_type}

    def _parse_type(self, type_str: str) -> IRType:
        type_str = type_str.strip()

        if type_str.startswith('uint'):
            bits = 256
            if len(type_str) > 4:
                match = re.match(r'uint(\d+)', type_str)
                if match:
                    bits = int(match.group(1))
            return IRType.int_type(bits, signed=False)

        elif type_str.startswith('int'):
            bits = 256
            match = re.match(r'int(\d+)', type_str)
            if match:
                bits = int(match.group(1))
            return IRType.int_type(bits, signed=True)

        elif type_str.startswith('HashMap'):
            return IRType.int_type(256, signed=False)

        elif type_str == 'bool':
            return IRType.bool_type()

        elif type_str == 'address':
            return IRType.address_type()

        elif type_str.startswith('bytes'):
            return IRType("bytes", 256)

        elif type_str == 'void':
            return IRType.void_type()

        else:
            return IRType.int_type()

    def _parse_function_decl(self, start_idx: int, decorators: List[str]) -> Optional[Dict]:
        line = self._lines[start_idx].strip()

        if not line.startswith('def '):
            return None

        func_match = re.match(r'def\s+(\w+)\s*\(([^)]*)\)\s*(-\>\s*[\w\[\]]+)?\s*:', line)
        if not func_match:
            return None

        func_name = func_match.group(1)
        params_str = func_match.group(2)
        return_type_str = func_match.group(3)

        params = self._parse_params(params_str)

        if return_type_str:
            return_type_str = return_type_str.replace('->', '').strip()
            return_type = self._parse_type(return_type_str)
        else:
            return_type = IRType.void_type()

        is_payable = any('@payable' in d for d in decorators)
        is_external = any('@external' in d for d in decorators)
        is_view = any('@view' in d for d in decorators)

        visibility = 'external' if is_external else 'internal'

        body_start = start_idx + 1
        base_indent = self._get_indent_level(self._lines[body_start]) if body_start < len(self._lines) else 4

        body_lines = []
        body_end = body_start
        for j in range(body_start, len(self._lines)):
            line = self._lines[j]
            stripped = line.strip()

            if not stripped or stripped.startswith('#'):
                body_lines.append(line)
                body_end = j + 1
                continue

            indent = self._get_indent_level(line)
            if indent >= base_indent:
                body_lines.append(line)
                body_end = j + 1
            else:
                break

        return {
            'name': func_name,
            'params': params,
            'return_type': return_type,
            'visibility': visibility,
            'is_payable': is_payable,
            'is_view': is_view,
            'decorators': decorators,
            'body_lines': body_lines,
            'base_indent': base_indent,
            'start_idx': start_idx,
            'end_idx': body_end,
        }

    def _parse_params(self, params_str: str) -> List[IRVariable]:
        params = []
        if not params_str.strip():
            return params

        param_parts = [p.strip() for p in params_str.split(',')]
        for i, part in enumerate(param_parts):
            if ': ' in part:
                name, type_str = part.split(': ', 1)
                var_type = self._parse_type(type_str.strip())
            elif ':' in part:
                name, type_str = part.split(':', 1)
                var_type = self._parse_type(type_str.strip())
            else:
                name = part
                var_type = IRType.int_type()

            params.append(IRVariable(name=name.strip(), type=var_type, version=0))

        return params

    def _build_function(self, func_info: Dict):
        self.builder.create_function(
            name=func_info['name'],
            return_type=func_info['return_type'],
            params=func_info['params'],
            visibility=func_info['visibility'],
            is_payable=func_info['is_payable'],
            source_loc=self._line_idx_to_loc(func_info['start_idx']),
        )

        self._var_map = {}
        for p in func_info['params']:
            self._var_map[p.name] = p

        entry_bb = self.builder.create_basic_block("entry")
        self.builder.set_insert_point(entry_bb)
        self._block_stack = [entry_bb]
        self._indent_stack = [func_info['base_indent']]

        body_lines = func_info['body_lines']
        self._build_indented_block(body_lines, 0, func_info['base_indent'])

        current_bb = self._block_stack[-1]
        if not current_bb.terminator:
            self.builder.set_insert_point(current_bb)
            if func_info['return_type'].kind != "void":
                ret_val = self.builder.create_constant(0, func_info['return_type'])
                self.builder.build_return(ret_val)
            else:
                self.builder.build_return()

    def _build_indented_block(self, lines: List[str], start_idx: int, base_indent: int) -> int:
        i = start_idx
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()

            if not stripped or stripped.startswith('#'):
                i += 1
                continue

            indent = self._get_indent_level(line)
            if indent < base_indent:
                break

            if indent > base_indent:
                i += 1
                continue

            current_bb = self._block_stack[-1]
            if current_bb.terminator:
                break

            self.builder.set_insert_point(current_bb)

            if stripped.startswith('if '):
                i = self._build_if(lines, i, base_indent)
            elif stripped.startswith('for '):
                i = self._build_for(lines, i, base_indent)
            elif stripped.startswith('while '):
                i = self._build_while(lines, i, base_indent)
            elif stripped.startswith('assert '):
                self._build_assert(stripped)
                i += 1
            elif stripped.startswith('return'):
                self._build_return(stripped)
                i += 1
            elif '=' in stripped and not stripped.startswith('return'):
                self._build_assignment(stripped)
                i += 1
            elif 'msg.sender' in stripped or 'msg.value' in stripped:
                i += 1
            else:
                i += 1

        return i

    def _build_assignment(self, line: str):
        eq_pos = line.find('=')
        if eq_pos == -1:
            return

        lhs = line[:eq_pos].strip()
        rhs = line[eq_pos + 1:].strip().rstrip(':')

        if lhs.startswith('self.'):
            var_name = lhs[5:]
            value = self._build_expression(rhs)

            if '[' in var_name and ']' in var_name:
                arr_match = re.match(r'(\w+)\[(.+)\]', var_name)
                if arr_match:
                    arr_name = arr_match.group(1)
                    idx_str = arr_match.group(2)
                    idx = self._build_expression(idx_str)
                    key_hash = self.builder.create_constant(hash(arr_name) % (2**160))
                    combined = self.builder.build_add(key_hash, idx)
                    self.builder.build_sstore(combined, value)
            else:
                key = self.builder.create_constant(hash(var_name) % (2**160))
                self.builder.build_sstore(key, value)
        else:
            value = self._build_expression(rhs)

            if lhs.startswith('uint') or lhs.startswith('int') or lhs.startswith('bool') or lhs.startswith('address'):
                parts = lhs.split(None, 1)
                type_str = parts[0]
                var_name = parts[1] if len(parts) > 1 else lhs
                var_type = self._parse_type(type_str)

                alloca_var = self.builder.build_alloca(var_type, var_name)
                self._var_map[var_name] = alloca_var
                self.builder.build_store(value, alloca_var)
            elif lhs in self._var_map:
                self.builder.build_store(value, self._var_map[lhs])
            else:
                alloca_var = self.builder.build_alloca(value.type, lhs)
                self._var_map[lhs] = alloca_var
                self.builder.build_store(value, alloca_var)

    def _build_expression(self, expr_str: str) -> IRValue:
        expr_str = expr_str.strip().rstrip(';').strip()

        if expr_str.startswith('(') and expr_str.endswith(')'):
            return self._build_expression(expr_str[1:-1])

        if '+' in expr_str and '-' not in expr_str:
            parts = expr_str.split('+', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_add(lhs, rhs)
        if '-' in expr_str and not expr_str.startswith('-'):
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
        if '>' in expr_str:
            parts = expr_str.split('>', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_cmp(Opcode.GT, lhs, rhs)
        if '<' in expr_str:
            parts = expr_str.split('<', 1)
            lhs = self._build_expression(parts[0])
            rhs = self._build_expression(parts[1])
            return self.builder.build_cmp(Opcode.LT, lhs, rhs)

        if expr_str.startswith('self.'):
            var_name = expr_str[5:]
            if '[' in var_name and ']' in var_name:
                arr_match = re.match(r'(\w+)\[(.+)\]', var_name)
                if arr_match:
                    arr_name = arr_match.group(1)
                    idx_str = arr_match.group(2)
                    idx = self._build_expression(idx_str)
                    key_hash = self.builder.create_constant(hash(arr_name) % (2**160))
                    combined = self.builder.build_add(key_hash, idx)
                    return self.builder.build_sload(combined)

            key = self.builder.create_constant(hash(var_name) % (2**160))
            return self.builder.build_sload(key)

        if expr_str == 'msg.sender':
            return IRVariable(name="msg_sender", type=IRType.address_type(), version=0)

        if expr_str == 'msg.value':
            return IRVariable(name="msg_value", type=IRType.int_type(), version=0)

        if expr_str in self._var_map:
            return self.builder.build_load(self._var_map[expr_str])

        try:
            val = int(expr_str)
            return self.builder.create_constant(val)
        except ValueError:
            pass

        if expr_str == 'True' or expr_str == 'true':
            return self.builder.create_constant(True)
        if expr_str == 'False' or expr_str == 'false':
            return self.builder.create_constant(False)

        if expr_str.startswith('uint256('):
            inner = expr_str[7:-1]
            return self._build_expression(inner)
        if expr_str.startswith('as_wei_value('):
            inner = expr_str[13:-1]
            parts = inner.split(',')
            return self._build_expression(parts[0])

        return IRVariable(name=expr_str, type=IRType.int_type(), version=0)

    def _find_block_end_indented(self, lines: List[str], start_idx: int, base_indent: int) -> int:
        i = start_idx
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()

            if not stripped or stripped.startswith('#'):
                i += 1
                continue

            indent = self._get_indent_level(line)
            if indent <= base_indent:
                break
            i += 1
        return i

    def _build_if(self, lines: List[str], start_idx: int, base_indent: int) -> int:
        stripped = lines[start_idx].strip()
        cond_match = re.match(r'if\s+(.+)\s*:', stripped)
        if not cond_match:
            return start_idx + 1

        cond_str = cond_match.group(1).strip()
        cond = self._build_expression(cond_str)

        then_bb = self.builder.create_basic_block("if_then")
        else_bb = self.builder.create_basic_block("if_else")
        merge_bb = self.builder.create_basic_block("if_merge")

        current_bb = self._block_stack[-1]
        self.builder.set_insert_point(current_bb)
        self.builder.build_cond_br(cond, then_bb, else_bb)

        body_start = start_idx + 1
        body_end = self._find_block_end_indented(lines, body_start, base_indent)

        self.builder.set_insert_point(then_bb)
        self._block_stack.append(then_bb)
        self._build_indented_block(lines, body_start, base_indent + 4)
        if not self._block_stack[-1].terminator:
            self.builder.set_insert_point(self._block_stack[-1])
            self.builder.build_br(merge_bb)
        self._block_stack.pop()

        self.builder.set_insert_point(else_bb)
        self._block_stack.append(else_bb)

        has_else = False
        if body_end < len(lines):
            else_stripped = lines[body_end].strip()
            if else_stripped.startswith('else') or else_stripped.startswith('elif '):
                has_else = True
                if else_stripped.startswith('elif '):
                    body_end = self._build_elif(lines, body_end, merge_bb, base_indent)
                else:
                    else_body_start = body_end + 1
                    else_body_end = self._find_block_end_indented(lines, else_body_start, base_indent)
                    self._build_indented_block(lines, else_body_start, base_indent + 4)
                    body_end = else_body_end

        if not self._block_stack[-1].terminator:
            self.builder.set_insert_point(self._block_stack[-1])
            self.builder.build_br(merge_bb)
        self._block_stack.pop()

        self._block_stack.append(merge_bb)
        self.builder.set_insert_point(merge_bb)

        return body_end

    def _build_elif(self, lines: List[str], start_idx: int, merge_bb: IRBasicBlock, base_indent: int) -> int:
        stripped = lines[start_idx].strip()
        cond_match = re.match(r'elif\s+(.+)\s*:', stripped)
        if not cond_match:
            return start_idx

        cond_str = cond_match.group(1).strip()
        cond = self._build_expression(cond_str)

        then_bb = self.builder.create_basic_block("elif_then")
        else_bb = self.builder.create_basic_block("elif_else")

        current_bb = self._block_stack[-1]
        self.builder.set_insert_point(current_bb)
        self.builder.build_cond_br(cond, then_bb, else_bb)

        body_start = start_idx + 1
        body_end = self._find_block_end_indented(lines, body_start, base_indent)

        self.builder.set_insert_point(then_bb)
        self._block_stack.append(then_bb)
        self._build_indented_block(lines, body_start, base_indent + 4)
        if not self._block_stack[-1].terminator:
            self.builder.set_insert_point(self._block_stack[-1])
            self.builder.build_br(merge_bb)
        self._block_stack.pop()

        self.builder.set_insert_point(else_bb)
        self._block_stack.append(else_bb)

        if body_end < len(lines):
            next_stripped = lines[body_end].strip()
            if next_stripped.startswith('elif '):
                body_end = self._build_elif(lines, body_end, merge_bb, base_indent)
            elif next_stripped.startswith('else'):
                else_body_start = body_end + 1
                else_body_end = self._find_block_end_indented(lines, else_body_start, base_indent)
                self._build_indented_block(lines, else_body_start, base_indent + 4)
                body_end = else_body_end

        if not self._block_stack[-1].terminator:
            self.builder.set_insert_point(self._block_stack[-1])
            self.builder.build_br(merge_bb)
        self._block_stack.pop()

        return body_end

    def _build_for(self, lines: List[str], start_idx: int, base_indent: int) -> int:
        stripped = lines[start_idx].strip()
        for_match = re.match(r'for\s+(\w+)\s+in\s+range\(([^)]+)\)\s*:', stripped)
        if not for_match:
            return start_idx + 1

        var_name = for_match.group(1)
        range_str = for_match.group(2).strip()

        if ',' in range_str:
            parts = range_str.split(',')
            start_val = parts[0].strip()
            end_val = parts[1].strip()
        else:
            start_val = "0"
            end_val = range_str

        var_type = IRType.int_type(256, signed=False)
        alloca_var = self.builder.build_alloca(var_type, var_name)
        self._var_map[var_name] = alloca_var

        start_expr = self._build_expression(start_val)
        self.builder.build_store(start_expr, alloca_var)

        header_bb = self.builder.create_basic_block("for_header")
        body_bb = self.builder.create_basic_block("for_body")
        exit_bb = self.builder.create_basic_block("for_exit")

        current_bb = self._block_stack[-1]
        self.builder.set_insert_point(current_bb)
        self.builder.build_br(header_bb)

        self.builder.set_insert_point(header_bb)
        loop_var = self.builder.build_load(alloca_var)
        end_expr = self._build_expression(end_val)
        cond = self.builder.build_cmp(Opcode.LT, loop_var, end_expr)
        self.builder.build_cond_br(cond, body_bb, exit_bb)

        body_start = start_idx + 1
        body_end = self._find_block_end_indented(lines, body_start, base_indent)

        self.builder.set_insert_point(body_bb)
        self._block_stack.append(body_bb)
        self._build_indented_block(lines, body_start, base_indent + 4)

        if not self._block_stack[-1].terminator:
            inc_var = self.builder.build_load(alloca_var)
            one = self.builder.create_constant(1)
            new_val = self.builder.build_add(inc_var, one)
            self.builder.build_store(new_val, alloca_var)
            self.builder.build_br(header_bb)
        self._block_stack.pop()

        self._block_stack.append(exit_bb)
        self.builder.set_insert_point(exit_bb)

        return body_end

    def _build_while(self, lines: List[str], start_idx: int, base_indent: int) -> int:
        stripped = lines[start_idx].strip()
        while_match = re.match(r'while\s+(.+)\s*:', stripped)
        if not while_match:
            return start_idx + 1

        cond_str = while_match.group(1).strip()

        header_bb = self.builder.create_basic_block("while_header")
        body_bb = self.builder.create_basic_block("while_body")
        exit_bb = self.builder.create_basic_block("while_exit")

        current_bb = self._block_stack[-1]
        self.builder.set_insert_point(current_bb)
        self.builder.build_br(header_bb)

        self.builder.set_insert_point(header_bb)
        cond = self._build_expression(cond_str)
        self.builder.build_cond_br(cond, body_bb, exit_bb)

        body_start = start_idx + 1
        body_end = self._find_block_end_indented(lines, body_start, base_indent)

        self.builder.set_insert_point(body_bb)
        self._block_stack.append(body_bb)
        self._build_indented_block(lines, body_start, base_indent + 4)

        if not self._block_stack[-1].terminator:
            self.builder.set_insert_point(self._block_stack[-1])
            self.builder.build_br(header_bb)
        self._block_stack.pop()

        self._block_stack.append(exit_bb)
        self.builder.set_insert_point(exit_bb)

        return body_end

    def _build_assert(self, line: str):
        match = re.match(r'assert\s+(.+)', line)
        if match:
            cond_str = match.group(1).strip().rstrip(',')
            if ', ' in cond_str:
                cond_str = cond_str.split(',')[0].strip()
            cond = self._build_expression(cond_str)
            self.builder.build_assert(cond)

    def _build_return(self, line: str):
        stripped = line.strip()
        if stripped == 'return' or stripped == 'return ':
            self.builder.build_return()
        else:
            match = re.match(r'return\s+(.+)', stripped)
            if match:
                value = self._build_expression(match.group(1).strip())
                self.builder.build_return(value)
