from .base import BaseDetector, Severity
from ..ir.instructions import (
    IRFunction, IRInstruction, IRBasicBlock, Opcode, IRType,
    IRVariable, IRValue, IRConstant,
)
from ..analysis.cfg import CFGBuilder
from typing import Set, Dict, List, Tuple, Optional
from dataclasses import dataclass


@dataclass
class CallSiteInfo:
    instruction: IRInstruction
    block_name: str
    position: int
    is_external: bool = False
    is_eth_transfer: bool = False


@dataclass
class StateWriteInfo:
    instruction: IRInstruction
    variable_name: str
    block_name: str
    position: int


class ReentrancyDetector(BaseDetector):
    def __init__(self):
        super().__init__()
        self.cfg_builder = CFGBuilder()
        self._reentrancy_guard_modifiers = {
            "nonReentrant", "nonReentrant_", "noReentrant", "reentrancyGuard",
            "lock", "reentrant", "guard",
        }

    def _analyze_function(self, func: IRFunction):
        if func.visibility not in ["public", "external"]:
            return

        if func.payable is False and not func.state_mutability:
            has_value = False
            for bb in func.basic_blocks:
                for instr in bb.instructions:
                    if instr.opcode == Opcode.CALL and instr.metadata.get("has_value"):
                        has_value = True
                        break
            if not has_value:
                pass

        if self._has_reentrancy_guard(func):
            return

        call_sites, state_writes = self._collect_call_and_write_sites(func)

        if not call_sites or not state_writes:
            return

        dangerous_paths = self._find_dangerous_paths(
            func, call_sites, state_writes
        )

        if dangerous_paths:
            for call_site, write_info in dangerous_paths[:5]:
                src_loc = None
                if call_site.instruction.source_loc:
                    from .base import SourceLocation as SL
                    src_loc = SL(
                        file=call_site.instruction.source_loc.file,
                        line=call_site.instruction.source_loc.line,
                        column=call_site.instruction.source_loc.column,
                    )

                confidence = self._calculate_confidence(
                    func, call_site, write_info, state_writes
                )

                self._add_finding(
                    name="重入攻击风险",
                    vuln_type="reentrancy",
                    severity=Severity.HIGH if confidence > 0.6 else Severity.MEDIUM,
                    description=f"函数 '{func.name}' 在进行外部调用后修改了状态变量 '{write_info.variable_name}'，可能存在重入攻击风险。攻击者可以通过外部调用重入此函数，在状态更新前多次提取资金。",
                    source_loc=src_loc,
                    trigger_condition=f"外部调用目标地址为恶意合约，且在调用返回前重入本函数。状态变量 '{write_info.variable_name}' 在外部调用之后才被更新。",
                    recommendations=[
                        "遵循 Checks-Effects-Interactions 模式：先检查条件，再更新状态，最后进行外部调用",
                        "使用 OpenZeppelin 的 ReentrancyGuard 修饰器",
                        "使用 pull payment 模式代替直接转账",
                        "将状态更新移到外部调用之前",
                    ],
                    confidence=confidence,
                    cwe=["CWE-841", "CWE-642"],
                )
        else:
            cei_compliant = self._check_cei_pattern(func, call_sites, state_writes)
            if cei_compliant and call_sites:
                pass

    def _has_reentrancy_guard(self, func: IRFunction) -> bool:
        if hasattr(func, 'modifiers') and func.modifiers:
            for mod in func.modifiers:
                mod_name = mod if isinstance(mod, str) else getattr(mod, 'name', str(mod))
                for guard_name in self._reentrancy_guard_modifiers:
                    if guard_name.lower() in mod_name.lower():
                        return True

        for bb in func.basic_blocks:
            for instr in bb.instructions:
                if instr.opcode == Opcode.CALL:
                    callee = str(instr.metadata.get("callee", ""))
                    for guard_name in self._reentrancy_guard_modifiers:
                        if guard_name.lower() in callee.lower():
                            pass

        return False

    def _collect_call_and_write_sites(
        self, func: IRFunction
    ) -> Tuple[List[CallSiteInfo], List[StateWriteInfo]]:
        call_sites = []
        state_writes = []

        for bb in func.basic_blocks:
            for idx, instr in enumerate(bb.instructions):
                if instr.opcode == Opcode.CALL:
                    is_external = self._is_external_call(instr)
                    is_eth = self._is_eth_transfer(instr)
                    if is_external or is_eth:
                        call_sites.append(CallSiteInfo(
                            instruction=instr,
                            block_name=bb.name,
                            position=idx,
                            is_external=is_external,
                            is_eth_transfer=is_eth,
                        ))

                if instr.opcode in {Opcode.STORE, Opcode.SET_VAR}:
                    var_name = self._get_storage_var_name(instr)
                    if var_name:
                        state_writes.append(StateWriteInfo(
                            instruction=instr,
                            variable_name=var_name,
                            block_name=bb.name,
                            position=idx,
                        ))

        return call_sites, state_writes

    def _is_external_call(self, instr: IRInstruction) -> bool:
        if instr.metadata.get("is_external"):
            return True

        callee = instr.metadata.get("callee", "")
        if isinstance(callee, str):
            if "external" in callee.lower():
                return True
            if callee.startswith("0x"):
                return True

        if instr.metadata.get("call_type") in {"call", "delegatecall", "staticcall"}:
            return True

        return False

    def _is_eth_transfer(self, instr: IRInstruction) -> bool:
        if instr.metadata.get("has_value", False):
            return True

        if instr.metadata.get("value") and str(instr.metadata.get("value")) != "0":
            return True

        callee = str(instr.metadata.get("callee", ""))
        if any(t in callee.lower() for t in ["transfer", "send", ".call{value", "call{value"]):
            return True

        return False

    def _get_storage_var_name(self, instr: IRInstruction) -> Optional[str]:
        if instr.opcode == Opcode.STORE and instr.operands:
            target = instr.operands[0]
            if isinstance(target, IRVariable):
                if target.is_storage or "storage" in target.name.lower():
                    return target.name
                return target.name

        if instr.opcode == Opcode.SET_VAR and instr.operands:
            target = instr.operands[0]
            if isinstance(target, IRVariable):
                if target.is_storage or hasattr(target, 'is_state') and target.is_state:
                    return target.name

        if instr.metadata.get("is_storage"):
            return instr.metadata.get("var_name", "storage_var")

        return None

    def _find_dangerous_paths(
        self,
        func: IRFunction,
        call_sites: List[CallSiteInfo],
        state_writes: List[StateWriteInfo],
    ) -> List[Tuple[CallSiteInfo, StateWriteInfo]]:
        dangerous = []
        cfg = self.cfg_builder.build(func)

        block_writes: Dict[str, List[StateWriteInfo]] = {}
        for write in state_writes:
            if write.block_name not in block_writes:
                block_writes[write.block_name] = []
            block_writes[write.block_name].append(write)

        block_calls: Dict[str, List[CallSiteInfo]] = {}
        for call in call_sites:
            if call.block_name not in block_calls:
                block_calls[call.block_name] = []
            block_calls[call.block_name].append(call)

        for call in call_sites:
            call_block = cfg.get_basic_block(call.block_name)
            if not call_block:
                continue

            for write in state_writes:
                write_block = cfg.get_basic_block(write.block_name)
                if not write_block:
                    continue

                if call.block_name == write.block_name:
                    if write.position > call.position:
                        dangerous.append((call, write))
                else:
                    if self._is_reachable_after(
                        call.block_name, write.block_name, cfg
                    ):
                        dangerous.append((call, write))

        return self._deduplicate_dangerous(dangerous)

    def _is_reachable_after(
        self, start_block: str, target_block: str, cfg
    ) -> bool:
        visited = set()
        queue = [start_block]
        visited.add(start_block)

        while queue:
            current = queue.pop(0)

            if current == target_block and current != start_block:
                return True

            block = cfg.get_basic_block(current)
            if not block:
                continue

            for successor_name in cfg.successors(current):
                if successor_name not in visited:
                    visited.add(successor_name)
                    queue.append(successor_name)

        return False

    def _write_depends_on_call(
        self, write: StateWriteInfo, call: CallSiteInfo, func: IRFunction
    ) -> bool:
        call_result_vars = set()
        if call.instruction.result:
            call_result_vars.add(str(call.instruction.result))

        write_operands = set()
        for op in write.instruction.operands:
            if isinstance(op, IRVariable):
                write_operands.add(op.name)

        return bool(call_result_vars & write_operands)

    def _deduplicate_dangerous(
        self, dangerous: List[Tuple[CallSiteInfo, StateWriteInfo]]
    ) -> List[Tuple[CallSiteInfo, StateWriteInfo]]:
        seen = set()
        result = []
        for call, write in dangerous:
            key = (call.block_name, call.position, write.variable_name)
            if key not in seen:
                seen.add(key)
                result.append((call, write))
        return result

    def _calculate_confidence(
        self,
        func: IRFunction,
        call_site: CallSiteInfo,
        write_info: StateWriteInfo,
        all_writes: List[StateWriteInfo],
    ) -> float:
        confidence = 0.5

        if call_site.is_eth_transfer:
            confidence += 0.2

        if call_site.is_external:
            confidence += 0.1

        if self._is_balance_related(write_info.variable_name):
            confidence += 0.15

        if func.payable:
            confidence += 0.1

        if self._has_cei_violation(func, call_site, write_info):
            confidence += 0.1

        writes_before_call = sum(
            1 for w in all_writes
            if w.block_name == call_site.block_name and w.position < call_site.position
        )
        if writes_before_call > 0:
            confidence -= 0.15

        return max(0.2, min(0.95, confidence))

    def _is_balance_related(self, var_name: str) -> bool:
        name_lower = var_name.lower()
        keywords = ["balance", "bal", "amount", "value", "fund", "deposit", "withdraw"]
        return any(kw in name_lower for kw in keywords)

    def _has_cei_violation(
        self, func: IRFunction, call_site: CallSiteInfo, write_info: StateWriteInfo
    ) -> bool:
        if call_site.block_name == write_info.block_name:
            return write_info.position > call_site.position
        return True

    def _check_cei_pattern(
        self,
        func: IRFunction,
        call_sites: List[CallSiteInfo],
        state_writes: List[StateWriteInfo],
    ) -> bool:
        if not call_sites or not state_writes:
            return False

        cfg = self.cfg_builder.build(func)

        for call in call_sites:
            earliest_write_after_call = False

            for write in state_writes:
                if write.block_name == call.block_name:
                    if write.position > call.position:
                        earliest_write_after_call = True
                        break
                else:
                    if self._is_reachable_after(call.block_name, write.block_name, cfg):
                        earliest_write_after_call = True
                        break

            if earliest_write_after_call:
                return False

        return True
