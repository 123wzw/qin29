from .base import BaseDetector, Severity, SourceLocation
from ..ir.instructions import (
    IRFunction, IRInstruction, Opcode, IRBasicBlock,
    IRVariable, IRValue, IRConstant,
)
from ..symbolic import SymbolicExecutor
from typing import Set, Dict, List


class AccessControlDetector(BaseDetector):
    def __init__(self):
        super().__init__()
        self.executor = SymbolicExecutor(max_depth=32, max_states=100)

    def _analyze_contract(self, contract):
        sensitive_funcs = []
        for func in contract.functions.values():
            if self._is_sensitive_function(func):
                sensitive_funcs.append(func)

        for func in sensitive_funcs:
            self._analyze_access_control(func)

    def _is_sensitive_function(self, func: IRFunction) -> bool:
        name = func.name.lower()
        sensitive_keywords = [
            "withdraw", "transfer", "send", "mint", "burn",
            "setowner", "chown", "pause", "unpause",
            "upgrade", "set", "add", "remove", "update",
            "delete", "grant", "revoke",
        ]
        for keyword in sensitive_keywords:
            if keyword in name:
                return True

        if func.is_payable:
            return True

        for bb in func.basic_blocks:
            for instr in bb.instructions:
                if instr.opcode in {Opcode.SSTORE, Opcode.CALL_EXTERNAL, Opcode.SEND}:
                    return True

        return False

    def _analyze_access_control(self, func: IRFunction):
        has_access_check = self._has_access_control_check(func)

        if not has_access_check and func.visibility in ["public", "external"]:
            src_loc = None
            if func.source_loc:
                src_loc = SourceLocation(
                    file=func.source_loc.file,
                    line=func.source_loc.line,
                    column=func.source_loc.column,
                )

            self._add_finding(
                name="访问控制缺失 (Missing Access Control)",
                vuln_type="access_control",
                severity=Severity.HIGH,
                description=f"函数 {func.name} 是公开的敏感函数，但未检测到任何访问控制检查。任何人都可以调用此函数，可能导致未授权的操作，如资金提取、权限提升等。",
                source_loc=src_loc,
                trigger_condition="任何地址调用该函数时都能执行敏感操作，无需权限验证",
                recommendations=[
                    "添加 onlyOwner 或类似的角色检查修饰器",
                    "使用 OpenZeppelin 的 Ownable 或 AccessControl 合约",
                    "实现基于角色的访问控制（RBAC）",
                    "对敏感函数添加 msg.sender 校验",
                    "使用 multi-sig 机制进行关键操作",
                ],
                confidence=0.7,
                cwe=["CWE-284", "CWE-306"],
            )
        else:
            self._analyze_access_control_logic(func)

    def _has_access_control_check(self, func: IRFunction) -> bool:
        for bb in func.basic_blocks:
            for instr in bb.instructions:
                if instr.opcode == Opcode.REQUIRE:
                    if self._is_access_control_require(instr):
                        return True
                if instr.opcode == Opcode.COND_BR:
                    if self._is_access_control_branch(instr):
                        return True
        return False

    def _is_access_control_require(self, instr: IRInstruction) -> bool:
        if not instr.operands:
            return False

        for op in instr.operands:
            op_str = str(op).lower()
            if "owner" in op_str or "admin" in op_str or "role" in op_str:
                return True
            if "msg_sender" in op_str or "sender" in op_str:
                return True
            if "auth" in op_str or "access" in op_str:
                return True

        return False

    def _is_access_control_branch(self, instr: IRInstruction) -> bool:
        for op in instr.operands:
            op_str = str(op).lower()
            if "owner" in op_str or "admin" in op_str or "role" in op_str:
                return True
            if "msg_sender" in op_str:
                return True
        return False

    def _analyze_access_control_logic(self, func: IRFunction):
        bypassable = self._check_access_control_bypass(func)
        if bypassable:
            src_loc = None
            if func.source_loc:
                src_loc = SourceLocation(
                    file=func.source_loc.file,
                    line=func.source_loc.line,
                    column=func.source_loc.column,
                )

            self._add_finding(
                name="访问控制可能被绕过",
                vuln_type="access_control_bypass",
                severity=Severity.HIGH,
                description=f"函数 {func.name} 的访问控制检查可能存在逻辑缺陷，可能被攻击者绕过。",
                source_loc=src_loc,
                trigger_condition="通过构造特定输入或利用逻辑缺陷绕过权限检查",
                recommendations=[
                    "审查访问控制逻辑的完整性",
                    "使用形式化验证证明访问控制的正确性",
                    "添加多重检查机制",
                    "使用审计过的访问控制库（如 OpenZeppelin）",
                ],
                confidence=0.5,
                cwe=["CWE-287", "CWE-285"],
            )

    def _check_access_control_bypass(self, func: IRFunction) -> bool:
        has_owner_check = False
        has_msg_sender_use = False

        for bb in func.basic_blocks:
            for instr in bb.instructions:
                for op in instr.operands:
                    op_str = str(op).lower()
                    if "owner" in op_str:
                        has_owner_check = True
                    if "msg_sender" in op_str:
                        has_msg_sender_use = True

        return has_owner_check and not has_msg_sender_use

    def _detect_tx_origin(self, func: IRFunction):
        for bb in func.basic_blocks:
            for instr in bb.instructions:
                for op in instr.operands:
                    if "tx.origin" in str(op).lower() or "tx_origin" in str(op).lower():
                        src_loc = None
                        if instr.source_loc:
                            src_loc = SourceLocation(
                                file=instr.source_loc.file,
                                line=instr.source_loc.line,
                                column=instr.source_loc.column,
                            )

                        self._add_finding(
                            name="使用 tx.origin 进行身份验证",
                            vuln_type="tx_origin_auth",
                            severity=Severity.MEDIUM,
                            description="使用 tx.origin 进行身份验证是不安全的。攻击者可以通过钓鱼攻击让受害者调用恶意合约，然后恶意合约调用目标合约，此时 tx.origin 仍然是受害者地址，从而绕过访问控制。",
                            source_loc=src_loc,
                            trigger_condition="攻击者通过恶意合约中转调用，利用 tx.origin 冒充受害者身份",
                            recommendations=[
                                "使用 msg.sender 替代 tx.origin 进行身份验证",
                                "tx.origin 仅应用于合法性检查而非授权检查",
                                "了解 tx.origin 和 msg.sender 的区别",
                            ],
                            confidence=0.9,
                            cwe=["CWE-477", "CWE-287"],
                        )
                        return

    def _detect_unprotected_selfdestruct(self, func: IRFunction):
        pass
