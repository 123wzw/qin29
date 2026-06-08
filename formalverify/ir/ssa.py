from typing import Dict, List, Set, Tuple, Optional
from collections import defaultdict
from .instructions import (
    IRModule, IRContract, IRFunction, IRBasicBlock,
    IRInstruction, IRVariable, IRValue, IRConstant,
    Opcode, IRType
)


class SSABuilder:
    def __init__(self):
        self._current_version: Dict[str, int] = {}

    def convert_module(self, module: IRModule) -> IRModule:
        for contract in module.contracts.values():
            for func in contract.functions.values():
                self.convert_function(func)
        return module

    def convert_function(self, function: IRFunction) -> IRFunction:
        self._rename_variables_simple(function)
        return function

    def _rename_variables_simple(self, function: IRFunction):
        version_counter: Dict[str, int] = defaultdict(int)
        var_versions: Dict[str, int] = {}

        for param in function.params:
            base_name = self._base_name(param.name)
            version = version_counter[base_name]
            version_counter[base_name] += 1
            new_name = f"{base_name}.{version}"
            param.name = new_name
            param.version = version
            var_versions[base_name] = version

        for bb in function.basic_blocks:
            new_instructions = []
            for instr in bb.instructions:
                new_operands = []
                for op in instr.operands:
                    if isinstance(op, IRVariable):
                        base = self._base_name(op.name)
                        if base in var_versions:
                            version = var_versions[base]
                            new_var = IRVariable(
                                name=f"{base}.{version}",
                                type=op.type,
                                version=version,
                            )
                            new_operands.append(new_var)
                        else:
                            new_operands.append(op)
                    else:
                        new_operands.append(op)
                instr.operands = new_operands

                if instr.result and isinstance(instr.result, IRVariable):
                    base = self._base_name(instr.result.name)
                    version = version_counter[base]
                    version_counter[base] += 1
                    var_versions[base] = version
                    instr.result = IRVariable(
                        name=f"{base}.{version}",
                        type=instr.result.type,
                        version=version,
                    )

                new_instructions.append(instr)
            bb.instructions = new_instructions

    def _base_name(self, name: str) -> str:
        if "." in name:
            return name.rsplit(".", 1)[0]
        if "_" in name:
            parts = name.rsplit("_", 1)
            if parts[-1].isdigit():
                return parts[0]
        return name

    def compute_dominators(self, function: IRFunction) -> Dict[IRBasicBlock, Set[IRBasicBlock]]:
        if not function.entry_block:
            return {}

        all_nodes = set(function.basic_blocks)
        doms = {bb: set(all_nodes) for bb in function.basic_blocks}
        doms[function.entry_block] = {function.entry_block}

        changed = True
        max_iterations = 100
        iterations = 0

        while changed and iterations < max_iterations:
            changed = False
            iterations += 1

            for bb in function.basic_blocks:
                if bb == function.entry_block:
                    continue

                preds = bb.predecessors
                if not preds:
                    continue

                new_dom = {bb}
                if preds:
                    new_dom = new_dom | set(doms.get(preds[0], set()))
                    for pred in preds[1:]:
                        new_dom = new_dom & set(doms.get(pred, set()))

                if new_dom != doms.get(bb, set()):
                    doms[bb] = new_dom
                    changed = True

        return doms

    def compute_dominance_frontiers(self, function: IRFunction) -> Dict[IRBasicBlock, Set[IRBasicBlock]]:
        doms = self.compute_dominators(function)
        df: Dict[IRBasicBlock, Set[IRBasicBlock]] = {
            bb: set() for bb in function.basic_blocks
        }

        for bb in function.basic_blocks:
            if len(bb.predecessors) >= 2:
                for pred in bb.predecessors:
                    runner = pred
                    while runner not in doms.get(bb, set()):
                        if runner != bb:
                            df[runner].add(bb)
                        pred_runner = runner.predecessors
                        if not pred_runner:
                            break
                        idom = None
                        for d in doms.get(runner, set()):
                            if d != runner and runner in doms.get(d, set()):
                                idom = d
                                break
                        if idom is None or idom == runner:
                            break
                        runner = idom

        return df
