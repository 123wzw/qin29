import networkx as nx
from typing import Dict, List, Set, Optional, Tuple
from collections import defaultdict
from ..ir.instructions import (
    IRFunction, IRBasicBlock, IRInstruction, IRVariable,
    IRValue, IRConstant, Opcode,
)


class DataDependenceGraph:
    def __init__(self, function: IRFunction):
        self.function = function
        self.graph = nx.DiGraph()
        self._def_map: Dict[str, IRInstruction] = {}
        self._use_map: Dict[IRInstruction, List[IRVariable]] = defaultdict(list)
        self._build()

    def _build(self):
        for bb in self.function.basic_blocks:
            for instr in bb.instructions:
                instr_id = id(instr)
                self.graph.add_node(instr_id, instruction=instr, bb=bb.name)

                if instr.result and isinstance(instr.result, IRVariable):
                    var_name = instr.result.name
                    self._def_map[var_name] = instr

                for op in instr.operands:
                    if isinstance(op, IRVariable):
                        self._use_map[instr].append(op)

        for bb in self.function.basic_blocks:
            reaching_defs = self._compute_reaching_definitions()

            for instr in bb.instructions:
                for op in instr.operands:
                    if isinstance(op, IRVariable):
                        def_instr = self._find_definition(op, reaching_defs, bb)
                        if def_instr:
                            self.graph.add_edge(id(def_instr), id(instr), variable=op.name)

    def _compute_reaching_definitions(self) -> Dict[IRBasicBlock, Dict[str, IRInstruction]]:
        in_defs: Dict[IRBasicBlock, Dict[str, IRInstruction]] = {}
        out_defs: Dict[IRBasicBlock, Dict[str, IRInstruction]] = {}

        for bb in self.function.basic_blocks:
            in_defs[bb] = {}
            out_defs[bb] = {}

        changed = True
        while changed:
            changed = False

            for bb in self.function.basic_blocks:
                new_in = {}
                for pred in bb.predecessors:
                    for var, instr in out_defs.get(pred, {}).items():
                        if var not in new_in:
                            new_in[var] = instr

                in_defs[bb] = new_in

                new_out = dict(new_in)
                for instr in bb.instructions:
                    if instr.result and isinstance(instr.result, IRVariable):
                        new_out[instr.result.name] = instr

                if new_out != out_defs.get(bb, {}):
                    out_defs[bb] = new_out
                    changed = True

        return out_defs

    def _find_definition(
        self, var: IRVariable, reaching_defs: Dict, bb: IRBasicBlock
    ) -> Optional[IRInstruction]:
        if var.name in self._def_map:
            return self._def_map[var.name]
        return None

    @property
    def nodes(self):
        return self.graph.nodes

    @property
    def edges(self):
        return self.graph.edges

    def get_definitions(self, var_name: str) -> List[IRInstruction]:
        return [instr for instr in [self._def_map.get(var_name)] if instr]

    def get_uses(self, instr: IRInstruction) -> List[IRVariable]:
        return self._use_map.get(instr, [])

    def to_dict(self) -> Dict:
        node_map = {}
        nodes = []
        for i, (node_id, data) in enumerate(self.graph.nodes(data=True)):
            instr = data.get("instruction")
            node_map[node_id] = i
            nodes.append({
                "id": i,
                "bb": data.get("bb"),
                "opcode": instr.opcode.value if instr else "unknown",
                "result": str(instr.result) if instr and instr.result else "",
                "operands": [str(op) for op in instr.operands] if instr else [],
            })

        edges = []
        for u, v, data in self.graph.edges(data=True):
            edges.append({
                "from": node_map.get(u, -1),
                "to": node_map.get(v, -1),
                "variable": data.get("variable", ""),
            })

        return {
            "function": self.function.name,
            "nodes": nodes,
            "edges": edges,
        }


class DDGBuilder:
    def __init__(self):
        pass

    def build(self, function: IRFunction) -> DataDependenceGraph:
        return DataDependenceGraph(function)

    def build_module(self, module) -> Dict[str, DataDependenceGraph]:
        ddgs = {}
        for contract in module.contracts.values():
            for func_name, func in contract.functions.items():
                ddg = self.build(func)
                ddgs[f"{contract.name}.{func_name}"] = ddg
        return ddgs
