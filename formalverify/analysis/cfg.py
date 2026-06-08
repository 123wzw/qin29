import networkx as nx
from typing import Dict, List, Set, Optional, Tuple
from dataclasses import dataclass, field
from ..ir.instructions import (
    IRFunction, IRBasicBlock, IRInstruction, IRVariable,
    IRValue, Opcode,
)


class ControlFlowGraph:
    def __init__(self, function: IRFunction):
        self.function = function
        self.graph = nx.DiGraph()
        self._build()

    def _build(self):
        for bb in self.function.basic_blocks:
            self.graph.add_node(bb.name, basic_block=bb)

        for bb in self.function.basic_blocks:
            for succ in bb.successors:
                self.graph.add_edge(bb.name, succ.name)

    @property
    def nodes(self):
        return self.graph.nodes

    @property
    def edges(self):
        return self.graph.edges

    def get_basic_block(self, name: str) -> Optional[IRBasicBlock]:
        if name in self.graph.nodes:
            return self.graph.nodes[name].get("basic_block")
        return None

    def predecessors(self, node_name: str) -> List[str]:
        return list(self.graph.predecessors(node_name))

    def successors(self, node_name: str) -> List[str]:
        return list(self.graph.successors(node_name))

    def dominators(self, start_node: Optional[str] = None) -> Dict[str, Set[str]]:
        if start_node is None:
            if self.function.entry_block:
                start_node = self.function.entry_block.name
            else:
                return {}

        all_nodes = set(self.graph.nodes)
        doms = {node: set(all_nodes) for node in all_nodes}
        doms[start_node] = {start_node}

        changed = True
        while changed:
            changed = False
            for node in self.graph.nodes:
                if node == start_node:
                    continue
                preds = list(self.graph.predecessors(node))
                if not preds:
                    continue

                new_dom = {node}
                if preds:
                    new_dom |= doms[preds[0]]
                    for pred in preds[1:]:
                        new_dom &= doms[pred]

                if new_dom != doms[node]:
                    doms[node] = new_dom
                    changed = True

        return doms

    def dominance_frontiers(self) -> Dict[str, Set[str]]:
        doms = self.dominators()
        df = {node: set() for node in self.graph.nodes}

        for node in self.graph.nodes:
            preds = list(self.graph.predecessors(node))
            if len(preds) >= 2:
                for pred in preds:
                    runner = pred
                    while runner not in doms[node] or runner == node:
                        if runner != node:
                            df[runner].add(node)
                        preds_runner = list(self.graph.predecessors(runner))
                        if not preds_runner:
                            break
                        idom = None
                        for d in doms[runner]:
                            if d != runner:
                                if idom is None or runner in doms.get(d, set()):
                                    idom = d
                        if idom is None or idom == runner:
                            break
                        runner = idom

        return df

    def to_dict(self) -> Dict:
        return {
            "function": self.function.name,
            "nodes": [
                {
                    "name": name,
                    "instructions": [
                        {"opcode": instr.opcode.value, "result": str(instr.result),
                         "operands": [str(op) for op in instr.operands]}
                        for instr in data.get("basic_block", None) and data["basic_block"].instructions
                    ] if data.get("basic_block") else [],
                }
                for name, data in self.graph.nodes(data=True)
            ],
            "edges": [
                {"from": u, "to": v}
                for u, v in self.graph.edges()
            ],
        }


class CFGBuilder:
    def __init__(self):
        pass

    def build(self, function: IRFunction) -> ControlFlowGraph:
        return ControlFlowGraph(function)

    def build_module(self, module) -> Dict[str, ControlFlowGraph]:
        cfgs = {}
        for contract in module.contracts.values():
            for func_name, func in contract.functions.items():
                cfg = self.build(func)
                cfgs[f"{contract.name}.{func_name}"] = cfg
        return cfgs
