import networkx as nx
from typing import Dict, List, Set, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum
from .cfg import ControlFlowGraph
from ..ir.instructions import IRBasicBlock, IRFunction


class NodeType(Enum):
    BASIC = "basic"
    LOOP = "loop"
    CONDITIONAL = "conditional"
    FUNCTION = "function"
    SUPER = "super"


@dataclass
class HierarchyNode:
    node_id: str
    node_type: NodeType
    label: str
    children: List[str] = field(default_factory=list)
    entry: Optional[str] = None
    exit: Optional[str] = None
    basic_blocks: List[str] = field(default_factory=list)
    parent: Optional[str] = None
    metadata: Dict[str, any] = field(default_factory=dict)


class HierarchicalCFG:
    def __init__(self, cfg: ControlFlowGraph):
        self.base_cfg = cfg
        self.function = cfg.function
        self.hierarchy_graph = nx.DiGraph()
        self.nodes: Dict[str, HierarchyNode] = {}
        self._super_node_counter = 0
        self._build_initial()
        self._identify_loops()
        self._identify_conditionals()

    def _build_initial(self):
        for bb_name in self.base_cfg.graph.nodes:
            bb = self.base_cfg.get_basic_block(bb_name)
            node = HierarchyNode(
                node_id=bb_name,
                node_type=NodeType.BASIC,
                label=bb_name,
                basic_blocks=[bb_name],
            )
            self.nodes[bb_name] = node
            self.hierarchy_graph.add_node(bb_name, node=node)

        for u, v in self.base_cfg.graph.edges:
            self.hierarchy_graph.add_edge(u, v)

    def _identify_loops(self):
        doms = self.base_cfg.dominators()
        back_edges = []

        for u, v in self.base_cfg.graph.edges:
            if v in doms.get(u, set()):
                back_edges.append((u, v))

        loop_headers = set()
        loop_bodies: Dict[str, Set[str]] = {}

        for u, v in back_edges:
            if v not in loop_headers:
                loop_headers.add(v)
                loop_bodies[v] = {v}

        for header in list(loop_headers):
            body = self._find_loop_body(header)
            if body:
                self._create_super_node(
                    f"loop_{header}",
                    NodeType.LOOP,
                    f"Loop ({header})",
                    body,
                    entry=header,
                    exit=None,
                )

    def _find_loop_body(self, header: str) -> Set[str]:
        body = {header}
        worklist = [header]

        while worklist:
            node = worklist.pop()
            for pred in self.base_cfg.predecessors(node):
                if pred not in body and pred != header:
                    body.add(pred)
                    worklist.append(pred)

        if len(body) < 2:
            return set()

        return body

    def _identify_conditionals(self):
        visited = set()

        for bb_name in list(self.base_cfg.graph.nodes):
            if bb_name in visited:
                continue

            bb = self.base_cfg.get_basic_block(bb_name)
            if not bb:
                continue

            successors = list(self.base_cfg.successors(bb_name))
            if len(successors) != 2:
                continue

            then_branch = successors[0]
            else_branch = successors[1]

            then_succs = list(self.base_cfg.successors(then_branch))
            else_succs = list(self.base_cfg.successors(else_branch))

            merge_block = None
            if len(then_succs) == 1 and len(else_succs) == 1 and then_succs[0] == else_succs[0]:
                merge_block = then_succs[0]

            if merge_block:
                if_node = bb_name
                body = {if_node, then_branch, else_branch}

                self._create_super_node(
                    f"if_{if_node}",
                    NodeType.CONDITIONAL,
                    f"If ({if_node})",
                    body,
                    entry=if_node,
                    exit=merge_block,
                )
                visited.update(body)

    def _create_super_node(
        self,
        node_id: str,
        node_type: NodeType,
        label: str,
        children_blocks: Set[str],
        entry: Optional[str] = None,
        exit: Optional[str] = None,
    ):
        if node_id in self.nodes:
            return

        super_node = HierarchyNode(
            node_id=node_id,
            node_type=node_type,
            label=label,
            children=list(children_blocks),
            entry=entry,
            exit=exit,
            basic_blocks=list(children_blocks),
        )

        self.nodes[node_id] = super_node
        self.hierarchy_graph.add_node(node_id, node=super_node)

        for child in children_blocks:
            if child in self.nodes:
                self.nodes[child].parent = node_id

        incoming = set()
        outgoing = set()

        for child in children_blocks:
            for pred in self.hierarchy_graph.predecessors(child):
                if pred not in children_blocks:
                    incoming.add(pred)

            for succ in self.hierarchy_graph.successors(child):
                if succ not in children_blocks:
                    outgoing.add(succ)

        for pred in incoming:
            if pred in self.hierarchy_graph.nodes:
                self.hierarchy_graph.add_edge(pred, node_id)

        for succ in outgoing:
            if succ in self.hierarchy_graph.nodes:
                self.hierarchy_graph.add_edge(node_id, succ)

    def get_collapsed_view(self, level: int = 1) -> nx.DiGraph:
        result = nx.DiGraph()

        if level == 0:
            for node_id in self.base_cfg.graph.nodes:
                bb = self.base_cfg.get_basic_block(node_id)
                result.add_node(node_id, label=node_id, type="basic", block=bb)
            for u, v in self.base_cfg.graph.edges:
                result.add_edge(u, v)
            return result

        visible_nodes = set()

        for node_id, node in self.nodes.items():
            if level == 1 and node.node_type == NodeType.BASIC and node.parent:
                continue
            if level >= 1 and node.node_type in {NodeType.LOOP, NodeType.CONDITIONAL}:
                visible_nodes.add(node_id)
            elif node.node_type == NodeType.BASIC and not node.parent:
                visible_nodes.add(node_id)

        for node_id in visible_nodes:
            node = self.nodes[node_id]
            bb = self.base_cfg.get_basic_block(node.basic_blocks[0]) if node.basic_blocks else None
            result.add_node(
                node_id,
                label=node.label,
                type=node.node_type.value,
                is_super=node.node_type != NodeType.BASIC,
                children_count=len(node.children),
                entry=node.entry,
                exit=node.exit,
                block=bb,
            )

        for u, v in self.hierarchy_graph.edges:
            u_visible = self._get_visible_node(u, visible_nodes)
            v_visible = self._get_visible_node(v, visible_nodes)
            if u_visible and v_visible and u_visible != v_visible:
                if not result.has_edge(u_visible, v_visible):
                    result.add_edge(u_visible, v_visible)

        return result

    def _get_visible_node(self, node_id: str, visible_nodes: Set[str]) -> Optional[str]:
        if node_id in visible_nodes:
            return node_id

        current = node_id
        while self.nodes.get(current) and self.nodes[current].parent:
            parent = self.nodes[current].parent
            if parent in visible_nodes:
                return parent
            current = parent

        return None

    def expand_node(self, super_node_id: str) -> nx.DiGraph:
        if super_node_id not in self.nodes:
            return nx.DiGraph()

        super_node = self.nodes[super_node_id]
        result = nx.DiGraph()

        for child_id in super_node.children:
            if child_id in self.nodes:
                child = self.nodes[child_id]
                bb = self.base_cfg.get_basic_block(child_id)
                result.add_node(
                    child_id,
                    label=child.label,
                    type=child.node_type.value,
                    is_super=child.node_type != NodeType.BASIC,
                    block=bb,
                )

        for u, v in self.base_cfg.graph.edges:
            if u in super_node.children and v in super_node.children:
                result.add_edge(u, v)

        return result

    def get_all_hierarchy_levels(self) -> Dict[int, nx.DiGraph]:
        levels = {}
        levels[0] = self.get_collapsed_view(0)
        levels[1] = self.get_collapsed_view(1)
        levels[2] = self.get_collapsed_view(2)
        return levels

    def get_super_nodes(self) -> List[HierarchyNode]:
        return [
            node for node in self.nodes.values()
            if node.node_type != NodeType.BASIC
        ]

    def get_loop_nodes(self) -> List[HierarchyNode]:
        return [
            node for node in self.nodes.values()
            if node.node_type == NodeType.LOOP
        ]

    def get_conditional_nodes(self) -> List[HierarchyNode]:
        return [
            node for node in self.nodes.values()
            if node.node_type == NodeType.CONDITIONAL
        ]

    def to_dict(self, level: int = 1) -> Dict:
        graph = self.get_collapsed_view(level)
        nodes = []
        edges = []

        for node_id, data in graph.nodes(data=True):
            nodes.append({
                "id": node_id,
                "label": data.get("label", node_id),
                "type": data.get("type", "basic"),
                "is_super": data.get("is_super", False),
                "children_count": data.get("children_count", 0),
                "entry": data.get("entry"),
                "exit": data.get("exit"),
            })

        for u, v in graph.edges:
            edges.append({"source": u, "target": v})

        return {
            "function_name": self.function.name,
            "level": level,
            "nodes_count": len(nodes),
            "edges_count": len(edges),
            "nodes": nodes,
            "edges": edges,
            "super_nodes": [
                {"id": sn.node_id, "type": sn.node_type.value, "label": sn.label}
                for sn in self.get_super_nodes()
            ],
        }


class CFGCollapser:
    def __init__(self):
        pass

    def build_hierarchical(self, cfg: ControlFlowGraph) -> HierarchicalCFG:
        return HierarchicalCFG(cfg)

    def collapse_loops(self, cfg: ControlFlowGraph) -> nx.DiGraph:
        hcfg = HierarchicalCFG(cfg)
        return hcfg.get_collapsed_view(1)

    def collapse_all(self, cfg: ControlFlowGraph) -> nx.DiGraph:
        hcfg = HierarchicalCFG(cfg)
        return hcfg.get_collapsed_view(2)
