from flask import Blueprint, request, jsonify
import json
import traceback

from ..ir.ast_parser import SolidityASTParser
from ..ir.ssa import SSABuilder
from ..analysis.cfg import CFGBuilder
from ..analysis.ddg import DDGBuilder
from ..analysis.dataflow import DataFlowAnalyzer
from ..symbolic.executor import SymbolicExecutor
from ..vulnerabilities import (
    IntegerOverflowDetector,
    ReentrancyDetector,
    AccessControlDetector,
)
from ..sarif_report import SarifReporter

api_bp = Blueprint("api", __name__)


@api_bp.route("/analyze", methods=["POST"])
def analyze():
    """分析智能合约安全漏洞"""
    try:
        data = request.get_json()
        if not data or "source" not in data:
            return jsonify({"error": "缺少 source 参数"}), 400

        source_code = data["source"]
        detectors = data.get("detectors", ["overflow", "reentrancy", "access"])
        enable_symbolic = data.get("symbolic", True)
        max_depth = data.get("max_depth", 64)
        max_states = data.get("max_states", 200)

        parser = SolidityASTParser()
        module = parser.parse_source(source_code)

        ssa_builder = SSABuilder()
        ssa_builder.convert_module(module)

        cfg_builder = CFGBuilder()
        cfgs = cfg_builder.build_module(module)

        ddg_builder = DDGBuilder()
        ddgs = ddg_builder.build_module(module)

        all_findings = []
        detector_map = {
            "overflow": IntegerOverflowDetector,
            "reentrancy": ReentrancyDetector,
            "access": AccessControlDetector,
        }

        for det_name in detectors:
            DetectorClass = detector_map.get(det_name)
            if DetectorClass:
                detector = DetectorClass()
                findings = detector.detect(module)
                all_findings.extend(findings)

        symbolic_results = []
        if enable_symbolic:
            for contract in module.contracts.values():
                for func_name, func in contract.functions.items():
                    if func.visibility in ["public", "external"]:
                        try:
                            executor = SymbolicExecutor(
                                max_depth=max_depth,
                                max_states=max_states,
                            )
                            final_states = executor.execute_function(func)
                            symbolic_results.append({
                                "contract": contract.name,
                                "function": func_name,
                                "states_explored": len(final_states),
                                "vulnerabilities": executor.vulnerabilities,
                            })
                        except Exception as e:
                            symbolic_results.append({
                                "contract": contract.name,
                                "function": func_name,
                                "error": str(e),
                            })

        reporter = SarifReporter()
        sarif_report = reporter.generate_report(all_findings)
        summary = reporter.generate_summary(all_findings)

        cfg_data = {}
        for key, cfg in cfgs.items():
            cfg_data[key] = cfg.to_dict()

        ddg_data = {}
        for key, ddg in ddgs.items():
            ddg_data[key] = ddg.to_dict()

        findings_json = [f.to_dict() for f in all_findings]

        return jsonify({
            "success": True,
            "summary": summary,
            "findings": findings_json,
            "cfgs": cfg_data,
            "ddgs": ddg_data,
            "symbolic_results": symbolic_results,
            "sarif": sarif_report,
            "contracts": list(module.contracts.keys()),
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@api_bp.route("/cfg", methods=["POST"])
def get_cfg():
    """获取控制流图"""
    try:
        data = request.get_json()
        if not data or "source" not in data:
            return jsonify({"error": "缺少 source 参数"}), 400

        source_code = data["source"]
        function_name = data.get("function")

        parser = SolidityASTParser()
        module = parser.parse_source(source_code)

        ssa_builder = SSABuilder()
        ssa_builder.convert_module(module)

        cfg_builder = CFGBuilder()
        cfgs = {}

        for contract in module.contracts.values():
            for func_name, func in contract.functions.items():
                if function_name and func_name != function_name:
                    continue
                cfg = cfg_builder.build(func)
                cfgs[f"{contract.name}.{func_name}"] = cfg.to_dict()

        return jsonify({
            "success": True,
            "cfgs": cfgs,
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@api_bp.route("/ddg", methods=["POST"])
def get_ddg():
    """获取数据依赖图"""
    try:
        data = request.get_json()
        if not data or "source" not in data:
            return jsonify({"error": "缺少 source 参数"}), 400

        source_code = data["source"]
        function_name = data.get("function")

        parser = SolidityASTParser()
        module = parser.parse_source(source_code)

        ssa_builder = SSABuilder()
        ssa_builder.convert_module(module)

        ddg_builder = DDGBuilder()
        ddgs = {}

        for contract in module.contracts.values():
            for func_name, func in contract.functions.items():
                if function_name and func_name != function_name:
                    continue
                ddg = ddg_builder.build(func)
                ddgs[f"{contract.name}.{func_name}"] = ddg.to_dict()

        return jsonify({
            "success": True,
            "ddgs": ddgs,
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@api_bp.route("/ir", methods=["POST"])
def get_ir():
    """获取中间表示"""
    try:
        data = request.get_json()
        if not data or "source" not in data:
            return jsonify({"error": "缺少 source 参数"}), 400

        source_code = data["source"]

        parser = SolidityASTParser()
        module = parser.parse_source(source_code)

        ssa_builder = SSABuilder()
        ssa_builder.convert_module(module)

        ir_data = _module_to_dict(module)

        return jsonify({
            "success": True,
            "ir": ir_data,
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@api_bp.route("/symbolic", methods=["POST"])
def symbolic_execute():
    """执行符号执行"""
    try:
        data = request.get_json()
        if not data or "source" not in data:
            return jsonify({"error": "缺少 source 参数"}), 400

        source_code = data["source"]
        function_name = data.get("function")
        max_depth = data.get("max_depth", 64)
        max_states = data.get("max_states", 200)

        parser = SolidityASTParser()
        module = parser.parse_source(source_code)

        results = []
        for contract in module.contracts.values():
            for func_name, func in contract.functions.items():
                if function_name and func_name != function_name:
                    continue
                if func.visibility not in ["public", "external"]:
                    continue

                try:
                    executor = SymbolicExecutor(
                        max_depth=max_depth,
                        max_states=max_states,
                    )
                    final_states = executor.execute_function(func)

                    path_conditions = []
                    for state in final_states:
                        pc_list = []
                        for pc in state.path_constraints:
                            pc_list.append({
                                "condition": str(pc.condition),
                                "source_loc": str(pc.source_loc) if pc.source_loc else None,
                            })
                        path_conditions.append({
                            "terminated": state.is_terminated,
                            "reverted": state.is_reverted,
                            "return_value": str(state.return_value) if state.return_value else None,
                            "depth": state.depth,
                            "path_constraints": pc_list,
                        })

                    results.append({
                        "contract": contract.name,
                        "function": func_name,
                        "states_explored": len(final_states),
                        "final_states": len(final_states),
                        "vulnerabilities": executor.vulnerabilities,
                        "path_conditions": path_conditions,
                    })
                except Exception as e:
                    results.append({
                        "contract": contract.name,
                        "function": func_name,
                        "error": str(e),
                    })

        return jsonify({
            "success": True,
            "results": results,
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


def _module_to_dict(module) -> dict:
    contracts = {}
    for contract in module.contracts.values():
        funcs = {}
        for func_name, func in contract.functions.items():
            bbs = []
            for bb in func.basic_blocks:
                instrs = []
                for instr in bb.instructions:
                    instrs.append({
                        "opcode": instr.opcode.value,
                        "result": str(instr.result) if instr.result else None,
                        "operands": [str(op) for op in instr.operands],
                        "metadata": instr.metadata,
                    })
                bbs.append({
                    "name": bb.name,
                    "instructions": instrs,
                    "predecessors": [p.name for p in bb.predecessors],
                    "successors": [s.name for s in bb.successors],
                })
            funcs[func_name] = {
                "return_type": str(func.return_type),
                "params": [{"name": p.name, "type": str(p.type)} for p in func.params],
                "basic_blocks": bbs,
                "visibility": func.visibility,
                "is_payable": func.is_payable,
            }

        contracts[contract.name] = {
            "functions": funcs,
            "storage_vars": {k: str(v.type) for k, v in contract.storage_vars.items()},
        }

    return {
        "name": module.name,
        "contracts": contracts,
    }
