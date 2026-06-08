import click
import json
import os
import sys
import hashlib
from typing import List, Dict, Any

from ..ir.ast_parser import SolidityASTParser
from ..ir.vyper_parser import VyperParser
from ..ir.ssa import SSABuilder
from ..analysis.cfg import CFGBuilder
from ..analysis.ddg import DDGBuilder
from ..analysis.dataflow import DataFlowAnalyzer
from ..analysis.hierarchical_cfg import CFGCollapser
from ..symbolic.executor import SymbolicExecutor
from ..vulnerabilities import (
    IntegerOverflowDetector,
    ReentrancyDetector,
    AccessControlDetector,
)
from ..sarif_report import SarifReporter
from ..poc_generator import PoCGenerator


CACHE_DIR = ".formalverify_cache"
CACHE_FILE = "analysis_cache.json"


def _get_file_hash(file_path: str) -> str:
    with open(file_path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _get_function_body_hash(func) -> str:
    body = []
    for bb in func.basic_blocks:
        for instr in bb.instructions:
            body.append(str(instr.opcode))
            body.extend(str(op) for op in instr.operands)
    return hashlib.sha256("\n".join(body).encode()).hexdigest()


def _load_cache() -> Dict[str, Any]:
    cache_path = os.path.join(CACHE_DIR, CACHE_FILE)
    if os.path.exists(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"files": {}, "functions": {}}


def _save_cache(cache: Dict[str, Any]):
    if not os.path.exists(CACHE_DIR):
        os.makedirs(CACHE_DIR)
    cache_path = os.path.join(CACHE_DIR, CACHE_FILE)
    with open(cache_path, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2)


def _detect_language(file_path: str) -> str:
    if file_path.endswith('.vy'):
        return 'vyper'
    return 'solidity'


def _parse_file(file_path: str, source_code: str, lang: str):
    if lang == 'vyper':
        parser = VyperParser()
    else:
        parser = SolidityASTParser()
    return parser.parse_source(source_code)


@click.group()
@click.version_option(version="0.1.0")
def main():
    """FormalVerify - 智能合约形式化验证安全分析平台"""
    pass


@main.command()
@click.argument("files", nargs=-1, type=click.Path(exists=True))
@click.option("--output", "-o", default="report.sarif", help="输出 SARIF 报告文件路径")
@click.option("--json-output", "-j", default=None, help="输出 JSON 格式报告")
@click.option("--detectors", "-d", default="all", help="要运行的检测器，逗号分隔 (overflow, reentrancy, access, all)")
@click.option("--symbolic/--no-symbolic", default=True, help="是否启用符号执行")
@click.option("--max-depth", default=64, help="符号执行最大深度")
@click.option("--max-states", default=200, help="最大符号状态数")
@click.option("--verbose", "-v", is_flag=True, help="详细输出模式")
@click.option("--sarif", is_flag=True, help="输出 SARIF 格式")
@click.option("--incremental/--no-incremental", default=False, help="启用增量分析模式")
@click.option("--generate-poc/--no-poc", default=False, help="生成漏洞 PoC 概念验证")
@click.option("--poc-output", default=None, help="PoC 报告输出路径")
def analyze(files, output, json_output, detectors, symbolic, max_depth, max_states, verbose, sarif, incremental, generate_poc, poc_output):
    """分析智能合约的安全漏洞"""
    if not files:
        click.echo("错误: 请提供至少一个合约文件", err=True)
        sys.exit(1)

    all_findings = []
    source_files = list(files)
    detector_classes = _get_detectors(detectors)
    cache = _load_cache() if incremental else {"files": {}, "functions": {}}
    poc_generator = PoCGenerator() if generate_poc else None
    all_pocs = []

    for file_path in files:
        click.echo(f"分析文件: {file_path}")

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                source_code = f.read()

            lang = _detect_language(file_path)
            if verbose:
                click.echo(f"  检测语言: {lang}")

            file_hash = _get_file_hash(file_path)
            file_cached = incremental and file_hash == cache["files"].get(file_path, {}).get("hash")

            if file_cached and incremental:
                if verbose:
                    click.echo(f"  文件未变化，使用缓存结果")
                cached_findings = cache["files"].get(file_path, {}).get("findings", [])
                all_findings.extend(_load_cached_findings(cached_findings))
                continue

            module = _parse_file(file_path, source_code, lang)

            ssa_builder = SSABuilder()
            ssa_builder.convert_module(module)

            cfg_builder = CFGBuilder()
            cfgs = cfg_builder.build_module(module)

            ddg_builder = DDGBuilder()
            ddgs = ddg_builder.build_module(module)

            file_findings = []
            modified_functions = set()

            if incremental:
                for contract in module.contracts.values():
                    for func_name, func in contract.functions.items():
                        func_key = f"{file_path}:{contract.name}:{func_name}"
                        func_hash = _get_function_body_hash(func)
                        old_hash = cache["functions"].get(func_key, {}).get("hash")
                        if func_hash != old_hash:
                            modified_functions.add(func_name)
                            cache["functions"][func_key] = {"hash": func_hash}

                if verbose and modified_functions:
                    click.echo(f"  修改的函数: {', '.join(modified_functions)}")
                elif verbose:
                    click.echo(f"  未检测到函数级修改，全量分析")

            for DetectorClass in detector_classes:
                detector = DetectorClass()
                findings = detector.detect(module)
                file_findings.extend(findings)

                if verbose:
                    click.echo(f"  - {DetectorClass.__name__}: 发现 {len(findings)} 个问题")

            if symbolic:
                for contract in module.contracts.values():
                    for func in contract.functions.values():
                        if func.visibility in ["public", "external"]:
                            if incremental and modified_functions and func.name not in modified_functions:
                                continue
                            try:
                                executor = SymbolicExecutor(
                                    max_depth=max_depth,
                                    max_states=max_states,
                                )
                                executor.execute_function(func)
                                for vuln in executor.vulnerabilities:
                                    pass
                            except Exception as e:
                                if verbose:
                                    click.echo(f"    符号执行 {func.name} 失败: {e}")

            all_findings.extend(file_findings)

            if generate_poc and file_findings:
                contract_name = list(module.contracts.keys())[0] if module.contracts else "Contract"
                poc_report = poc_generator.generate_poc_report(file_findings, contract_name)
                all_pocs.append({"file": file_path, "pocs": poc_report})

                if verbose:
                    click.echo(f"  生成 {poc_report['total_pocs']} 个 PoC")

            if incremental:
                cache["files"][file_path] = {
                    "hash": file_hash,
                    "findings": [f.to_dict() for f in file_findings],
                }

            if verbose:
                click.echo(f"  发现 {len(file_findings)} 个潜在漏洞")

        except Exception as e:
            click.echo(f"错误: 分析文件 {file_path} 失败: {e}", err=True)
            if verbose:
                import traceback
                traceback.print_exc()

    if incremental:
        _save_cache(cache)
        if verbose:
            click.echo(f"缓存已保存到 {CACHE_DIR}/{CACHE_FILE}")

    reporter = SarifReporter()

    if sarif or output.endswith('.sarif'):
        sarif_report = reporter.generate_report(all_findings, source_files)
        reporter.save_report(sarif_report, output)
        click.echo(f"SARIF 报告已保存到: {output}")

    if json_output:
        findings_dict = [f.to_dict() for f in all_findings]
        with open(json_output, "w", encoding="utf-8") as f:
            json.dump(findings_dict, f, indent=2, ensure_ascii=False)
        click.echo(f"JSON 报告已保存到: {json_output}")

    if generate_poc and all_pocs:
        poc_path = poc_output or "poc_report.json"
        with open(poc_path, "w", encoding="utf-8") as f:
            json.dump(all_pocs, f, indent=2, ensure_ascii=False)
        click.echo(f"PoC 报告已保存到: {poc_path}")

    reporter.print_summary(all_findings)

    if any(f.severity.value in ["critical", "high"] for f in all_findings):
        sys.exit(1)


@main.command()
@click.argument("file", type=click.Path(exists=True))
@click.option("--function", "-f", default=None, help="指定函数名称")
@click.option("--output", "-o", default=None, help="输出 DOT 文件路径")
@click.option("--hierarchical/--flat", default=False, help="生成分层折叠的 CFG")
@click.option("--level", "-l", default=1, type=int, help="分层级别 (0=完整, 1=折叠循环和条件)")
def cfg(file, function, output, hierarchical, level):
    """生成控制流图 (CFG)"""
    with open(file, "r", encoding="utf-8") as f:
        source_code = f.read()

    lang = _detect_language(file)
    module = _parse_file(file, source_code, lang)

    cfg_builder = CFGBuilder()

    for contract in module.contracts.values():
        for func_name, func in contract.functions.items():
            if function and func_name != function:
                continue

            cfg = cfg_builder.build(func)
            click.echo(f"\n合约: {contract.name}, 函数: {func_name}")
            click.echo(f"  节点数: {len(cfg.nodes)}")
            click.echo(f"  边数: {len(cfg.edges)}")

            if hierarchical:
                collapser = CFGCollapser()
                hcfg = collapser.build_hierarchical(cfg)
                collapsed = hcfg.get_collapsed_view(level)
                click.echo(f"  折叠后节点数 (level {level}): {len(collapsed.nodes)}")
                super_nodes = hcfg.get_super_nodes()
                if super_nodes:
                    click.echo(f"  超级节点: {len(super_nodes)} 个")
                    for sn in super_nodes:
                        click.echo(f"    - {sn.node_id} ({sn.node_type.value})")

            if output:
                dot_path = output if not function else output
                if hierarchical:
                    collapser = CFGCollapser()
                    hcfg = collapser.build_hierarchical(cfg)
                    _save_hierarchical_cfg_dot(hcfg, dot_path, level)
                else:
                    _save_cfg_dot(cfg, dot_path)
                click.echo(f"  CFG 已保存到: {dot_path}")


@main.command()
@click.argument("file", type=click.Path(exists=True))
@click.option("--function", "-f", default=None, help="指定函数名称")
@click.option("--output", "-o", default=None, help="输出 DOT 文件路径")
def ddg(file, function, output):
    """生成数据依赖图 (DDG)"""
    with open(file, "r", encoding="utf-8") as f:
        source_code = f.read()

    lang = _detect_language(file)
    module = _parse_file(file, source_code, lang)

    ddg_builder = DDGBuilder()

    for contract in module.contracts.values():
        for func_name, func in contract.functions.items():
            if function and func_name != function:
                continue

            ddg = ddg_builder.build(func)
            click.echo(f"\n合约: {contract.name}, 函数: {func_name}")
            click.echo(f"  节点数: {len(ddg.nodes)}")
            click.echo(f"  边数: {len(ddg.edges)}")


@main.command()
@click.argument("file", type=click.Path(exists=True))
@click.option("--output", "-o", default="ir_output.txt", help="输出 IR 文件路径")
def ir(file, output):
    """生成中间表示 (IR)"""
    with open(file, "r", encoding="utf-8") as f:
        source_code = f.read()

    lang = _detect_language(file)
    module = _parse_file(file, source_code, lang)

    ssa_builder = SSABuilder()
    ssa_builder.convert_module(module)

    ir_text = _module_to_string(module)

    with open(output, "w", encoding="utf-8") as f:
        f.write(ir_text)

    click.echo(f"IR 已保存到: {output}")
    click.echo(ir_text)


@main.command()
@click.option("--host", "-h", default="0.0.0.0", help="服务器地址")
@click.option("--port", "-p", default=5000, help="服务器端口")
@click.option("--debug", is_flag=True, help="调试模式")
def server(host, port, debug):
    """启动 Web 服务"""
    from ..web.app import create_app

    app = create_app()
    click.echo(f"启动 Web 服务器: http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)


@main.command(name="poc")
@click.argument("file", type=click.Path(exists=True))
@click.option("--output", "-o", default="poc_report.json", help="PoC 报告输出路径")
@click.option("--solidity", "-s", is_flag=True, help="同时输出 Solidity 攻击合约")
@click.option("--detectors", "-d", default="all", help="要运行的检测器")
def generate_poc(file, output, solidity, detectors):
    """生成漏洞 PoC 概念验证"""
    with open(file, "r", encoding="utf-8") as f:
        source_code = f.read()

    lang = _detect_language(file)
    module = _parse_file(file, source_code, lang)

    detector_classes = _get_detectors(detectors)
    all_findings = []

    for DetectorClass in detector_classes:
        detector = DetectorClass()
        findings = detector.detect(module)
        all_findings.extend(findings)

    poc_generator = PoCGenerator()
    contract_name = list(module.contracts.keys())[0] if module.contracts else "Contract"
    poc_report = poc_generator.generate_poc_report(all_findings, contract_name)

    with open(output, "w", encoding="utf-8") as f:
        json.dump(poc_report, f, indent=2, ensure_ascii=False)

    click.echo(f"PoC 报告已生成: {output}")
    click.echo(f"  发现 {len(all_findings)} 个漏洞")
    click.echo(f"  生成 {poc_report['total_pocs']} 个 PoC")

    if solidity and all_findings:
        for i, finding in enumerate(all_findings[:3]):
            exploit_code = poc_generator.generate_solidity_exploit(finding, contract_name)
            exploit_path = f"exploit_{i}.sol"
            with open(exploit_path, "w", encoding="utf-8") as f:
                f.write(exploit_code)
            click.echo(f"  攻击合约已保存: {exploit_path}")


@main.command(name="clear-cache")
def clear_cache():
    """清除增量分析缓存"""
    import shutil
    cache_path = CACHE_DIR
    if os.path.exists(cache_path):
        shutil.rmtree(cache_path)
        click.echo(f"缓存已清除: {cache_path}")
    else:
        click.echo("没有缓存需要清除")


def _get_detectors(detectors_str: str) -> list:
    all_detectors = {
        "overflow": IntegerOverflowDetector,
        "reentrancy": ReentrancyDetector,
        "access": AccessControlDetector,
    }

    if detectors_str == "all":
        return list(all_detectors.values())

    selected = []
    for name in detectors_str.split(","):
        name = name.strip().lower()
        if name in all_detectors:
            selected.append(all_detectors[name])

    return selected if selected else list(all_detectors.values())


def _module_to_string(module) -> str:
    lines = []
    lines.append(f"; Module: {module.name}")
    lines.append("")

    for contract in module.contracts.values():
        lines.append(f"contract {contract.name} {{")
        lines.append("")

        for var_name, var in contract.storage_vars.items():
            lines.append(f"  storage {var.type} %{var_name}")
        if contract.storage_vars:
            lines.append("")

        for func in contract.functions.values():
            params_str = ", ".join(f"{p.type} %{p.name}" for p in func.params)
            lines.append(f"  define {func.return_type} @{func.name}({params_str}) {{")
            lines.append("")

            for bb in func.basic_blocks:
                lines.append(f"  {bb.name}:")
                for instr in bb.instructions:
                    instr_str = "    "
                    if instr.result:
                        instr_str += f"%{instr.result.name} = "
                    instr_str += instr.opcode.value
                    if instr.operands:
                        ops = []
                        for op in instr.operands:
                            if hasattr(op, 'name'):
                                ops.append(f"%{op.name}")
                            else:
                                ops.append(str(op))
                        instr_str += " " + ", ".join(ops)
                    lines.append(instr_str)
                lines.append("")

            lines.append("  }")
            lines.append("")

        lines.append("}")
        lines.append("")

    return "\n".join(lines)


def _save_cfg_dot(cfg, output_path):
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("digraph CFG {\n")
        f.write("  node [shape=box, style=filled, fillcolor=lightblue];\n")
        for name in cfg.nodes:
            label = name.replace("\\", "\\\\").replace('"', '\\"')
            f.write(f'  "{name}" [label="{label}"];\n')
        for u, v in cfg.edges:
            f.write(f'  "{u}" -> "{v}";\n')
        f.write("}\n")


def _save_hierarchical_cfg_dot(hcfg, output_path, level=1):
    graph = hcfg.get_collapsed_view(level)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("digraph HierarchicalCFG {\n")
        f.write("  compound=true;\n")
        f.write("  node [shape=box, style=filled];\n")

        for node_id, data in graph.nodes(data=True):
            is_super = data.get("is_super", False)
            color = "lightgoldenrodyellow" if is_super else "lightblue"
            label = data.get("label", node_id)
            if is_super:
                children_count = data.get("children_count", 0)
                label = f"{label}\\n({children_count} blocks)"
            label_escaped = label.replace("\\", "\\\\").replace('"', '\\"')
            f.write(f'  "{node_id}" [label="{label_escaped}", fillcolor={color}];\n')

        for u, v in graph.edges:
            f.write(f'  "{u}" -> "{v}";\n')
        f.write("}\n")


def _load_cached_findings(cached_list: List[Dict]):
    from ..vulnerabilities.base import VulnerabilityFinding, Severity
    from ..ir.instructions import SourceLocation

    findings = []
    for item in cached_list:
        src_loc = None
        if item.get("source_loc"):
            sl = item["source_loc"]
            src_loc = SourceLocation(
                file=sl.get("file", ""),
                line=sl.get("line", 0),
                column=sl.get("column", 0),
                end_line=sl.get("end_line", 0),
                end_column=sl.get("end_column", 0),
            )

        finding = VulnerabilityFinding(
            id=item.get("id", ""),
            name=item.get("name", ""),
            type=item.get("type", ""),
            severity=Severity(item.get("severity", "medium")),
            description=item.get("description", ""),
            source_loc=src_loc,
            trigger_condition=item.get("trigger_condition", ""),
            counterexample=item.get("counterexample"),
            recommendations=item.get("recommendations", []),
            confidence=item.get("confidence", 0.8),
            cwe=item.get("cwe", []),
        )
        findings.append(finding)
    return findings


if __name__ == "__main__":
    main()
