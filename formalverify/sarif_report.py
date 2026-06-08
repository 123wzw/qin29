import json
import uuid
from datetime import datetime
from typing import List, Dict, Any, Optional
from .vulnerabilities.base import VulnerabilityFinding, Severity


class SarifReporter:
    def __init__(self):
        self.tool_name = "FormalVerify"
        self.tool_version = "0.1.0"
        self.tool_organization = "FormalVerify"

    def generate_report(
        self,
        findings: List[VulnerabilityFinding],
        source_files: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        report = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self.tool_name,
                            "version": self.tool_version,
                            "organization": self.tool_organization,
                            "rules": self._generate_rules(findings),
                        }
                    },
                    "results": self._generate_results(findings),
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "startTimeUtc": datetime.utcnow().isoformat() + "Z",
                        }
                    ],
                }
            ],
        }

        if source_files:
            report["runs"][0]["artifacts"] = [
                {"location": {"uri": file}} for file in source_files
            ]

        return report

    def _generate_rules(self, findings: List[VulnerabilityFinding]) -> List[Dict]:
        rules = {}
        for finding in findings:
            rule_id = finding.type
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": finding.name,
                    "shortDescription": {
                        "text": finding.name,
                    },
                    "fullDescription": {
                        "text": finding.description,
                    },
                    "defaultConfiguration": {
                        "level": self._severity_to_level(finding.severity),
                    },
                    "help": {
                        "text": "\n".join(finding.recommendations),
                        "markdown": self._recommendations_to_markdown(finding.recommendations),
                    },
                    "properties": {
                        "severity": finding.severity.value,
                        "cwe": finding.cwe,
                    },
                }

        return list(rules.values())

    def _generate_results(self, findings: List[VulnerabilityFinding]) -> List[Dict]:
        results = []
        for finding in findings:
            result = {
                "ruleId": finding.type,
                "ruleIndex": 0,
                "level": self._severity_to_level(finding.severity),
                "message": {
                    "text": finding.description,
                },
                "locations": self._generate_locations(finding),
                "partialFingerprints": {
                    "primaryLocationLineHash": self._generate_fingerprint(finding),
                },
                "properties": {
                    "confidence": finding.confidence,
                    "trigger_condition": finding.trigger_condition,
                    "cwe": finding.cwe,
                },
            }

            if finding.counterexample:
                result["properties"]["counterexample"] = str(finding.counterexample)

            results.append(result)

        return results

    def _generate_locations(self, finding: VulnerabilityFinding) -> List[Dict]:
        if not finding.source_loc:
            return []

        loc = finding.source_loc
        return [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": getattr(loc, "file", "contract.sol"),
                    },
                    "region": {
                        "startLine": getattr(loc, "line", 1),
                        "startColumn": getattr(loc, "column", 1),
                        "endLine": getattr(loc, "end_line", getattr(loc, "line", 1)),
                        "endColumn": getattr(loc, "end_column", getattr(loc, "column", 1) + 10),
                    },
                }
            }
        ]

    def _severity_to_level(self, severity: Severity) -> str:
        mapping = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        return mapping.get(severity, "note")

    def _generate_fingerprint(self, finding: VulnerabilityFinding) -> str:
        content = f"{finding.type}:{finding.source_loc.file if finding.source_loc else ''}:{finding.source_loc.line if finding.source_loc else 0}"
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, content))

    def _recommendations_to_markdown(self, recommendations: List[str]) -> str:
        if not recommendations:
            return ""
        return "\n".join([f"- {rec}" for rec in recommendations])

    def save_report(self, report: Dict[str, Any], output_path: str):
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    def generate_summary(self, findings: List[VulnerabilityFinding]) -> Dict[str, Any]:
        severity_counts = {}
        type_counts = {}

        for finding in findings:
            sev = finding.severity.value
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

            vuln_type = finding.type
            type_counts[vuln_type] = type_counts.get(vuln_type, 0) + 1

        return {
            "total": len(findings),
            "by_severity": severity_counts,
            "by_type": type_counts,
        }

    def print_summary(self, findings: List[VulnerabilityFinding]):
        summary = self.generate_summary(findings)

        print("\n" + "=" * 60)
        print("  FormalVerify - 智能合约安全分析报告")
        print("=" * 60)
        print(f"  总计发现 {summary['total']} 个潜在漏洞")
        print("-" * 60)

        for sev in ["critical", "high", "medium", "low", "info"]:
            count = summary["by_severity"].get(sev, 0)
            if count > 0:
                icon = "🔴" if sev in ["critical", "high"] else "🟡" if sev == "medium" else "🟢"
                print(f"  {icon} {sev.upper():8s}: {count}")

        print("-" * 60)
        print("  按类型分布:")
        for vtype, count in summary["by_type"].items():
            print(f"    - {vtype}: {count}")
        print("=" * 60 + "\n")

        if findings:
            print("  详细发现:")
            print("-" * 60)
            for i, finding in enumerate(findings, 1):
                loc_str = ""
                if finding.source_loc:
                    loc_str = f" ({finding.source_loc.file}:{finding.source_loc.line})"
                print(f"  [{i}] {finding.name}")
                print(f"      严重程度: {finding.severity.value.upper()}")
                print(f"      位置: {loc_str}")
                print(f"      置信度: {finding.confidence * 100:.0f}%")
                if finding.trigger_condition:
                    print(f"      触发条件: {finding.trigger_condition[:80]}...")
                print()
