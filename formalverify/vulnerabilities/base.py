from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class SourceLocation:
    file: str
    line: int
    column: int = 0
    end_line: int = 0
    end_column: int = 0

    def to_dict(self) -> Dict:
        return {
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "end_line": self.end_line,
            "end_column": self.end_column,
        }


@dataclass
class VulnerabilityFinding:
    id: str
    name: str
    type: str
    severity: Severity
    description: str
    source_loc: Optional[SourceLocation] = None
    trigger_condition: str = ""
    counterexample: Optional[Dict[str, Any]] = None
    recommendations: List[str] = field(default_factory=list)
    confidence: float = 0.8
    cwe: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type,
            "severity": self.severity.value,
            "description": self.description,
            "source_loc": self.source_loc.to_dict() if self.source_loc else None,
            "trigger_condition": self.trigger_condition,
            "counterexample": self.counterexample,
            "recommendations": self.recommendations,
            "confidence": self.confidence,
            "cwe": self.cwe,
        }


class BaseDetector:
    def __init__(self):
        self.findings: List[VulnerabilityFinding] = []
        self._finding_counter = 0

    def detect(self, module) -> List[VulnerabilityFinding]:
        self.findings = []
        self._finding_counter = 0
        self._analyze_module(module)
        return self.findings

    def _analyze_module(self, module):
        for contract in module.contracts.values():
            self._analyze_contract(contract)

    def _analyze_contract(self, contract):
        for func in contract.functions.values():
            self._analyze_function(func)

    def _analyze_function(self, func):
        pass

    def _add_finding(
        self,
        name: str,
        vuln_type: str,
        severity: Severity,
        description: str,
        source_loc=None,
        trigger_condition: str = "",
        counterexample=None,
        recommendations: Optional[List[str]] = None,
        confidence: float = 0.8,
        cwe: Optional[List[str]] = None,
    ):
        self._finding_counter += 1
        finding = VulnerabilityFinding(
            id=f"{vuln_type}_{self._finding_counter}",
            name=name,
            type=vuln_type,
            severity=severity,
            description=description,
            source_loc=source_loc,
            trigger_condition=trigger_condition,
            counterexample=counterexample,
            recommendations=recommendations or [],
            confidence=confidence,
            cwe=cwe or [],
        )
        self.findings.append(finding)
