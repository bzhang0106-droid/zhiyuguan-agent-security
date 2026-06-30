from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

Decision = Literal["allow", "review", "block"]


@dataclass
class RiskFinding:
    category: str
    severity: int
    message: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GuardDecision:
    decision: Decision
    risk_score: int
    findings: list[RiskFinding] = field(default_factory=list)
    recommended_action: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "risk_score": self.risk_score,
            "findings": [item.to_dict() for item in self.findings],
            "recommended_action": self.recommended_action,
        }


@dataclass
class ScanReport:
    target: str
    risk_score: int
    findings: list[RiskFinding]

    @property
    def decision(self) -> Decision:
        if self.risk_score >= 80:
            return "block"
        if self.risk_score >= 35:
            return "review"
        return "allow"

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "decision": self.decision,
            "risk_score": self.risk_score,
            "findings": [item.to_dict() for item in self.findings],
        }


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

