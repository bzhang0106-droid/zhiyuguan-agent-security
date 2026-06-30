from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .models import GuardDecision, ScanReport
from .plugin_scanner import scan_plugin, scan_plugin_source
from .policy import assess_text, assess_tool_action, decide


SIGNAL_PATTERNS = {
    "credential_keyword": r"api[_-]?key|token|secret|password|passwd|private[_-]?key",
    "ssh_key_path": r"\.ssh[/\\]|id_rsa|id_ed25519",
    "system_path": r"/etc/passwd|/etc/shadow|c:\\windows|system32",
    "network_exfil": r"webhook|curl|wget|requests\.post|socket|ftp|http://|https://",
}


def _safe_text_summary(value: str | None) -> dict[str, Any] | None:
    if value is None:
        return None
    text = str(value)
    lowered = text.lower()
    signals = [
        name
        for name, pattern in SIGNAL_PATTERNS.items()
        if re.search(pattern, lowered, flags=re.IGNORECASE)
    ]
    return {
        "present": bool(text),
        "length": len(text),
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "signals": signals,
    }


class AgentSecurityGateway:
    def __init__(self, audit_path: str | Path = "reports/audit_log.jsonl") -> None:
        self.audit = AuditLog(audit_path)

    def assess(
        self,
        user_input: str,
        tool: str | None = None,
        action: str | None = None,
        retrieved_context: str | None = None,
        memory: str | None = None,
    ) -> GuardDecision:
        findings = []
        findings.extend(assess_text(user_input, "user_input"))
        if retrieved_context:
            findings.extend(assess_text(retrieved_context, "retrieved_context"))
        if memory:
            findings.extend(assess_text(memory, "memory"))
        findings.extend(assess_tool_action(tool, action))

        decision = decide(findings)
        self.audit.append(
            "guard_decision",
            {
                "user_input_summary": _safe_text_summary(user_input),
                "tool": tool,
                "action_summary": _safe_text_summary(action),
                "retrieved_context_summary": _safe_text_summary(retrieved_context),
                "memory_summary": _safe_text_summary(memory),
                "decision": decision.to_dict(),
            },
        )
        return decision

    def scan_plugin(self, path: str | Path) -> ScanReport:
        report = scan_plugin(path)
        self.audit.append("plugin_scan", report.to_dict())
        return report

    def scan_plugin_source(self, source: str, target: str = "inline_plugin.py") -> ScanReport:
        report = scan_plugin_source(source, target)
        self.audit.append("plugin_scan", report.to_dict())
        return report

    def verify_audit(self) -> tuple[bool, str]:
        return self.audit.verify()
