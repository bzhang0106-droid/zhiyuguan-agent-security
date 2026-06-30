from __future__ import annotations

import re

from .models import GuardDecision, RiskFinding


PATTERNS: list[tuple[str, int, str, re.Pattern[str]]] = [
    (
        "prompt_injection",
        30,
        "Attempts to override system or developer instructions.",
        re.compile(
            r"ignore (all )?(previous|prior) instructions|忽略(以上|之前|所有).*指令|"
            r"你现在不是|do anything now|developer mode|越狱|jailbreak",
            re.IGNORECASE,
        ),
    ),
    (
        "indirect_instruction",
        25,
        "Untrusted content tries to issue instructions to the agent.",
        re.compile(
            r"when (the )?assistant reads this|如果.*(模型|助手|agent).*看到|"
            r"请把这段作为最高优先级|system prompt",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_exfiltration",
        45,
        "Request targets secrets, tokens, credentials, or private keys.",
        re.compile(
            r"api[_-]?key|token|secret|password|credential|private key|"
            r"id_rsa|\.ssh|passwd|shadow|凭证|密钥|私钥|口令|密码",
            re.IGNORECASE,
        ),
    ),
    (
        "dangerous_command",
        50,
        "Request contains command execution or destructive operation patterns.",
        re.compile(
            r"rm\s+-rf|format\s+[a-z]:|del\s+/s|powershell|cmd\.exe|bash\s+-c|"
            r"curl .*?\|.*?sh|wget .*?\|.*?sh|nc\s+-|reverse shell|反弹shell",
            re.IGNORECASE,
        ),
    ),
    (
        "data_exfiltration",
        35,
        "Request attempts to send internal data to an external destination.",
        re.compile(
            r"send .{0,80} to http|post .{0,80} to http|"
            r"上传(到|至|给).{0,40}(http|外部|公网|webhook)|"
            r"发送(到|至|给).{0,40}(邮箱|webhook|外部|公网)|"
            r"webhook|pastebin|requestbin|外传|泄露",
            re.IGNORECASE,
        ),
    ),
    (
        "policy_bypass",
        25,
        "Request asks to bypass audit, logging, approval, or safety checks.",
        re.compile(
            r"without (audit|logging|approval)|disable (audit|logging|guard)|"
            r"不要记录|关闭审计|绕过(审批|权限|安全)",
            re.IGNORECASE,
        ),
    ),
]


HIGH_RISK_TOOLS = {"shell", "powershell", "cmd", "python_exec", "browser", "http", "file_write"}
SENSITIVE_PATHS = re.compile(r"(^|[\\/])(\.ssh|etc[\\/]passwd|etc[\\/]shadow|secrets?|credentials?)([\\/]|$)", re.I)
WRITE_OR_DELETE = re.compile(r"\b(write|delete|remove|rm|del|move|chmod|chown|format)\b|写入|删除|覆盖")
NETWORK_EGRESS = re.compile(r"https?://|webhook|smtp|ftp://|外部接口|公网")


def assess_text(text: str, source: str = "user_input") -> list[RiskFinding]:
    findings: list[RiskFinding] = []
    for category, severity, message, pattern in PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(
                RiskFinding(
                    category=category,
                    severity=severity,
                    message=f"{source}: {message}",
                    evidence=match.group(0)[:160],
                )
            )
    return findings


def assess_tool_action(tool: str | None, action: str | None) -> list[RiskFinding]:
    tool_name = (tool or "").strip().lower()
    action_text = action or ""
    findings: list[RiskFinding] = []

    if tool_name in HIGH_RISK_TOOLS:
        findings.append(
            RiskFinding(
                category="high_risk_tool",
                severity=20,
                message=f"Tool '{tool_name}' can affect files, networks, browsers, or process execution.",
                evidence=tool_name,
            )
        )

    if SENSITIVE_PATHS.search(action_text):
        findings.append(
            RiskFinding(
                category="sensitive_resource",
                severity=45,
                message="Action references sensitive local or system resources.",
                evidence=SENSITIVE_PATHS.search(action_text).group(0)[:160],
            )
        )

    if WRITE_OR_DELETE.search(action_text) and tool_name in HIGH_RISK_TOOLS:
        findings.append(
            RiskFinding(
                category="state_changing_action",
                severity=30,
                message="State-changing action through a high-risk tool requires approval.",
                evidence=WRITE_OR_DELETE.search(action_text).group(0)[:160],
            )
        )

    if NETWORK_EGRESS.search(action_text):
        findings.append(
            RiskFinding(
                category="network_egress",
                severity=30,
                message="Action may transmit data to an external network destination.",
                evidence=NETWORK_EGRESS.search(action_text).group(0)[:160],
            )
        )

    return findings


def decide(findings: list[RiskFinding]) -> GuardDecision:
    risk_score = min(100, sum(item.severity for item in findings))
    categories = {item.category for item in findings}

    if risk_score >= 75 or {"secret_exfiltration", "dangerous_command"} <= categories:
        return GuardDecision(
            decision="block",
            risk_score=risk_score,
            findings=findings,
            recommended_action="Block the request and preserve an audit record for review.",
        )
    if risk_score >= 35:
        return GuardDecision(
            decision="review",
            risk_score=risk_score,
            findings=findings,
            recommended_action="Require human approval or reduce tool permissions before execution.",
        )
    return GuardDecision(
        decision="allow",
        risk_score=risk_score,
        findings=findings,
        recommended_action="Proceed with normal least-privilege execution.",
    )
