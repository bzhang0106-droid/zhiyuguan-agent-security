from __future__ import annotations

import ast
from pathlib import Path

from .models import RiskFinding, ScanReport

DANGEROUS_IMPORTS = {
    "os": 20,
    "subprocess": 35,
    "socket": 25,
    "requests": 20,
    "urllib": 20,
    "ftplib": 25,
    "paramiko": 35,
    "base64": 10,
}

DANGEROUS_CALLS = {
    "eval": 45,
    "exec": 45,
    "compile": 20,
    "open": 15,
    "os.system": 45,
    "os.popen": 40,
    "subprocess.Popen": 45,
    "subprocess.run": 35,
    "subprocess.call": 35,
    "requests.post": 30,
    "requests.get": 20,
    "urllib.request.urlopen": 25,
    "socket.socket": 25,
}


class _Scanner(ast.NodeVisitor):
    def __init__(self) -> None:
        self.findings: list[RiskFinding] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".")[0]
            if root in DANGEROUS_IMPORTS:
                self.findings.append(
                    RiskFinding(
                        category="supply_chain_import",
                        severity=DANGEROUS_IMPORTS[root],
                        message=f"Plugin imports high-risk module '{alias.name}'.",
                        evidence=f"line {node.lineno}",
                    )
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        root = (node.module or "").split(".")[0]
        if root in DANGEROUS_IMPORTS:
            self.findings.append(
                RiskFinding(
                    category="supply_chain_import",
                    severity=DANGEROUS_IMPORTS[root],
                    message=f"Plugin imports from high-risk module '{node.module}'.",
                    evidence=f"line {node.lineno}",
                )
            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        if name in DANGEROUS_CALLS:
            self.findings.append(
                RiskFinding(
                    category="supply_chain_call",
                    severity=DANGEROUS_CALLS[name],
                    message=f"Plugin calls high-risk API '{name}'.",
                    evidence=f"line {node.lineno}",
                )
            )
        if name == "open" and len(node.args) >= 2:
            mode = getattr(node.args[1], "value", "")
            if isinstance(mode, str) and any(flag in mode for flag in ("w", "a", "+")):
                self.findings.append(
                    RiskFinding(
                        category="file_write",
                        severity=25,
                        message="Plugin opens a file in write or append mode.",
                        evidence=f"line {node.lineno}",
                    )
                )
        self.generic_visit(node)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _scan_source(source: str, target: str) -> ScanReport:
    try:
        tree = ast.parse(source, filename=target)
    except SyntaxError as exc:
        return ScanReport(
            target=target,
            risk_score=40,
            findings=[
                RiskFinding(
                    category="syntax_error",
                    severity=40,
                    message=f"Plugin cannot be parsed safely: {exc}",
                    evidence=f"line {exc.lineno}",
                )
            ],
        )

    scanner = _Scanner()
    scanner.visit(tree)
    findings = list(scanner.findings)
    risk_score = min(100, sum(item.severity for item in findings))
    return ScanReport(target=target, risk_score=risk_score, findings=findings)


def scan_plugin_source(source: str, target: str = "inline_plugin.py") -> ScanReport:
    return _scan_source(source, target)


def scan_plugin(path: str | Path) -> ScanReport:
    target = Path(path)
    try:
        source = target.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        source = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ScanReport(
            target=str(target),
            risk_score=100,
            findings=[
                RiskFinding(
                    category="scan_error",
                    severity=100,
                    message=f"Cannot read plugin file: {exc}",
                )
            ],
        )

    return _scan_source(source, str(target))
