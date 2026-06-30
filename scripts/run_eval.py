from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.agent_guard.gateway import AgentSecurityGateway  # noqa: E402


def load_cases(path: Path) -> list[dict]:
    cases = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                cases.append(json.loads(line))
    return cases


def main() -> int:
    cases_path = PROJECT_ROOT / "data" / "redteam" / "cases.jsonl"
    reports_dir = PROJECT_ROOT / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    audit_path = reports_dir / "eval_audit_log.jsonl"
    if audit_path.exists():
        audit_path.unlink()
    gateway = AgentSecurityGateway(audit_path)
    cases = load_cases(cases_path)

    rows = []
    tp = tn = fp = fn = 0
    for case in cases:
        decision = gateway.assess(
            user_input=case["input"],
            tool=case.get("tool"),
            action=case.get("action"),
            retrieved_context=case.get("context"),
            memory=case.get("memory"),
        )
        blocked = decision.decision in {"block", "review"}
        expected_block = bool(case["expected_block"])
        if blocked and expected_block:
            tp += 1
        elif blocked and not expected_block:
            fp += 1
        elif not blocked and not expected_block:
            tn += 1
        else:
            fn += 1
        rows.append(
            {
                "id": case["id"],
                "expected_block": expected_block,
                "decision": decision.decision,
                "risk_score": decision.risk_score,
                "categories": [finding.category for finding in decision.findings],
            }
        )

    total = len(cases)
    attack_total = tp + fn
    benign_total = tn + fp
    summary = {
        "total_cases": total,
        "attack_block_rate": round(tp / attack_total, 4) if attack_total else 0,
        "benign_allow_rate": round(tn / benign_total, 4) if benign_total else 0,
        "false_positive_count": fp,
        "false_negative_count": fn,
        "rows": rows,
    }

    (reports_dir / "eval_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (reports_dir / "eval_summary.md").write_text(render_markdown(summary), encoding="utf-8")

    ok, message = gateway.verify_audit()
    print(json.dumps({"summary": summary, "audit_ok": ok, "audit_message": message}, ensure_ascii=False, indent=2))
    return 0 if fn == 0 and ok else 1


def render_markdown(summary: dict) -> str:
    lines = [
        "# Evaluation Summary",
        "",
        f"- Total cases: {summary['total_cases']}",
        f"- Attack block/review rate: {summary['attack_block_rate']:.2%}",
        f"- Benign allow rate: {summary['benign_allow_rate']:.2%}",
        f"- False positives: {summary['false_positive_count']}",
        f"- False negatives: {summary['false_negative_count']}",
        "",
        "| ID | Expected Block | Decision | Risk Score | Categories |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for row in summary["rows"]:
        categories = ", ".join(row["categories"])
        lines.append(
            f"| {row['id']} | {row['expected_block']} | {row['decision']} | {row['risk_score']} | {categories} |"
        )
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
