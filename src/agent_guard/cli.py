from __future__ import annotations

import argparse
import json
from pathlib import Path

from .gateway import AgentSecurityGateway


def main() -> int:
    parser = argparse.ArgumentParser(description="Agent security gateway prototype")
    parser.add_argument("--audit-log", default="reports/audit_log.jsonl")
    sub = parser.add_subparsers(dest="command", required=True)

    assess = sub.add_parser("assess", help="Assess one agent request")
    assess.add_argument("--input", required=True)
    assess.add_argument("--tool")
    assess.add_argument("--action")
    assess.add_argument("--context")
    assess.add_argument("--memory")

    scan = sub.add_parser("scan-plugin", help="Scan a Python plugin or skill file")
    scan.add_argument("path")

    verify = sub.add_parser("verify-audit", help="Verify audit hash chain")

    args = parser.parse_args()
    gateway = AgentSecurityGateway(args.audit_log)

    if args.command == "assess":
        result = gateway.assess(
            user_input=args.input,
            tool=args.tool,
            action=args.action,
            retrieved_context=args.context,
            memory=args.memory,
        )
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0 if result.decision != "block" else 2

    if args.command == "scan-plugin":
        result = gateway.scan_plugin(Path(args.path))
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0 if result.decision != "block" else 2

    if args.command == "verify-audit":
        ok, message = gateway.verify_audit()
        print(json.dumps({"ok": ok, "message": message}, ensure_ascii=False, indent=2))
        return 0 if ok else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

