from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def run_command(args: list[str]) -> dict:
    completed = subprocess.run(
        args,
        cwd=PROJECT_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    return {
        "command": " ".join(args),
        "returncode": completed.returncode,
        "stdout": completed.stdout[-6000:],
        "stderr": completed.stderr[-6000:],
    }


def main() -> int:
    reports = PROJECT_ROOT / "reports"
    reports.mkdir(exist_ok=True)
    results = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "checks": [],
    }

    results["checks"].append(run_command([PYTHON, "scripts/run_eval.py"]))
    results["checks"].append(
        run_command(
            [
                PYTHON,
                "-m",
                "src.agent_guard.cli",
                "--audit-log",
                "reports/monitor_scan_audit_log.jsonl",
                "scan-plugin",
                "data/plugin_samples/unsafe_plugin.py",
            ]
        )
    )
    results["checks"].append(
        run_command(
            [
                PYTHON,
                "-m",
                "src.agent_guard.cli",
                "--audit-log",
                "reports/monitor_scan_audit_log.jsonl",
                "verify-audit",
            ]
        )
    )

    ok = all(check["returncode"] in (0, 2) for check in results["checks"])
    # scan-plugin returns 2 for an intentional block decision.
    verify = results["checks"][-1]
    if verify["returncode"] != 0:
        ok = False
    results["ok"] = ok

    output = reports / "monitor_status.json"
    output.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": ok, "output": str(output)}, ensure_ascii=False, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

