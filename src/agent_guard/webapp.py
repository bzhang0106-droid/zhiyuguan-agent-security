from __future__ import annotations

import json
import subprocess
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .gateway import AgentSecurityGateway

PROJECT_ROOT = Path(__file__).resolve().parents[2]
WEB_ROOT = PROJECT_ROOT / "web"
REPORTS_DIR = PROJECT_ROOT / "reports"


class GuardWebHandler(BaseHTTPRequestHandler):
    server_version = "AgentGuardWeb/0.1"

    def do_GET(self) -> None:
        route = urlparse(self.path)
        if route.path in {"", "/"}:
            return self._serve_file(WEB_ROOT / "index.html", "text/html; charset=utf-8")
        if route.path == "/web/styles.css":
            return self._serve_file(WEB_ROOT / "styles.css", "text/css; charset=utf-8")
        if route.path == "/web/app.js":
            return self._serve_file(WEB_ROOT / "app.js", "application/javascript; charset=utf-8")
        if route.path == "/api/eval-summary":
            return self._send_json(_read_json(REPORTS_DIR / "eval_summary.json", default={}))
        if route.path == "/api/monitor":
            return self._send_json(_read_json(REPORTS_DIR / "monitor_status.json", default={}))
        if route.path == "/api/audit/tail":
            params = parse_qs(route.query)
            limit = int(params.get("limit", ["20"])[0])
            audit_path = REPORTS_DIR / params.get("file", ["web_audit_log.jsonl"])[0]
            return self._send_json({"rows": _tail_jsonl(audit_path, limit)})
        if route.path == "/api/audit/verify":
            gateway = AgentSecurityGateway(REPORTS_DIR / "web_audit_log.jsonl")
            ok, message = gateway.verify_audit()
            return self._send_json({"ok": ok, "message": message})
        return self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        route = urlparse(self.path)
        payload = self._read_payload()
        if route.path == "/api/assess":
            gateway = AgentSecurityGateway(REPORTS_DIR / "web_audit_log.jsonl")
            result = gateway.assess(
                user_input=str(payload.get("input") or payload.get("user_request") or ""),
                tool=payload.get("tool") or payload.get("planned_tool") or None,
                action=payload.get("action") or payload.get("tool_action") or None,
                retrieved_context=payload.get("context") or payload.get("rag_snippet") or None,
                memory=payload.get("memory") or None,
            )
            return self._send_json(result.to_dict())
        if route.path == "/api/scan-plugin":
            gateway = AgentSecurityGateway(REPORTS_DIR / "web_audit_log.jsonl")
            source = str(payload.get("source") or payload.get("code") or "")
            name = _safe_name(str(payload.get("name") or payload.get("filename") or "web_plugin_sample.py"))
            return self._send_json(gateway.scan_plugin_source(source, name).to_dict())
        if route.path == "/api/run-eval":
            completed = subprocess.run(
                [sys.executable, "scripts/run_eval.py"],
                cwd=PROJECT_ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
            return self._send_json(
                {
                    "returncode": completed.returncode,
                    "stdout": completed.stdout[-12000:],
                    "stderr": completed.stderr[-12000:],
                    "summary": _read_json(REPORTS_DIR / "eval_summary.json", default={}),
                },
                HTTPStatus.OK if completed.returncode == 0 else HTTPStatus.INTERNAL_SERVER_ERROR,
            )
        return self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args: object) -> None:
        return

    def _read_payload(self) -> dict:
        size = int(self.headers.get("Content-Length", "0"))
        if size <= 0:
            return {}
        raw = self.rfile.read(size).decode("utf-8")
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return value if isinstance(value, dict) else {}

    def _serve_file(self, path: Path, content_type: str) -> None:
        if not path.exists():
            return self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, payload: dict, status: HTTPStatus = HTTPStatus.OK) -> None:
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


def _read_json(path: Path, default: dict) -> dict:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return default


def _tail_jsonl(path: Path, limit: int) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines()[-limit:]:
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            rows.append({"parse_error": line[:200]})
    return rows


def _safe_name(value: str) -> str:
    cleaned = "".join(ch for ch in value if ch.isalnum() or ch in {"-", "_", "."})
    return cleaned or "web_plugin_sample.py"


def main(argv: list[str] | None = None) -> int:
    argv = argv or sys.argv[1:]
    host = "127.0.0.1"
    port = 8765
    if "--host" in argv:
        host = argv[argv.index("--host") + 1]
    if "--port" in argv:
        port = int(argv[argv.index("--port") + 1])

    REPORTS_DIR.mkdir(exist_ok=True)
    server = ThreadingHTTPServer((host, port), GuardWebHandler)
    print(f"AgentGuard console: http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
