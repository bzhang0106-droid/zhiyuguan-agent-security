from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .models import utc_now_iso


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        previous_hash = self._last_hash()
        record = {
            "timestamp": utc_now_iso(),
            "event_type": event_type,
            "previous_hash": previous_hash,
            "payload": payload,
        }
        record["record_hash"] = _stable_hash(record)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        return record

    def verify(self) -> tuple[bool, str]:
        previous = ""
        if not self.path.exists():
            return True, "audit log does not exist yet"
        with self.path.open("r", encoding="utf-8") as handle:
            for index, line in enumerate(handle, start=1):
                record = json.loads(line)
                expected_previous = record.get("previous_hash", "")
                if expected_previous != previous:
                    return False, f"broken previous hash at line {index}"
                recorded_hash = record.pop("record_hash", "")
                actual_hash = _stable_hash(record)
                if recorded_hash != actual_hash:
                    return False, f"broken record hash at line {index}"
                previous = recorded_hash
        return True, "audit hash chain is valid"

    def _last_hash(self) -> str:
        if not self.path.exists():
            return ""
        last = ""
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = line
        if not last:
            return ""
        return json.loads(last).get("record_hash", "")


def _stable_hash(record: dict[str, Any]) -> str:
    encoded = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

