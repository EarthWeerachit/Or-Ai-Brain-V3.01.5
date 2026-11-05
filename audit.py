"""Append-only JSONL HMAC chain for tamper-evident local audit."""
from __future__ import annotations
import hashlib, hmac, json, os
from pathlib import Path
from threading import RLock
from datetime import datetime, timezone
from uuid import uuid4
from .models import canonical_json
from .validators import redact
from .exceptions import AuditIntegrityError

class AuditLedger:
    """Single-process reference ledger. Multi-process deployments need a DB-backed append transaction."""
    def __init__(self, path: str | Path, hmac_secret: str) -> None:
        if len(hmac_secret.encode()) < 32:
            raise ValueError("audit HMAC secret must be at least 32 bytes")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = hmac_secret.encode()
        self._lock = RLock()
        self._last_hash = self.verify_chain()

    def verify_chain(self) -> str:
        previous = "0" * 64
        if not self.path.exists():
            return previous
        try:
            with self.path.open("rb") as handle:
                for raw in handle:
                    record = json.loads(raw)
                    supplied = record.pop("hmac")
                    if record.get("previous_hash") != previous:
                        raise AuditIntegrityError("audit chain previous_hash mismatch")
                    expected = hmac.new(self._key, canonical_json(record), hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(supplied, expected):
                        raise AuditIntegrityError("audit record HMAC mismatch")
                    previous = hashlib.sha256(canonical_json({**record, "hmac": supplied})).hexdigest()
        except AuditIntegrityError:
            raise
        except Exception as exc:
            raise AuditIntegrityError("audit ledger cannot be verified") from exc
        return previous

    def append(self, event_type: str, request_id: str, details: dict | None = None) -> str:
        with self._lock:
            verified_head = self.verify_chain()
            if verified_head != self._last_hash:
                raise AuditIntegrityError("audit ledger changed since last verified append")
            record = {
                "event_id": str(uuid4()), "event_type": event_type, "request_id": request_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "details": redact(details or {}), "previous_hash": self._last_hash,
            }
            signature = hmac.new(self._key, canonical_json(record), hashlib.sha256).hexdigest()
            complete = {**record, "hmac": signature}
            line = canonical_json(complete) + b"\n"
            with self.path.open("ab") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
            self._last_hash = hashlib.sha256(canonical_json(complete)).hexdigest()
            return record["event_id"]
