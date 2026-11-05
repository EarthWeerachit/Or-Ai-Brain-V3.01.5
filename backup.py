"""ODPE V5 signed backup of Supervisor registry/policy snapshots.

This is a recovery and integrity-check path only. It is NEVER an execution engine,
never issues execution permits, and never bypasses the live Function Supervisor.
"""
from __future__ import annotations
import hashlib, hmac, json, os, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()

class BackupVerificationError(Exception):
    pass

class SupervisorODPEBackup:
    def __init__(self, directory: str | Path, signing_secret: str) -> None:
        if len(signing_secret.encode()) < 32:
            raise ValueError("ODPE backup signing secret must be at least 32 bytes")
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self._key = signing_secret.encode()

    def create_snapshot(self, registry_snapshot: list[dict], policy_version: str,
                        policy_document: dict | None = None) -> Path:
        body = {
            "schema_version": 1,
            "backup_id": str(uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "source": "or_ai_brain.function_supervisor",
            "policy_version": policy_version,
            "registry": registry_snapshot,
            "policy_document": policy_document or {},
            "notice": "backup-only; not an execution authority",
        }
        checksum = hashlib.sha256(_canonical(body)).hexdigest()
        signature = hmac.new(self._key, _canonical({"body": body, "checksum": checksum}), hashlib.sha256).hexdigest()
        envelope = {"body": body, "checksum": checksum, "signature": signature}
        destination = self.directory / f"supervisor-{body['backup_id']}.json"
        fd, temp_name = tempfile.mkstemp(prefix=".supervisor-", suffix=".tmp", dir=self.directory)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(_canonical(envelope) + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, destination)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
        return destination

    def verify_snapshot(self, path: str | Path, *, expected_policy_version: str | None = None,
                        max_age_seconds: int = 86_400) -> dict:
        try:
            envelope = json.loads(Path(path).read_text(encoding="utf-8"))
            body = envelope["body"]
            checksum = hashlib.sha256(_canonical(body)).hexdigest()
            if not hmac.compare_digest(checksum, envelope["checksum"]):
                raise BackupVerificationError("ODPE backup checksum mismatch")
            expected_sig = hmac.new(self._key, _canonical({"body": body, "checksum": checksum}), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_sig, envelope["signature"]):
                raise BackupVerificationError("ODPE backup signature mismatch")
            created = datetime.fromisoformat(body["created_at"])
            age = (datetime.now(timezone.utc) - created).total_seconds()
            if age < -60 or age > max_age_seconds:
                raise BackupVerificationError("ODPE backup is outside permitted freshness window")
            if expected_policy_version and body["policy_version"] != expected_policy_version:
                raise BackupVerificationError("ODPE backup policy version is stale")
            if body.get("notice") != "backup-only; not an execution authority":
                raise BackupVerificationError("ODPE backup authority marker invalid")
            return body
        except BackupVerificationError:
            raise
        except Exception as exc:
            raise BackupVerificationError("ODPE backup cannot be verified") from exc

    def latest_verified(self, *, expected_policy_version: str, max_age_seconds: int = 86_400) -> dict:
        candidates = sorted(self.directory.glob("supervisor-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for candidate in candidates:
            try:
                return self.verify_snapshot(candidate, expected_policy_version=expected_policy_version,
                                            max_age_seconds=max_age_seconds)
            except BackupVerificationError:
                continue
        raise BackupVerificationError("no compatible verified Supervisor backup available")
