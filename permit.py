"""HMAC-signed, expiring, one-time execution permits."""
from __future__ import annotations
import base64, hashlib, hmac, json
from datetime import datetime, timedelta, timezone
from threading import RLock
from uuid import uuid4
from .models import ExecutionPermit, ToolProposal, canonical_json, parse_iso, utc_now
from .exceptions import PermitError

class PermitService:
    def __init__(self, secret: str, ttl_seconds: int = 60) -> None:
        if len(secret.encode()) < 32:
            raise ValueError("permit secret must be at least 32 bytes")
        self._key = secret.encode()
        self.ttl_seconds = ttl_seconds
        self._lock = RLock()
        self._issued: set[str] = set()
        self._consumed: set[str] = set()

    def issue(self, proposal: ToolProposal, policy_version: str) -> str:
        permit = ExecutionPermit(str(uuid4()), proposal.request_id, proposal.digest(), proposal.tool_id,
                                 proposal.tool_version, proposal.tenant_id, proposal.principal.subject_id,
                                 policy_version, utc_now() + timedelta(seconds=self.ttl_seconds), str(uuid4()))
        payload = canonical_json(permit.to_dict())
        signature = hmac.new(self._key, payload, hashlib.sha256).digest()
        token = base64.urlsafe_b64encode(payload).decode().rstrip("=") + "." + base64.urlsafe_b64encode(signature).decode().rstrip("=")
        with self._lock:
            self._issued.add(permit.permit_id)
        return token

    def verify_and_consume(self, token: str, proposal: ToolProposal, expected_policy_version: str | None = None) -> ExecutionPermit:
        try:
            body_part, sig_part = token.split(".", 1)
            body = base64.urlsafe_b64decode(body_part + "=" * (-len(body_part) % 4))
            signature = base64.urlsafe_b64decode(sig_part + "=" * (-len(sig_part) % 4))
        except Exception as exc:
            raise PermitError("malformed permit") from exc
        expected = hmac.new(self._key, body, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise PermitError("invalid permit signature")
        try:
            data = json.loads(body)
            permit = ExecutionPermit(data["permit_id"], data["request_id"], data["proposal_digest"],
                data["tool_id"], data["tool_version"], data["tenant_id"], data["subject_id"],
                data["policy_version"], parse_iso(data["expires_at"]), data["nonce"])
        except Exception as exc:
            raise PermitError("invalid permit payload") from exc
        if utc_now() >= permit.expires_at:
            raise PermitError("permit expired")
        if expected_policy_version is not None and permit.policy_version != expected_policy_version:
            raise PermitError("permit policy version is stale")
        if (permit.request_id != proposal.request_id or permit.proposal_digest != proposal.digest()
            or permit.tool_id != proposal.tool_id or permit.tool_version != proposal.tool_version
            or permit.tenant_id != proposal.tenant_id or permit.subject_id != proposal.principal.subject_id):
            raise PermitError("permit does not match proposal")
        with self._lock:
            if permit.permit_id not in self._issued or permit.permit_id in self._consumed:
                raise PermitError("permit unknown or already consumed")
            self._consumed.add(permit.permit_id)
        return permit
