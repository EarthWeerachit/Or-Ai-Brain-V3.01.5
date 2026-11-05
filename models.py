"""Typed data contracts for the Function Supervisor Engine (Python 3.11+)."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping as ABCMapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Mapping

from .exceptions import InvalidProposalError

IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$")
TOOL_ID_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_ISO_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    """Fixed-width UTC timestamp; lexicographic order equals chronological order."""
    if dt.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    return dt.astimezone(timezone.utc).strftime(_ISO_FMT)


def parse_iso(value: str) -> datetime:
    return datetime.strptime(value, _ISO_FMT).replace(tzinfo=timezone.utc)


def canonical_json(value: Any) -> bytes:
    """Canonical JSON used for proposal digests, permits, and integrity checks."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False, default=str,
    ).encode("utf-8")


def deep_freeze(value: Any) -> Any:
    """Recursively freeze proposal data so later caller mutation cannot alter approval."""
    if isinstance(value, ABCMapping):
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise InvalidProposalError("argument object keys must be strings")
            frozen[key] = deep_freeze(item)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(deep_freeze(item) for item in value)
    if isinstance(value, set):
        return tuple(sorted((deep_freeze(item) for item in value), key=repr))
    return value


def deep_thaw(value: Any) -> Any:
    if isinstance(value, ABCMapping):
        return {str(key): deep_thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [deep_thaw(item) for item in value]
    return value


class Decision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    REQUIRE_REVIEW = "REQUIRE_REVIEW"


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ExecutionStatus(StrEnum):
    PROPOSED = "PROPOSED"
    VALIDATING = "VALIDATING"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    AUTHORIZED = "AUTHORIZED"
    EXECUTING = "EXECUTING"
    COMPLETED = "COMPLETED"
    DENIED = "DENIED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


@dataclass(frozen=True)
class Principal:
    """Authenticated identity. Never construct this from model-supplied identity fields."""
    subject_id: str
    tenant_id: str
    roles: tuple[str, ...] = ()
    permissions: tuple[str, ...] = ()
    authenticated: bool = False
    issuer: str = "unknown"

    def __post_init__(self) -> None:
        if not self.subject_id or not self.tenant_id:
            raise ValueError("subject_id and tenant_id are required")
        object.__setattr__(self, "roles", tuple(str(role) for role in self.roles))
        object.__setattr__(self, "permissions", tuple(str(permission) for permission in self.permissions))

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_id": self.subject_id, "tenant_id": self.tenant_id,
            "roles": list(self.roles), "permissions": list(self.permissions),
            "authenticated": self.authenticated, "issuer": self.issuer,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Principal":
        return cls(
            str(data["subject_id"]), str(data["tenant_id"]),
            tuple(data.get("roles", ())), tuple(data.get("permissions", ())),
            bool(data.get("authenticated", False)), str(data.get("issuer", "unknown")),
        )


@dataclass(frozen=True)
class ArgSpec:
    """Strict dependency-free argument schema for a registered Function."""
    name: str
    type: str  # str | int | float | bool
    required: bool = False
    min_value: float | None = None
    max_value: float | None = None
    min_length: int = 0
    max_length: int | None = None
    choices: tuple[Any, ...] = ()

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", self.name):
            raise ValueError(f"invalid argument name: {self.name!r}")
        if self.type not in {"str", "int", "float", "bool"}:
            raise ValueError(f"unsupported argument type: {self.type}")
        if self.min_length < 0 or (self.max_length is not None and self.max_length < self.min_length):
            raise ValueError("invalid string length bounds")
        if self.min_value is not None and self.max_value is not None and self.min_value > self.max_value:
            raise ValueError("min_value exceeds max_value")
        object.__setattr__(self, "choices", tuple(self.choices))

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "type": self.type, "required": self.required,
            "min_value": self.min_value, "max_value": self.max_value,
            "min_length": self.min_length, "max_length": self.max_length,
            "choices": list(self.choices),
        }


@dataclass(frozen=True)
class ToolDefinition:
    tool_id: str
    version: str
    description: str
    required_permissions: tuple[str, ...]
    allowed_roles: tuple[str, ...] = ()
    risk_level: RiskLevel = RiskLevel.MEDIUM
    timeout_seconds: float = 30.0
    requires_approval: bool = False
    external_side_effect: bool = False
    arguments: tuple[ArgSpec, ...] = ()
    max_argument_bytes: int = 64_000
    enabled: bool = True
    category: str = "general"

    def __post_init__(self) -> None:
        if not TOOL_ID_RE.fullmatch(self.tool_id):
            raise ValueError(f"invalid tool_id: {self.tool_id!r}")
        if not VERSION_RE.fullmatch(self.version):
            raise ValueError(f"invalid version (expected MAJOR.MINOR.PATCH): {self.version!r}")
        if not self.required_permissions:
            raise ValueError("a tool must require at least one permission")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if self.max_argument_bytes < 1:
            raise ValueError("max_argument_bytes must be positive")
        argument_names = [argument.name for argument in self.arguments]
        if len(argument_names) != len(set(argument_names)):
            raise ValueError("duplicate argument names")
        object.__setattr__(self, "required_permissions", tuple(self.required_permissions))
        object.__setattr__(self, "allowed_roles", tuple(self.allowed_roles))
        object.__setattr__(self, "arguments", tuple(self.arguments))

    @property
    def allowed_argument_keys(self) -> tuple[str, ...]:
        """Compatibility property for validators and integrations using the earlier model."""
        return tuple(argument.name for argument in self.arguments)

    @property
    def required_argument_keys(self) -> tuple[str, ...]:
        """Compatibility property for validators and integrations using the earlier model."""
        return tuple(argument.name for argument in self.arguments if argument.required)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_id": self.tool_id, "version": self.version, "description": self.description,
            "required_permissions": list(self.required_permissions),
            "allowed_roles": list(self.allowed_roles), "risk_level": self.risk_level.value,
            "timeout_seconds": self.timeout_seconds, "requires_approval": self.requires_approval,
            "external_side_effect": self.external_side_effect,
            "arguments": [argument.to_dict() for argument in self.arguments],
            "allowed_argument_keys": list(self.allowed_argument_keys),
            "required_argument_keys": list(self.required_argument_keys),
            "max_argument_bytes": self.max_argument_bytes, "enabled": self.enabled,
            "category": self.category,
        }


@dataclass(frozen=True)
class ToolProposal:
    request_id: str
    tool_id: str
    tool_version: str
    arguments: Mapping[str, Any]
    principal: Principal
    tenant_id: str
    session_id: str = ""
    conversation_id: str = ""
    idempotency_key: str = ""
    source: str = "reasoning_engine"
    created_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if not IDENTIFIER_RE.fullmatch(self.request_id):
            raise InvalidProposalError("invalid request_id")
        if not isinstance(self.arguments, ABCMapping):
            raise InvalidProposalError("arguments must be an object")
        if self.idempotency_key and not IDENTIFIER_RE.fullmatch(self.idempotency_key):
            raise InvalidProposalError("invalid idempotency_key")
        if not isinstance(self.created_at, datetime) or self.created_at.tzinfo is None:
            raise InvalidProposalError("created_at must be a timezone-aware datetime")
        object.__setattr__(self, "arguments", deep_freeze(dict(self.arguments)))

    def arguments_copy(self) -> dict[str, Any]:
        return deep_thaw(self.arguments)

    def digest(self) -> str:
        """Bind approval/permit to operation and identity; live permissions are re-evaluated."""
        payload = {
            "request_id": self.request_id, "tool_id": self.tool_id,
            "tool_version": self.tool_version, "arguments": self.arguments_copy(),
            "principal": {
                "subject_id": self.principal.subject_id,
                "tenant_id": self.principal.tenant_id,
                "issuer": self.principal.issuer,
            },
            "tenant_id": self.tenant_id, "session_id": self.session_id,
            "conversation_id": self.conversation_id, "idempotency_key": self.idempotency_key,
            "source": self.source,
        }
        return hashlib.sha256(canonical_json(payload)).hexdigest()

    def operation_digest(self) -> str:
        """Operation identity for idempotency, independent of the request_id."""
        payload = {
            "tool_id": self.tool_id, "tool_version": self.tool_version,
            "arguments": self.arguments_copy(), "tenant_id": self.tenant_id,
            "subject_id": self.principal.subject_id,
            "issuer": self.principal.issuer,
        }
        return hashlib.sha256(canonical_json(payload)).hexdigest()

    def to_storage(self) -> str:
        return canonical_json({
            "request_id": self.request_id, "tool_id": self.tool_id,
            "tool_version": self.tool_version, "arguments": self.arguments_copy(),
            "principal": self.principal.to_dict(), "tenant_id": self.tenant_id,
            "session_id": self.session_id, "conversation_id": self.conversation_id,
            "idempotency_key": self.idempotency_key, "source": self.source,
            "created_at": iso(self.created_at),
        }).decode("utf-8")

    @classmethod
    def from_storage(cls, raw: str) -> "ToolProposal":
        data = json.loads(raw)
        return cls(
            data["request_id"], data["tool_id"], data["tool_version"], data["arguments"],
            Principal.from_dict(data["principal"]), data["tenant_id"],
            data.get("session_id", ""), data.get("conversation_id", ""),
            data.get("idempotency_key", ""), data.get("source", "reasoning_engine"),
            parse_iso(data["created_at"]),
        )


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    level: RiskLevel
    reasons: tuple[str, ...]

    def __post_init__(self) -> None:
        if not 0 <= self.score <= 100:
            raise ValueError("risk score must be in [0, 100]")
        object.__setattr__(self, "reasons", tuple(self.reasons))


@dataclass(frozen=True)
class SupervisorDecision:
    decision: Decision
    request_id: str
    tool_id: str
    reason: str
    risk: RiskAssessment | None = None
    approval_id: str | None = None
    permit_token: str | None = None


@dataclass(frozen=True)
class ExecutionResult:
    request_id: str
    tool_id: str
    status: ExecutionStatus
    output: Any = None
    error_code: str | None = None
    error_message: str | None = None
    result_digest: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id, "tool_id": self.tool_id,
            "status": self.status.value, "output": self.output,
            "error_code": self.error_code, "error_message": self.error_message,
            "result_digest": self.result_digest,
            "started_at": iso(self.started_at) if self.started_at else None,
            "finished_at": iso(self.finished_at) if self.finished_at else None,
        }


@dataclass(frozen=True)
class ApprovalRequest:
    approval_id: str
    request_id: str
    proposal_digest: str
    requested_by: str
    expires_at: datetime
    status: str = "PENDING"
    approved_by: str | None = None
    kind: str = "APPROVAL"
    tenant_id: str = ""
    tool_id: str = ""


@dataclass(frozen=True)
class ExecutionPermit:
    permit_id: str
    request_id: str
    proposal_digest: str
    tool_id: str
    tool_version: str
    tenant_id: str
    subject_id: str
    policy_version: str
    expires_at: datetime
    nonce: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "permit_id": self.permit_id, "request_id": self.request_id,
            "proposal_digest": self.proposal_digest, "tool_id": self.tool_id,
            "tool_version": self.tool_version, "tenant_id": self.tenant_id,
            "subject_id": self.subject_id, "policy_version": self.policy_version,
            "expires_at": iso(self.expires_at), "nonce": self.nonce,
        }
