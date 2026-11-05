"""Strict proposal, argument-schema, output validation and audit redaction helpers."""
from __future__ import annotations

import hashlib
from typing import Any, Mapping

from .models import ArgSpec, ToolDefinition, ToolProposal, canonical_json
from .exceptions import InvalidProposalError, ResultValidationError

SENSITIVE_KEYS = {"password", "secret", "token", "api_key", "authorization", "credential"}


def _validate_argument_value(spec: ArgSpec, value: Any) -> None:
    expected = spec.type
    valid = False
    if expected == "str":
        valid = isinstance(value, str)
    elif expected == "bool":
        valid = isinstance(value, bool)
    elif expected == "int":
        valid = isinstance(value, int) and not isinstance(value, bool)
    elif expected == "float":
        valid = isinstance(value, (int, float)) and not isinstance(value, bool)

    if not valid:
        raise InvalidProposalError(f"argument '{spec.name}' must be {expected}")

    if expected == "str":
        if len(value) < spec.min_length:
            raise InvalidProposalError(f"argument '{spec.name}' is shorter than minimum length")
        if spec.max_length is not None and len(value) > spec.max_length:
            raise InvalidProposalError(f"argument '{spec.name}' exceeds maximum length")
    elif expected in {"int", "float"}:
        if spec.min_value is not None and value < spec.min_value:
            raise InvalidProposalError(f"argument '{spec.name}' is below minimum value")
        if spec.max_value is not None and value > spec.max_value:
            raise InvalidProposalError(f"argument '{spec.name}' exceeds maximum value")

    if spec.choices and value not in spec.choices:
        raise InvalidProposalError(f"argument '{spec.name}' is not an allowed choice")


def validate_proposal(proposal: ToolProposal, definition: ToolDefinition) -> None:
    if not proposal.request_id or not proposal.tool_id:
        raise InvalidProposalError("request_id and tool_id are required")
    if proposal.tool_id != definition.tool_id or proposal.tool_version != definition.version:
        raise InvalidProposalError("tool identity/version mismatch")
    if proposal.tenant_id != proposal.principal.tenant_id:
        raise InvalidProposalError("tenant scope mismatch")
    if not isinstance(proposal.arguments, Mapping):
        raise InvalidProposalError("arguments must be an object")

    keys = set(proposal.arguments)
    unknown = keys - set(definition.allowed_argument_keys)
    missing = set(definition.required_argument_keys) - keys
    if unknown:
        raise InvalidProposalError(f"unknown argument keys: {sorted(unknown)}")
    if missing:
        raise InvalidProposalError(f"missing argument keys: {sorted(missing)}")

    specs = {spec.name: spec for spec in definition.arguments}
    for name, value in proposal.arguments.items():
        _validate_argument_value(specs[name], value)

    try:
        size = len(canonical_json(proposal.arguments_copy()))
    except (TypeError, ValueError) as exc:
        raise InvalidProposalError("arguments must contain finite JSON-compatible values") from exc
    if size > definition.max_argument_bytes:
        raise InvalidProposalError("arguments exceed configured size limit")


def validate_output(output: Any, max_bytes: int = 2_000_000) -> str:
    try:
        encoded = canonical_json(output)
    except Exception as exc:
        raise ResultValidationError("output is not JSON serializable") from exc
    if len(encoded) > max_bytes:
        raise ResultValidationError("output exceeds configured size limit")
    return hashlib.sha256(encoded).hexdigest()


def redact(value: Any, key: str = "") -> Any:
    """Redact obvious secret fields before writing diagnostic audit metadata."""
    lowered = key.lower()
    if lowered in SENSITIVE_KEYS or any(part in lowered for part in ("api_key", "password", "secret", "token")):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str) and len(value) > 500:
        return value[:100] + "...[TRUNCATED]"
    return value
