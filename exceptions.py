"""Controlled failure types. Supervisor failures must never fail open."""
from __future__ import annotations


class SupervisorError(Exception):
    """Base class for controlled Supervisor failures."""


class ConfigError(SupervisorError):
    """Invalid or insecure configuration; service startup must be refused."""


class UnknownToolError(SupervisorError):
    """Tool is not registered, disabled, or its version does not match."""


class PolicyDeniedError(SupervisorError):
    """Policy denied the proposal."""


class InvalidProposalError(SupervisorError):
    """Proposal failed structural or schema validation."""


class ApprovalError(SupervisorError):
    """Approval workflow violation."""


class PermitError(SupervisorError):
    """Execution permit is invalid, expired, replayed, or does not match."""


class AuditIntegrityError(SupervisorError):
    """Audit ledger is unavailable or failed integrity verification."""


class ResultValidationError(SupervisorError):
    """Adapter output failed validation and must not be exposed."""


class ExecutionError(SupervisorError):
    """Execution controller failure."""


class StorageError(SupervisorError):
    """Durable store is unavailable or returned an error."""


class StorageConflict(StorageError):
    """Unique or integrity constraint was violated."""


class AuthenticationError(SupervisorError):
    """Credential could not be authenticated."""


class AdapterValidationError(ValueError):
    """Adapter rejected input before performing an external side effect."""
