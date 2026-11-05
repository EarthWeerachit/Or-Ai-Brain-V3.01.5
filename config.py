"""Environment-backed configuration. Secrets are never stored in source code."""
from __future__ import annotations
from dataclasses import dataclass
import os
from .exceptions import ConfigError

@dataclass(frozen=True)
class SupervisorSettings:
    audit_path: str
    audit_hmac_secret: str
    permit_hmac_secret: str
    odpe_backup_path: str
    odpe_backup_secret: str
    policy_version: str = "fs-policy-1"
    permit_ttl_seconds: int = 60
    approval_ttl_seconds: int = 300
    require_separation_of_duties: bool = True

    @classmethod
    def from_env(cls) -> "SupervisorSettings":
        missing = [name for name in (
            "ORAI_SUPERVISOR_AUDIT_HMAC_SECRET",
            "ORAI_SUPERVISOR_PERMIT_HMAC_SECRET",
            "ORAI_ODPE_SUPERVISOR_BACKUP_SECRET",
        ) if not os.getenv(name)]
        if missing:
            raise ConfigError("missing required Supervisor secret(s): " + ", ".join(missing))
        try:
            settings = cls(
                audit_path=os.getenv("ORAI_SUPERVISOR_AUDIT_PATH", "./logs/function_supervisor.jsonl"),
                audit_hmac_secret=os.environ["ORAI_SUPERVISOR_AUDIT_HMAC_SECRET"],
                permit_hmac_secret=os.environ["ORAI_SUPERVISOR_PERMIT_HMAC_SECRET"],
                odpe_backup_path=os.getenv("ORAI_ODPE_SUPERVISOR_BACKUP_PATH", "./data/odpe_supervisor_backup"),
                odpe_backup_secret=os.environ["ORAI_ODPE_SUPERVISOR_BACKUP_SECRET"],
                policy_version=os.getenv("ORAI_SUPERVISOR_POLICY_VERSION", "fs-policy-1"),
                permit_ttl_seconds=int(os.getenv("ORAI_SUPERVISOR_PERMIT_TTL_SECONDS", "60")),
                approval_ttl_seconds=int(os.getenv("ORAI_SUPERVISOR_APPROVAL_TTL_SECONDS", "300")),
            )
        except (TypeError, ValueError) as exc:
            raise ConfigError("invalid Supervisor environment configuration") from exc
        for name, secret in (
            ("audit HMAC", settings.audit_hmac_secret),
            ("permit HMAC", settings.permit_hmac_secret),
            ("ODPE backup", settings.odpe_backup_secret),
        ):
            if len(secret.encode("utf-8")) < 32:
                raise ConfigError(f"{name} secret must be at least 32 bytes")
        if settings.permit_ttl_seconds < 1 or settings.approval_ttl_seconds < 1:
            raise ConfigError("permit and approval TTL values must be positive")
        return settings
