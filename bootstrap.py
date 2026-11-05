"""Composition root. Inject safe generator backends from the existing Safe Pipeline."""
from __future__ import annotations
from pathlib import Path
from typing import Any, Callable
from .audit import AuditLedger
from .approval import ApprovalService
from .config import SupervisorSettings
from .executor import ExecutionController
from .permit import PermitService
from .policy_engine import PolicyEngine
from .registry import ToolRegistry
from .risk_engine import RiskEngine
from .supervisor import FunctionSupervisor
from .generators.registration import register_generator_tools
from odpe_v5.supervisor_backup import SupervisorODPEBackup


def build_supervisor(*, video_submitter: Callable[[dict, dict], Any],
                     image_generator: Callable[[dict, dict], Any],
                     settings: SupervisorSettings | None = None) -> tuple[FunctionSupervisor, SupervisorODPEBackup]:
    settings = settings or SupervisorSettings.from_env()
    registry = ToolRegistry()
    permits = PermitService(settings.permit_hmac_secret, settings.permit_ttl_seconds)
    executor = ExecutionController(permits)
    register_generator_tools(registry, executor, video_submitter=video_submitter,
                             image_generator=image_generator)
    audit = AuditLedger(settings.audit_path, settings.audit_hmac_secret)
    policy = PolicyEngine(settings.policy_version)
    approvals = ApprovalService(settings.approval_ttl_seconds,
                                 require_separation_of_duties=settings.require_separation_of_duties)
    supervisor = FunctionSupervisor(registry, policy, RiskEngine(), approvals, permits, executor, audit)
    backup = SupervisorODPEBackup(settings.odpe_backup_path, settings.odpe_backup_secret)
    backup.create_snapshot(registry.snapshot(), settings.policy_version,
                           {"mode": "default", "default_decision": "DENY"})
    return supervisor, backup
