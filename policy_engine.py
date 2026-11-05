"""Deterministic authorization policy. Model output is never a policy authority."""
from __future__ import annotations
from dataclasses import dataclass
from .models import Principal, ToolDefinition, ToolProposal
from .exceptions import PolicyDeniedError

@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    policy_version: str

class PolicyEngine:
    def __init__(self, policy_version: str = "fs-policy-1", *, require_authenticated: bool = True) -> None:
        self.policy_version = policy_version
        self.require_authenticated = require_authenticated

    def evaluate(self, proposal: ToolProposal, definition: ToolDefinition) -> PolicyDecision:
        principal: Principal = proposal.principal
        if self.require_authenticated and not principal.authenticated:
            return PolicyDecision(False, "principal is not authenticated", self.policy_version)
        if proposal.tenant_id != principal.tenant_id:
            return PolicyDecision(False, "tenant scope mismatch", self.policy_version)
        if definition.allowed_roles and not set(principal.roles).intersection(definition.allowed_roles):
            return PolicyDecision(False, "principal role is not allowed", self.policy_version)
        missing = set(definition.required_permissions) - set(principal.permissions)
        if missing:
            return PolicyDecision(False, f"missing permissions: {sorted(missing)}", self.policy_version)
        return PolicyDecision(True, "policy checks passed", self.policy_version)
