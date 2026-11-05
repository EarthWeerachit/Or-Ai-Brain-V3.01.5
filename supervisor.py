"""The only supported path from model/tool proposals to real tool execution."""
from __future__ import annotations
from .models import ToolProposal, Decision, SupervisorDecision, ExecutionResult, ExecutionStatus
from .registry import ToolRegistry
from .validators import validate_proposal
from .policy_engine import PolicyEngine
from .risk_engine import RiskEngine
from .approval import ApprovalService
from .permit import PermitService
from .executor import ExecutionController
from .audit import AuditLedger
from .exceptions import AuditIntegrityError, SupervisorError

class FunctionSupervisor:
    def __init__(self, registry: ToolRegistry, policy: PolicyEngine, risk: RiskEngine,
                 approvals: ApprovalService, permits: PermitService,
                 executor: ExecutionController, audit: AuditLedger) -> None:
        self.registry, self.policy, self.risk = registry, policy, risk
        self.approvals, self.permits, self.executor, self.audit = approvals, permits, executor, audit

    def authorize(self, proposal: ToolProposal) -> SupervisorDecision:
        try:
            self.audit.append("TOOL_PROPOSED", proposal.request_id,
                              {"tool_id": proposal.tool_id, "proposal_digest": proposal.digest()})
            definition = self.registry.get(proposal.tool_id)
            validate_proposal(proposal, definition)
            self.audit.append("TOOL_VALIDATED", proposal.request_id, {"tool_id": proposal.tool_id})
            policy = self.policy.evaluate(proposal, definition)
            self.audit.append("POLICY_EVALUATED", proposal.request_id,
                              {"allowed": policy.allowed, "reason": policy.reason, "policy_version": policy.policy_version})
            if not policy.allowed:
                self.audit.append("POLICY_DENIED", proposal.request_id, {"reason": policy.reason})
                return SupervisorDecision(Decision.DENY, proposal.request_id, proposal.tool_id, policy.reason)
            risk = self.risk.assess(proposal, definition)
            self.audit.append("RISK_ASSESSED", proposal.request_id,
                              {"score": risk.score, "level": risk.level.value, "reasons": list(risk.reasons)})
            approval_required = definition.requires_approval or risk.level.value in {"HIGH", "CRITICAL"}
            if risk.level.value == "CRITICAL":
                approval = self.approvals.request(proposal, kind="REVIEW")
                self.audit.append("REVIEW_REQUIRED", proposal.request_id, {"approval_id": approval.approval_id})
                return SupervisorDecision(Decision.REQUIRE_REVIEW, proposal.request_id, proposal.tool_id,
                                          "critical risk requires reviewer approval", risk, approval.approval_id)
            if approval_required:
                approval = self.approvals.request(proposal)
                self.audit.append("APPROVAL_REQUESTED", proposal.request_id, {"approval_id": approval.approval_id})
                return SupervisorDecision(Decision.REQUIRE_APPROVAL, proposal.request_id, proposal.tool_id,
                                          "explicit approval required", risk, approval.approval_id)
            token = self.permits.issue(proposal, policy.policy_version)
            self.audit.append("EXECUTION_AUTHORIZED", proposal.request_id, {"tool_id": proposal.tool_id})
            return SupervisorDecision(Decision.ALLOW, proposal.request_id, proposal.tool_id,
                                      "authorized", risk, permit_token=token)
        except AuditIntegrityError:
            return SupervisorDecision(Decision.DENY, proposal.request_id, proposal.tool_id,
                                      "audit integrity unavailable; fail closed")
        except SupervisorError as exc:
            self.audit.append("SUPERVISOR_DENIED", proposal.request_id, {"error": str(exc)})
            return SupervisorDecision(Decision.DENY, proposal.request_id, proposal.tool_id, str(exc))

    def approve(self, proposal: ToolProposal, approval_id: str, approver) -> SupervisorDecision:
        try:
            definition = self.registry.get(proposal.tool_id)
            validate_proposal(proposal, definition)
            if self.risk.assess(proposal, definition).level.value == "CRITICAL":
                return SupervisorDecision(Decision.REQUIRE_REVIEW, proposal.request_id, proposal.tool_id,
                                          "critical risk must use privileged review, not ordinary approval")
            approval = self.approvals.approve(approval_id, approver, proposal)
            policy = self.policy.evaluate(proposal, definition)
            if not policy.allowed:
                self.audit.append("POLICY_DENIED_AFTER_APPROVAL", proposal.request_id, {"reason": policy.reason})
                return SupervisorDecision(Decision.DENY, proposal.request_id, proposal.tool_id, policy.reason)
            risk = self.risk.assess(proposal, definition)
            if risk.level.value == "CRITICAL":
                self.audit.append("REVIEW_REQUIRED", proposal.request_id, {"reason": "critical risk remains blocked from ordinary approval"})
                return SupervisorDecision(Decision.REQUIRE_REVIEW, proposal.request_id, proposal.tool_id,
                                          "critical risk requires privileged review")
            token = self.permits.issue(proposal, policy.policy_version)
            self.audit.append("APPROVAL_GRANTED", proposal.request_id,
                              {"approval_id": approval_id, "approved_by": approver.subject_id})
            self.audit.append("EXECUTION_AUTHORIZED", proposal.request_id, {"tool_id": proposal.tool_id})
            return SupervisorDecision(Decision.ALLOW, proposal.request_id, proposal.tool_id,
                                      "approved and authorized", risk,
                                      approval_id=approval_id, permit_token=token)
        except Exception as exc:
            self.audit.append("APPROVAL_FAILED", proposal.request_id, {"error": str(exc)})
            return SupervisorDecision(Decision.DENY, proposal.request_id, proposal.tool_id, str(exc))

    def approve_pending(self, approval_id: str, approver) -> SupervisorDecision:
        """Approve the original server-stored proposal; the API caller cannot rewrite it."""
        proposal = self.approvals.get_proposal(approval_id)
        return self.approve(proposal, approval_id, approver)

    def reject_pending(self, approval_id: str, approver) -> SupervisorDecision:
        proposal = self.approvals.get_proposal(approval_id)
        try:
            rejected = self.approvals.reject(approval_id, approver)
            self.audit.append("APPROVAL_REJECTED", proposal.request_id,
                              {"approval_id": approval_id, "rejected_by": approver.subject_id})
            return SupervisorDecision(Decision.DENY, proposal.request_id, proposal.tool_id,
                                      "approval rejected", approval_id=approval_id)
        except Exception as exc:
            self.audit.append("APPROVAL_REJECTION_FAILED", proposal.request_id, {"error": str(exc)})
            return SupervisorDecision(Decision.DENY, proposal.request_id, proposal.tool_id, str(exc))

    def review_pending(self, approval_id: str, reviewer) -> SupervisorDecision:
        """Privileged-review the exact proposal retained by the approval service."""
        proposal = self.approvals.get_proposal(approval_id)
        return self.review(proposal, approval_id, reviewer)

    def review(self, proposal: ToolProposal, approval_id: str, reviewer) -> SupervisorDecision:
        """Privileged review path for critical-risk proposals; policy still has final veto."""
        try:
            definition = self.registry.get(proposal.tool_id)
            validate_proposal(proposal, definition)
            approval = self.approvals.approve(approval_id, reviewer, proposal,
                                             required_permission="supervisor:review")
            policy = self.policy.evaluate(proposal, definition)
            if not policy.allowed:
                self.audit.append("POLICY_DENIED_AFTER_REVIEW", proposal.request_id, {"reason": policy.reason})
                return SupervisorDecision(Decision.DENY, proposal.request_id, proposal.tool_id, policy.reason)
            token = self.permits.issue(proposal, policy.policy_version)
            self.audit.append("PRIVILEGED_REVIEW_GRANTED", proposal.request_id,
                              {"approval_id": approval_id, "reviewed_by": reviewer.subject_id})
            self.audit.append("EXECUTION_AUTHORIZED", proposal.request_id, {"tool_id": proposal.tool_id})
            return SupervisorDecision(Decision.ALLOW, proposal.request_id, proposal.tool_id,
                                      "privileged review granted", self.risk.assess(proposal, definition),
                                      approval_id=approval_id, permit_token=token)
        except Exception as exc:
            self.audit.append("PRIVILEGED_REVIEW_FAILED", proposal.request_id, {"error": str(exc)})
            return SupervisorDecision(Decision.DENY, proposal.request_id, proposal.tool_id, str(exc))

    async def execute(self, proposal: ToolProposal, permit_token: str) -> ExecutionResult:
        # Re-check live policy at execution time; a changed policy invalidates old authorization.
        definition = self.registry.get(proposal.tool_id)
        validate_proposal(proposal, definition)
        policy = self.policy.evaluate(proposal, definition)
        if not policy.allowed:
            self.audit.append("POLICY_DENIED_AT_EXECUTION", proposal.request_id, {"reason": policy.reason})
            return ExecutionResult(proposal.request_id, proposal.tool_id, ExecutionStatus.DENIED,
                                   error_code="POLICY_DENIED", error_message=policy.reason)
        # Audit must be writable and intact before any side effect begins.
        self.audit.append("EXECUTION_STARTED", proposal.request_id, {"tool_id": proposal.tool_id})
        result = await self.executor.execute(proposal, definition, permit_token, policy.policy_version)
        self.audit.append("EXECUTION_COMPLETED" if result.status == ExecutionStatus.COMPLETED else "EXECUTION_FAILED",
                          proposal.request_id, {"tool_id": proposal.tool_id, "status": result.status.value,
                          "error_code": result.error_code, "result_digest": result.result_digest})
        if result.status == ExecutionStatus.COMPLETED:
            self.audit.append("RESULT_VALIDATED", proposal.request_id, {"result_digest": result.result_digest})
        return result
