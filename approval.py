"""In-memory approval workflow for the reference build. Replace with durable storage in production."""
from __future__ import annotations
from datetime import timedelta
from threading import RLock
from uuid import uuid4
from .models import ApprovalRequest, Principal, ToolProposal, utc_now
from .exceptions import ApprovalError

class ApprovalService:
    def __init__(self, ttl_seconds: int = 300, *, require_separation_of_duties: bool = True) -> None:
        self.ttl_seconds = ttl_seconds
        self.require_separation_of_duties = require_separation_of_duties
        self._lock = RLock()
        self._items: dict[str, ApprovalRequest] = {}
        self._proposals: dict[str, ToolProposal] = {}

    def request(self, proposal: ToolProposal, *, kind: str = "APPROVAL") -> ApprovalRequest:
        if kind not in {"APPROVAL", "REVIEW"}:
            raise ApprovalError("unsupported approval request kind")
        item = ApprovalRequest(
            approval_id=str(uuid4()), request_id=proposal.request_id,
            proposal_digest=proposal.digest(), requested_by=proposal.principal.subject_id,
            expires_at=utc_now() + timedelta(seconds=self.ttl_seconds),
            kind=kind, tenant_id=proposal.tenant_id, tool_id=proposal.tool_id,
        )
        with self._lock:
            self._items[item.approval_id] = item
            self._proposals[item.approval_id] = proposal
        return item


    def get_proposal(self, approval_id: str) -> ToolProposal:
        with self._lock:
            proposal = self._proposals.get(approval_id)
        if proposal is None:
            raise ApprovalError("proposal for approval request not found")
        return proposal

    def approve(self, approval_id: str, approver: Principal, proposal: ToolProposal, *, required_permission: str = "supervisor:approve") -> ApprovalRequest:
        with self._lock:
            item = self._items.get(approval_id)
            if item is None or item.status != "PENDING":
                raise ApprovalError("approval request missing or not pending")
            if utc_now() >= item.expires_at:
                raise ApprovalError("approval request expired")
            if item.proposal_digest != proposal.digest() or item.request_id != proposal.request_id:
                raise ApprovalError("approval does not match exact proposal")
            expected_kind = "REVIEW" if required_permission == "supervisor:review" else "APPROVAL"
            if item.kind != expected_kind:
                raise ApprovalError("approval request kind does not match authorization path")
            if item.tenant_id and item.tenant_id != proposal.tenant_id:
                raise ApprovalError("approval tenant scope mismatch")
            if item.tool_id and item.tool_id != proposal.tool_id:
                raise ApprovalError("approval tool scope mismatch")
            if not approver.authenticated or required_permission not in approver.permissions:
                raise ApprovalError(f"approver lacks {required_permission}")
            if self.require_separation_of_duties and approver.subject_id == item.requested_by:
                raise ApprovalError("requester cannot approve their own request")
            updated = ApprovalRequest(
                item.approval_id, item.request_id, item.proposal_digest,
                item.requested_by, item.expires_at, "APPROVED", approver.subject_id,
                item.kind, item.tenant_id, item.tool_id,
            )
            self._items[approval_id] = updated
            return updated

    def reject(self, approval_id: str, approver: Principal) -> ApprovalRequest:
        with self._lock:
            item = self._items.get(approval_id)
            if item is None or item.status != "PENDING":
                raise ApprovalError("approval request missing or not pending")
            required_permission = "supervisor:review" if item.kind == "REVIEW" else "supervisor:approve"
            if not approver.authenticated or required_permission not in approver.permissions:
                raise ApprovalError(f"approver lacks {required_permission}")
            if self.require_separation_of_duties and approver.subject_id == item.requested_by:
                raise ApprovalError("requester cannot reject their own request")
            updated = ApprovalRequest(
                item.approval_id, item.request_id, item.proposal_digest,
                item.requested_by, item.expires_at, "REJECTED", approver.subject_id,
                item.kind, item.tenant_id, item.tool_id,
            )
            self._items[approval_id] = updated
            return updated
