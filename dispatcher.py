"""Tool-calling facade. No adapter is exposed to the Reasoning Engine."""
from __future__ import annotations
from .models import ToolProposal, SupervisorDecision, ExecutionResult, Decision
from .supervisor import FunctionSupervisor

class ToolCallingDispatcher:
    def __init__(self, supervisor: FunctionSupervisor) -> None:
        self._supervisor = supervisor

    def propose(self, proposal: ToolProposal) -> SupervisorDecision:
        return self._supervisor.authorize(proposal)

    async def execute_authorized(self, proposal: ToolProposal, decision: SupervisorDecision) -> ExecutionResult:
        if decision.decision != Decision.ALLOW or not decision.permit_token:
            raise PermissionError("proposal has no valid Supervisor authorization")
        return await self._supervisor.execute(proposal, decision.permit_token)

    def approve(self, proposal: ToolProposal, approval_id: str, approver) -> SupervisorDecision:
        return self._supervisor.approve(proposal, approval_id, approver)

    def review(self, proposal: ToolProposal, approval_id: str, reviewer) -> SupervisorDecision:
        return self._supervisor.review(proposal, approval_id, reviewer)
