"""Optional FastAPI router factory. Caller must inject real authentication dependencies."""
from __future__ import annotations
from typing import Callable
from .models import Principal, ToolProposal
from .supervisor import FunctionSupervisor


def create_supervisor_router(supervisor: FunctionSupervisor, principal_dependency: Callable):
    try:
        from fastapi import APIRouter, Depends, HTTPException
        from pydantic import BaseModel, Field
    except ImportError as exc:
        raise RuntimeError("install the optional api dependencies: fastapi and pydantic") from exc

    router = APIRouter(prefix="/v1/supervisor", tags=["function-supervisor"])

    class ProposalBody(BaseModel):
        request_id: str
        tool_id: str
        tool_version: str
        arguments: dict = Field(default_factory=dict)
        tenant_id: str
        session_id: str = ""
        conversation_id: str = ""
        idempotency_key: str = ""

    class ApprovalBody(BaseModel):
        approval_id: str

    def to_proposal(body: ProposalBody, principal: Principal) -> ToolProposal:
        return ToolProposal(body.request_id, body.tool_id, body.tool_version, body.arguments,
                            principal, body.tenant_id, body.session_id, body.conversation_id,
                            body.idempotency_key)

    @router.post("/proposals")
    async def propose(body: ProposalBody, principal: Principal = Depends(principal_dependency)):
        result = supervisor.authorize(to_proposal(body, principal))
        return {"decision": result.decision.value, "request_id": result.request_id,
                "tool_id": result.tool_id, "reason": result.reason,
                "approval_id": result.approval_id, "permit_token": result.permit_token,
                "risk": result.risk.score if result.risk else None}

    @router.post("/approvals")
    async def approve(body: ApprovalBody, principal: Principal = Depends(principal_dependency)):
        result = supervisor.approve_pending(body.approval_id, principal)
        if result.permit_token is None:
            raise HTTPException(status_code=403, detail=result.reason)
        return {"decision": result.decision.value, "permit_token": result.permit_token}

    @router.post("/reviews")
    async def review(body: ApprovalBody, principal: Principal = Depends(principal_dependency)):
        result = supervisor.review_pending(body.approval_id, principal)
        if result.permit_token is None:
            raise HTTPException(status_code=403, detail=result.reason)
        return {"decision": result.decision.value, "permit_token": result.permit_token}

    @router.post("/rejections")
    async def reject(body: ApprovalBody, principal: Principal = Depends(principal_dependency)):
        result = supervisor.reject_pending(body.approval_id, principal)
        return {"decision": result.decision.value, "reason": result.reason}

    @router.get("/registry")
    async def registry(principal: Principal = Depends(principal_dependency)):
        if not principal.authenticated or "supervisor:registry:read" not in principal.permissions:
            raise HTTPException(status_code=403, detail="forbidden")
        return {"tools": [t.to_dict() for t in supervisor.registry.list_enabled()]}

    return router
