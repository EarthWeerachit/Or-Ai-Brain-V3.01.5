"""Permit-gated execution with bounded concurrency and in-process idempotency coalescing."""
from __future__ import annotations
import asyncio, inspect
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Callable
from .models import ToolProposal, ToolDefinition, ExecutionResult, ExecutionStatus
from .permit import PermitService
from .validators import validate_output
from .exceptions import ExecutionError

Adapter = Callable[[dict[str, Any], dict[str, Any]], Any]

class ExecutionController:
    """The only dispatch layer. Production should replace in-memory idempotency with DB uniqueness."""
    def __init__(self, permit_service: PermitService, *, max_output_bytes: int = 2_000_000,
                 max_concurrency: int = 4) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be >= 1")
        self.permit_service = permit_service
        self.max_output_bytes = max_output_bytes
        self._adapters: dict[str, Adapter] = {}
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._dedupe_lock = asyncio.Lock()
        self._inflight: dict[str, asyncio.Task] = {}
        self._completed: dict[str, ExecutionResult] = {}
        self._idempotency_digests: dict[str, str] = {}

    def register_adapter(self, tool_id: str, adapter: Adapter) -> None:
        if tool_id in self._adapters:
            raise ValueError(f"adapter already registered: {tool_id}")
        self._adapters[tool_id] = adapter

    async def execute(self, proposal: ToolProposal, definition: ToolDefinition, permit_token: str,
                      expected_policy_version: str) -> ExecutionResult:
        if not proposal.idempotency_key:
            return await self._execute_once(proposal, definition, permit_token, expected_policy_version)
        key = f"{proposal.tenant_id}:{proposal.tool_id}:{proposal.idempotency_key}"
        async with self._dedupe_lock:
            existing_digest = self._idempotency_digests.get(key)
            operation_digest = proposal.operation_digest()
            if existing_digest is not None and existing_digest != operation_digest:
                return ExecutionResult(proposal.request_id, proposal.tool_id, ExecutionStatus.DENIED,
                    error_code="IDEMPOTENCY_CONFLICT", error_message="idempotency key reused with different proposal")
            self._idempotency_digests[key] = operation_digest
            if key in self._completed:
                return replace(self._completed[key], request_id=proposal.request_id)
            task = self._inflight.get(key)
            if task is None:
                task = asyncio.create_task(self._run_and_cache(
                    key, proposal, definition, permit_token, expected_policy_version))
                self._inflight[key] = task
        result = await asyncio.shield(task)
        return replace(result, request_id=proposal.request_id)

    async def _run_and_cache(self, key: str, proposal: ToolProposal, definition: ToolDefinition,
                             permit_token: str, policy_version: str) -> ExecutionResult:
        result = await self._execute_once(proposal, definition, permit_token, policy_version)
        async with self._dedupe_lock:
            self._completed[key] = result
            self._inflight.pop(key, None)
        return result

    async def _execute_once(self, proposal: ToolProposal, definition: ToolDefinition,
                            permit_token: str, policy_version: str) -> ExecutionResult:
        started = datetime.now(timezone.utc)
        try:
            async with self._semaphore:
                self.permit_service.verify_and_consume(permit_token, proposal, policy_version)
                adapter = self._adapters.get(proposal.tool_id)
                if adapter is None:
                    raise ExecutionError("no trusted adapter registered for tool")
                context = {"request_id": proposal.request_id, "tenant_id": proposal.tenant_id,
                           "subject_id": proposal.principal.subject_id, "session_id": proposal.session_id}
                async def invoke():
                    result = adapter(proposal.arguments_copy(), context)
                    if inspect.isawaitable(result):
                        return await result
                    return result
                output = await asyncio.wait_for(invoke(), timeout=definition.timeout_seconds)
                digest = validate_output(output, self.max_output_bytes)
                return ExecutionResult(proposal.request_id, proposal.tool_id, ExecutionStatus.COMPLETED,
                                       output=output, result_digest=digest, started_at=started,
                                       finished_at=datetime.now(timezone.utc))
        except asyncio.TimeoutError:
            return ExecutionResult(proposal.request_id, proposal.tool_id, ExecutionStatus.FAILED,
                error_code="EXECUTION_TIMEOUT", error_message="tool execution timed out",
                started_at=started, finished_at=datetime.now(timezone.utc))
        except Exception as exc:
            return ExecutionResult(proposal.request_id, proposal.tool_id, ExecutionStatus.FAILED,
                error_code=type(exc).__name__, error_message=str(exc)[:300],
                started_at=started, finished_at=datetime.now(timezone.utc))
