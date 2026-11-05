"""Explicit allow-list registry. Unknown or disabled tools are always denied."""
from __future__ import annotations
from threading import RLock
from typing import Iterable
from .models import ToolDefinition
from .exceptions import UnknownToolError

class ToolRegistry:
    def __init__(self, definitions: Iterable[ToolDefinition] = ()) -> None:
        self._lock = RLock()
        self._tools: dict[str, ToolDefinition] = {}
        for definition in definitions:
            self.register(definition)

    def register(self, definition: ToolDefinition) -> None:
        if not definition.tool_id or not definition.version:
            raise ValueError("tool_id and version are required")
        with self._lock:
            if definition.tool_id in self._tools:
                raise ValueError(f"duplicate tool_id: {definition.tool_id}")
            self._tools[definition.tool_id] = definition

    def get(self, tool_id: str) -> ToolDefinition:
        with self._lock:
            item = self._tools.get(tool_id)
        if item is None or not item.enabled:
            raise UnknownToolError(f"tool is not registered or disabled: {tool_id}")
        return item

    def list_enabled(self) -> tuple[ToolDefinition, ...]:
        with self._lock:
            return tuple(sorted((t for t in self._tools.values() if t.enabled), key=lambda x: x.tool_id))

    def snapshot(self) -> list[dict]:
        return [tool.to_dict() for tool in self.list_enabled()]
