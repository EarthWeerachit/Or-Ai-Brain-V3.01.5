"""Register the three Generator tools with strict schemas and conservative defaults."""
from __future__ import annotations

from ..models import ArgSpec, RiskLevel, ToolDefinition
from ..registry import ToolRegistry
from ..executor import ExecutionController
from .adapters import ComfyUIWan21Adapter, ImageGeneratorAdapter, PromptGeneratorAdapter

VIDEO = "generator.video.generate"
IMAGE = "generator.image.generate"
PROMPT = "generator.prompt.generate"


def register_generator_tools(
    registry: ToolRegistry,
    executor: ExecutionController,
    *,
    video_submitter,
    image_generator,
) -> None:
    definitions = [
        ToolDefinition(
            tool_id=VIDEO,
            version="1.0.0",
            description="Generate a video through the configured ComfyUI Wan2.1 Safe Pipeline callback",
            required_permissions=("generator:video",),
            allowed_roles=("user", "admin"),
            risk_level=RiskLevel.HIGH,
            timeout_seconds=1800,
            requires_approval=True,
            external_side_effect=True,
            arguments=(
                ArgSpec("prompt", "str", required=True, min_length=1, max_length=4000),
                ArgSpec("duration_seconds", "float", min_value=0.25, max_value=5.0),
                ArgSpec("width", "int", min_value=256, max_value=832),
                ArgSpec("height", "int", min_value=256, max_value=480),
                ArgSpec("fps", "int", choices=(16,)),
            ),
            max_argument_bytes=16_000,
            enabled=True,
            category="generator_video",
        ),
        ToolDefinition(
            tool_id=IMAGE,
            version="1.0.0",
            description="Generate an image through a configured trusted Image Safe Pipeline callback",
            required_permissions=("generator:image",),
            allowed_roles=("user", "admin"),
            risk_level=RiskLevel.MEDIUM,
            timeout_seconds=300,
            requires_approval=True,
            external_side_effect=True,
            arguments=(
                ArgSpec("prompt", "str", required=True, min_length=1, max_length=4000),
                ArgSpec("width", "int", min_value=256, max_value=2048),
                ArgSpec("height", "int", min_value=256, max_value=2048),
                ArgSpec("negative_prompt", "str", max_length=2000),
            ),
            max_argument_bytes=16_000,
            enabled=True,
            category="generator_image",
        ),
        ToolDefinition(
            tool_id=PROMPT,
            version="1.0.0",
            description="Compose a structured image/video prompt locally",
            required_permissions=("generator:prompt",),
            allowed_roles=("user", "admin"),
            risk_level=RiskLevel.LOW,
            timeout_seconds=20,
            requires_approval=False,
            external_side_effect=False,
            arguments=(
                ArgSpec("subject", "str", max_length=1600),
                ArgSpec("scene", "str", max_length=1600),
                ArgSpec("style", "str", max_length=1000),
                ArgSpec("camera", "str", max_length=1000),
                ArgSpec("lighting", "str", max_length=1000),
                ArgSpec("negative_prompt", "str", max_length=2000),
            ),
            max_argument_bytes=16_000,
            enabled=True,
            category="generator_prompt",
        ),
    ]
    for definition in definitions:
        registry.register(definition)
    executor.register_adapter(VIDEO, ComfyUIWan21Adapter(video_submitter))
    executor.register_adapter(IMAGE, ImageGeneratorAdapter(image_generator))
    executor.register_adapter(PROMPT, PromptGeneratorAdapter())
