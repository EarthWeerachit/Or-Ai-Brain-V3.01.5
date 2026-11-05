"""Generator adapters. Real backends are injected; Supervisor remains the gate."""
from __future__ import annotations
import math
from typing import Any, Callable


def wan21_frame_count(duration_seconds: float, fps: int = 16) -> int:
    """Round up to Wan2.1's 4n+1 temporal frame pattern, bounded to 81 frames."""
    if not 0.25 <= duration_seconds <= 5.0:
        raise ValueError("Wan2.1 reference profile supports 0.25-5.0 seconds per clip")
    if fps != 16:
        raise ValueError("this reference Wan2.1 profile is fixed at 16 fps")
    raw = math.ceil(duration_seconds * fps)
    frames = math.ceil(max(4, raw - 1) / 4) * 4 + 1
    if frames > 81:
        raise ValueError("requested duration exceeds 81-frame reference limit")
    return frames

class ComfyUIWan21Adapter:
    """Adapter seam for the configured ComfyUI Wan2.1 workflow.

    submitter must be a trusted application callback that loads a server-owned workflow,
    inserts validated values, submits it to ComfyUI, and returns a job descriptor.
    Never accept raw ComfyUI workflow JSON from model arguments.
    """
    def __init__(self, submitter: Callable[[dict[str, Any], dict[str, Any]], Any]) -> None:
        self.submitter = submitter

    async def __call__(self, args: dict[str, Any], context: dict[str, Any]) -> Any:
        prompt = str(args["prompt"]).strip()
        if not prompt or len(prompt) > 4000:
            raise ValueError("prompt must contain 1-4000 characters")
        width, height = int(args.get("width", 832)), int(args.get("height", 480))
        if width > 832 or height > 480 or width < 256 or height < 256:
            raise ValueError("video dimensions outside configured Wan2.1 reference bounds")
        fps = int(args.get("fps", 16))
        duration = float(args.get("duration_seconds", 3.0))
        frames = wan21_frame_count(duration, fps)
        payload = {"prompt": prompt, "width": width, "height": height,
                   "fps": fps, "num_frames": frames, "workflow_key": "wan21_t2v_1_3b"}
        result = self.submitter(payload, context)
        if hasattr(result, "__await__"):
            result = await result
        return {"generator": "comfyui_wan21", "job": result, "frames": frames, "fps": fps}

class ImageGeneratorAdapter:
    """Trusted callback wrapper for a configured image generation backend."""
    def __init__(self, generate: Callable[[dict[str, Any], dict[str, Any]], Any]) -> None:
        self.generate = generate

    async def __call__(self, args: dict[str, Any], context: dict[str, Any]) -> Any:
        prompt = str(args["prompt"]).strip()
        if not prompt or len(prompt) > 4000:
            raise ValueError("prompt must contain 1-4000 characters")
        width, height = int(args.get("width", 1024)), int(args.get("height", 1024))
        if not (256 <= width <= 2048 and 256 <= height <= 2048):
            raise ValueError("image dimensions outside configured bounds")
        result = self.generate({"prompt": prompt, "width": width, "height": height,
                                "negative_prompt": str(args.get("negative_prompt", ""))[:2000]}, context)
        if hasattr(result, "__await__"):
            result = await result
        return {"generator": "image", "result": result}

class PromptGeneratorAdapter:
    """Local prompt composer. Replace/extend with a provider call behind the same Supervisor gate."""
    async def __call__(self, args: dict[str, Any], context: dict[str, Any]) -> Any:
        parts = [str(args.get(k, "")).strip() for k in ("subject", "scene", "style", "camera", "lighting")]
        prompt = ", ".join(part for part in parts if part)
        negative = str(args.get("negative_prompt", "")).strip()
        if not prompt:
            raise ValueError("at least one of subject, scene, style, camera, lighting is required")
        return {"generator": "prompt", "prompt": prompt,
                "negative_prompt": negative, "format": "comma_separated_prompt"}
