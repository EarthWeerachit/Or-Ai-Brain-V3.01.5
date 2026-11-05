"""Deterministic risk scoring. Risk scores add controls; they never grant permissions."""
from __future__ import annotations
from .models import RiskAssessment, RiskLevel, ToolDefinition, ToolProposal

class RiskEngine:
    BASE = {RiskLevel.LOW: 5, RiskLevel.MEDIUM: 25, RiskLevel.HIGH: 55, RiskLevel.CRITICAL: 85}

    def assess(self, proposal: ToolProposal, definition: ToolDefinition) -> RiskAssessment:
        score = self.BASE[definition.risk_level]
        reasons = [f"registry risk class={definition.risk_level.value}"]
        if definition.external_side_effect:
            score += 15
            reasons.append("external side effect")
        text = str(dict(proposal.arguments)).lower()
        if any(word in text for word in ("private", "confidential", "personal", "secret")):
            score += 10
            reasons.append("possible sensitive content indicator")
        if definition.category == "generator_video":
            score += 10
            reasons.append("video generation may consume substantial compute resources")
        score = min(100, score)
        if score >= 80:
            level = RiskLevel.CRITICAL
        elif score >= 55:
            level = RiskLevel.HIGH
        elif score >= 25:
            level = RiskLevel.MEDIUM
        else:
            level = RiskLevel.LOW
        return RiskAssessment(score=score, level=level, reasons=tuple(reasons))
