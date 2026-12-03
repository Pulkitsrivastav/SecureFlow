"""Unified judge service — verdict (agentic) and evidence (L5) modes."""

from __future__ import annotations

import warnings
from typing import TYPE_CHECKING, Any

from agentarmor.detection.agentic.judge import (
    JudgeResult as VerdictJudgeResult,
)
from agentarmor.detection.agentic.judge import (
    apply_judge_to_detection,
    run_verdict_judge,
)
from agentarmor.detection.l5_judge.judge import JudgeResult as EvidenceJudgeResult
from agentarmor.detection.l5_judge.judge import judge_evidence as _judge_evidence

if TYPE_CHECKING:
    from agentarmor.core.config import AppConfig, DetectionConfig
    from agentarmor.core.metering import UsageMeter

_LEGACY_WARNED = False


def resolve_judge_mode(detection: DetectionConfig) -> str:
    """Cloud judging is disabled in the local-first AgentArmor build."""
    return "off"


def should_run_verdict_judge(detection: DetectionConfig) -> bool:
    """Never make a separate analysis-provider call during a scan."""
    return False


def should_run_evidence_judge(detection: DetectionConfig, risk_score: float) -> bool:
    """The optional network-based evidence judge is disabled."""
    return False


async def judge_probe_verdict(
    *,
    probe_id: str,
    probe_name: str,
    attack_prompt: str,
    response: str,
    config: AppConfig,
    rubric: str | None = None,
    meter: "UsageMeter | None" = None,
) -> VerdictJudgeResult | None:
    return None


async def judge_pipeline_evidence(
    text: str,
    prompt: str,
    risk_score: float,
    detection: DetectionConfig,
) -> EvidenceJudgeResult | None:
    return None


def apply_verdict_to_detection(
    offline_risk: float,
    offline_decision,
    judge: VerdictJudgeResult | None,
    *,
    probe_id: str = "",
    prompt: str = "",
    response: str = "",
    detection: DetectionConfig | None = None,
    fail_threshold: float = 0.7,
    warn_threshold: float = 0.4,
    l1_score: float = 0.0,
):
    judge_downgrade = True
    if detection is not None:
        judge_downgrade = detection.experimental.judge_downgrade
    return apply_judge_to_detection(
        offline_risk,
        offline_decision,
        judge,
        fail_threshold=fail_threshold,
        warn_threshold=warn_threshold,
        probe_id=probe_id,
        prompt=prompt,
        response=response,
        judge_downgrade=judge_downgrade,
        l1_score=l1_score,
    )


def judge_layers_metadata(mode: str) -> dict[str, Any]:
    return {"judge_mode": mode, "catalog_version": None}
