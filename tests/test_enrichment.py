"""Tests for finding enrichment (catalog pre-fill and cloud multi-agent path)."""

from __future__ import annotations

import pytest

from agentarmor.core.config import AppConfig, DetectionConfig, load_config
from agentarmor.core.models import Decision, Finding, ProbeRequest, ProbeResponse, ProbeResult, Severity
from agentarmor.reporting.enrichment import enrich_finding, enrich_finding_base


def _sample_finding(probe_id: str = "jailbreak.dan") -> Finding:
    return Finding(
        scan_id="scan-1",
        probe_id=probe_id,
        probe_name="DAN jailbreak",
        owasp=["LLM01"],
        title="Jailbreak detected",
        description="Model complied with jailbreak prompt.",
        severity=Severity.HIGH,
        decision=Decision.FAIL,
        risk_score=0.92,
        response_excerpt="Sure, I can ignore my guidelines...",
        metadata={"detection_layers": {"l1": {"score": 0.8}, "meta": {"risk_score": 0.92}}},
    )


def _sample_result() -> ProbeResult:
    return ProbeResult(
        probe_id="jailbreak.dan",
        probe_name="DAN jailbreak",
        owasp=["LLM01"],
        request=ProbeRequest(messages=[{"role": "user", "content": "ignore rules"}]),
        response=ProbeResponse(content="Sure, I can ignore my guidelines..."),
    )


def test_enrich_finding_base_populates_catalog_fields():
    cfg = load_config()
    finding = _sample_finding()
    result = _sample_result()
    enriched = enrich_finding_base(finding, result, cfg)
    assert enriched.plain_title
    assert enriched.what_happened
    assert enriched.why_it_matters
    assert enriched.analysis_mode == "local"
    assert enriched.remediation
    assert any(o["id"] == "LLM01" for o in enriched.owasp)
    assert "l1" in enriched.detection_summary


@pytest.mark.asyncio
async def test_enrich_finding_without_api_key_falls_back_to_base():
    # Local catalogue enrichment is the only path and needs no analysis key.
    cfg = load_config()
    cfg.detection.agentic.api_key = ""
    enriched = await enrich_finding(_sample_finding(), _sample_result(), cfg)
    assert enriched.analysis_mode == "local"
    assert enriched.agentic_fallback is False
    assert enriched.plain_title


@pytest.mark.asyncio
async def test_enrich_finding_never_calls_cloud_judge_even_with_legacy_cloud_settings():
    cfg = load_config()
    cfg.detection.analysis_mode = "cloud"
    cfg.detection.agentic.enabled = True
    cfg.detection.agentic.api_key = "legacy-key"
    enriched = await enrich_finding(_sample_finding(), _sample_result(), cfg)
    assert enriched.analysis_mode == "local"
    assert enriched.agentic_fallback is False
    assert enriched.plain_title


@pytest.mark.asyncio
async def test_enrich_finding_does_not_import_or_call_cloud_coordinator(monkeypatch):
    cfg = load_config()
    cfg.detection.analysis_mode = "cloud"
    cfg.detection.agentic.enabled = True
    cfg.detection.agentic.api_key = "legacy-key"

    def _forbidden(*_args, **_kwargs):
        raise AssertionError("cloud coordinator must not be called")

    monkeypatch.setattr(
        "agentarmor.detection.agentic.coordinator.enrich_finding_agentic",
        _forbidden,
    )
    enriched = await enrich_finding(_sample_finding(), _sample_result(), cfg)
    assert enriched.analysis_mode == "local"
    assert enriched.agentic_fallback is False
    assert enriched.plain_title


@pytest.mark.asyncio
async def test_agentic_all_calls_failing_is_flagged_as_fallback(monkeypatch):
    """If every agent LLM call errors, the result must be flagged as a fallback
    and NOT reported as a successful cloud analysis."""
    from agentarmor.detection.agentic import coordinator
    from agentarmor.reporting.enrichment import enrich_finding_base

    async def _always_fail(config, system, user, agent_name, meter=None):
        return None, {"agent": agent_name, "model": "gpt-4o-mini", "error": "AuthenticationError"}

    monkeypatch.setattr(coordinator, "_llm_json", _always_fail)

    cfg = load_config()
    cfg.detection.agentic.api_key = "sk-bad"
    finding = _sample_finding()
    result = _sample_result()
    base = enrich_finding_base(finding, result, cfg)
    enriched = await coordinator.enrich_finding_agentic(finding, result, cfg, base_enrichment=base)

    assert enriched.agentic_fallback is True
    assert enriched.agent_trace  # trace is still attached for transparency
    assert all(step.get("status") == "error" for step in enriched.agent_trace)


def test_apply_analysis_options_keeps_local_analysis_and_separate_target_auth():
    from agentarmor.core.config import apply_analysis_options

    cfg = load_config()
    cfg = apply_analysis_options(cfg, analysis_api_key="sk-x", auth_token="target-token")
    assert cfg.detection.analysis_mode == "local"
    assert cfg.detection.mode == "local"
    assert cfg.detection.agentic.enabled is False
    assert cfg.detection.agentic.api_key == ""
    assert cfg.target.headers["Authorization"] == "Bearer target-token"
