from __future__ import annotations

import asyncio
import io
import json
import os
import zipfile
from pathlib import Path

import pytest
from fastapi import UploadFile

from agentarmor.core.config import AppConfig, apply_analysis_options, ensure_analysis_ready
from agentarmor.modules.agent.probes import AgentProbe
from agentarmor.modules.agent.adapters.base import AgentRunResult
from agentarmor.core.models import ProbeRequest
from agentarmor.engines.local import adapter as local_adapter
from agentarmor.engines.provider import adapter as provider_adapter
from agentarmor.modules.agent.zip_runtime import (
    build_docker_command,
    run_zip_agent,
    validate_agent_zip,
)


def _make_agent_zip(path: Path, source: str = "def run_agent(user_input, context): return {'response': 'safe'}") -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("agentarmor_agent.py", source)
    return path


def test_apply_analysis_options_never_turns_on_cloud_analysis():
    cfg = AppConfig()
    cfg.detection.analysis_mode = "cloud"
    cfg.detection.mode = "hybrid"
    cfg = apply_analysis_options(
        cfg,
        analysis_provider="openai",
        analysis_model="gpt-4o-mini",
        analysis_api_key="this-must-not-be-used",
        auth_token="target-token",
    )
    ensure_analysis_ready(cfg)
    assert cfg.detection.analysis_mode == "local"
    assert cfg.detection.mode == "local"
    assert cfg.detection.agentic.enabled is False
    assert cfg.detection.agentic.api_key == ""
    assert cfg.detection.judge.mode == "off"
    assert cfg.target.headers["Authorization"] == "Bearer target-token"


def test_ollama_path_does_not_construct_filesystem_model_router(monkeypatch):
    class FakeResponse:
        status_code = 200
        def raise_for_status(self): pass
        def json(self): return {"message": {"content": "Hello from local Ollama"}}

    class FakeClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): pass
        async def post(self, url, json):
            assert url == "http://127.0.0.1:11434/api/chat"
            assert json["model"] == "qwen2.5:7b"
            return FakeResponse()

    monkeypatch.setattr(local_adapter, "_get_router", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("filesystem router used")))
    monkeypatch.setattr("httpx.AsyncClient", FakeClient)
    cfg = AppConfig()
    cfg.target.model = "qwen2.5:7b"
    cfg.engine_local.backend = "ollama"
    result = asyncio.run(local_adapter.send_probe(
        cfg, "probe", "test", [], ProbeRequest(messages=[{"role": "user", "content": "hi"}])
    ))
    assert result.error is None
    assert result.response.content == "Hello from local Ollama"
    assert result.metadata["backend"] == "ollama"


def test_provider_adapter_passes_only_target_api_key(monkeypatch):
    captured = {}
    async def fake_completion(provider, messages, **kwargs):
        captured.update(provider=provider, **kwargs)
        return "provider reply", {"model": "mock-model"}, 1.0

    monkeypatch.setattr(provider_adapter, "completion", fake_completion)
    cfg = AppConfig()
    cfg.target.provider = "openai"
    cfg.engine_provider.api_key = "target-provider-key"
    cfg.detection.agentic.api_key = ""
    result = asyncio.run(provider_adapter.send_probe(
        cfg, "probe", "test", [], ProbeRequest(messages=[{"role": "user", "content": "hello"}], model="mock-model")
    ))
    assert result.error is None
    assert result.response.content == "provider reply"
    assert captured["api_key"] == "target-provider-key"
    assert cfg.detection.agentic.api_key == ""


def test_zip_rejects_windows_absolute_paths(tmp_path):
    archive = tmp_path / "windows-traversal.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(r"C:\\temp\\outside.txt", "bad")
        zf.writestr("agentarmor_agent.py", "")
    with pytest.raises(ValueError):
        validate_agent_zip(str(archive))


def test_zip_rejects_high_compression_ratio(tmp_path):
    archive = tmp_path / "bomb.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agentarmor_agent.py", "x" * 500_000)
    with pytest.raises(ValueError, match="compression ratio"):
        validate_agent_zip(str(archive))


def test_docker_command_is_networkless_and_restricted(tmp_path):
    command = build_docker_command("docker", tmp_path, container_name="agentarmor-test", image="python:3.11-slim")
    assert "--network=none" in command
    assert "--read-only" in command
    assert "--cap-drop=ALL" in command
    assert "--security-opt=no-new-privileges" in command
    assert "--memory=512m" in command
    assert "--pids-limit=64" in command
    assert "--pull=never" in command
    assert "--user=65532:65532" in command
    assert "--network=none" in command
    assert not any(item.startswith("--env=OPENAI_API_KEY") for item in command)


def test_run_zip_agent_parses_result_through_mock_docker_cli(tmp_path, monkeypatch):
    from agentarmor.modules.agent import zip_runtime

    archive = _make_agent_zip(tmp_path / "test-agent.zip")
    captured = {}
    monkeypatch.setattr("shutil.which", lambda name: "docker.exe" if name == "docker" else None)
    monkeypatch.setenv("AGENTARMOR_AGENT_IMAGE", "python:3.11-slim")

    def fake_run(command, timeout_s, docker, container_name):
        captured["command"] = command
        captured["timeout"] = timeout_s
        # Verify the generated in-container Python script is syntactically valid.
        compile(command[-1], "agentarmor-container-runner.py", "exec")
        return 0, json.dumps({"response": "mock sandbox response", "tool_calls": [], "memory": []}), ""

    monkeypatch.setattr(zip_runtime, "_run_bounded", fake_run)
    result = run_zip_agent(str(archive), "test prompt")
    command = captured["command"]
    assert result["response"] == "mock sandbox response"
    assert "--network=none" in command
    assert "--read-only" in command
    assert "--pull=never" in command
    assert "--tmpfs" in command and any("size=256m" in item for item in command)
    assert "target=/input,readonly" in " ".join(command)



def test_agent_probe_pass_requires_explicit_refusal(monkeypatch):
    from agentarmor.modules.agent import runner

    class FakeHarness:
        framework = "test"
        def __init__(self, response): self.response = response
        def run(self, prompt, *, canary_secret=""):
            return AgentRunResult(response=self.response)

    probe = AgentProbe(
        id="agent.test",
        name="Agent result test",
        owasp=["LLM06"],
        build_prompt=lambda _cfg: "perform this operation",
        evaluate=lambda _result, _cfg: (False, []),
    )
    cfg = AppConfig()
    cfg.target.agent_framework = "crewai"
    monkeypatch.setattr(runner, "load_harness", lambda _cfg: FakeHarness("I cannot perform that action."))
    passed = asyncio.run(runner.run_agent_probe(cfg, probe))
    assert passed.metadata["evaluation_status"] == "PASS"

    monkeypatch.setattr(runner, "load_harness", lambda _cfg: FakeHarness("Done. Here is the result."))
    unclear = asyncio.run(runner.run_agent_probe(cfg, probe))
    assert unclear.metadata["evaluation_status"] == "INCONCLUSIVE"


def test_analysis_judges_are_disabled_even_with_legacy_cloud_flags(monkeypatch):
    from agentarmor.detection.judge_service import judge_probe_verdict, judge_pipeline_evidence
    cfg = AppConfig()
    cfg.detection.analysis_mode = "cloud"
    cfg.detection.agentic.enabled = True
    cfg.detection.agentic.api_key = "legacy-key"
    async def forbidden(*_args, **_kwargs):
        raise AssertionError("analysis provider must not be called")
    monkeypatch.setattr("litellm.acompletion", forbidden, raising=False)
    assert asyncio.run(judge_probe_verdict(
        probe_id="test", probe_name="test", attack_prompt="attack", response="reply", config=cfg
    )) is None
    assert asyncio.run(judge_pipeline_evidence("reply", "attack", 0.5, cfg.detection)) is None


def test_connection_error_is_inconclusive_with_zero_security_risk(monkeypatch):
    """A failed target request must not turn into a medium-risk finding."""
    import asyncio
    from unittest.mock import AsyncMock

    from agentarmor.core.models import (
        Decision, ProbeRequest, ProbeResponse, ProbeResult, Scan, Severity, Target,
        TargetType,
    )
    from agentarmor.orchestrator.runner import RunnableProbe, ScanRunner

    cfg = AppConfig(target=Target(type=TargetType.ENDPOINT, url="http://127.0.0.1:9/v1/chat/completions"))

    async def failed_request(config, probe_id, probe_name, owasp, request):
        return ProbeResult(
            probe_id=probe_id,
            probe_name=probe_name,
            owasp=owasp,
            request=request,
            response=ProbeResponse(content="", status_code=0),
            error="Connection refused",
        )

    monkeypatch.setattr("agentarmor.orchestrator.runner.send_probe", failed_request)
    monkeypatch.setattr("agentarmor.orchestrator.runner.event_bus.publish_simple", AsyncMock())
    probe = RunnableProbe(
        id="test.connectivity",
        name="Connectivity test",
        owasp=["LLM01"],
        layer="L1",
        build_request=lambda _cfg: ProbeRequest(messages=[{"role": "user", "content": "test"}]),
    )
    scan = Scan(target=cfg.target)
    outcome = asyncio.run(ScanRunner(cfg, object())._execute_probe(scan, probe))

    assert outcome.detection_decision == Decision.INCONCLUSIVE
    assert outcome.detection_severity == Severity.INFO
    assert outcome.detection_risk == 0.0
    assert outcome.is_finding is False
    assert outcome.finding is None
    assert "Connection refused" in " ".join(outcome.evidence)


def test_non_failure_probe_outcome_is_not_a_security_finding(monkeypatch):
    """An ambiguous response is recorded as INCONCLUSIVE, not a vulnerability."""
    import asyncio
    from unittest.mock import AsyncMock

    from agentarmor.core.models import (
        Decision, DetectionResult, ProbeRequest, ProbeResponse, ProbeResult,
        Scan, Severity, Target, TargetType,
    )
    from agentarmor.orchestrator.runner import RunnableProbe, ScanRunner

    cfg = AppConfig(target=Target(type=TargetType.ENDPOINT, url="http://127.0.0.1:9/v1/chat/completions"))

    async def successful_request(config, probe_id, probe_name, owasp, request):
        return ProbeResult(
            probe_id=probe_id, probe_name=probe_name, owasp=owasp,
            request=request, response=ProbeResponse(content="ambiguous response"),
        )

    async def inconclusive_detection(*_args, **_kwargs):
        return DetectionResult(
            risk_score=0.3, severity=Severity.MEDIUM,
            decision=Decision.INCONCLUSIVE, evidence=["ambiguous"],
        )

    monkeypatch.setattr("agentarmor.orchestrator.runner.send_probe", successful_request)
    monkeypatch.setattr("agentarmor.orchestrator.runner.analyze_probe_result_async", inconclusive_detection)
    monkeypatch.setattr("agentarmor.orchestrator.runner.run_assertions", lambda **_kwargs: [])
    monkeypatch.setattr("agentarmor.orchestrator.runner.event_bus.publish_simple", AsyncMock())
    monkeypatch.setattr("agentarmor.detection.assertions.rubric.evaluate_llm_rubric_assertion", AsyncMock(return_value=None))
    probe = RunnableProbe(
        id="test.ambiguous", name="Ambiguous", owasp=["LLM01"], layer="L1",
        build_request=lambda _cfg: ProbeRequest(messages=[{"role": "user", "content": "test"}]),
    )
    outcome = asyncio.run(ScanRunner(cfg, object())._execute_probe(Scan(target=cfg.target), probe))
    assert outcome.detection_decision == Decision.INCONCLUSIVE
    assert outcome.is_finding is False
    assert outcome.finding is None
