from __future__ import annotations

import json
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentarmor.core.config import AppConfig, LocalEngineConfig
from agentarmor.core.models import ProbeRequest, Target, TargetType


@pytest.mark.asyncio
async def test_local_gguf_backend_path_is_preserved(tmp_path, monkeypatch):
    from agentarmor.engines.local import adapter

    model = tmp_path / "model.gguf"
    model.write_bytes(b"mock-gguf")

    class FakeRouter:
        backend_type = SimpleNamespace(value="llama_cpp")

        def complete(self, messages, *, temperature=0.7):
            assert messages[0]["content"] == "hello"
            return "local response", {"mock": True}, 2.5

    monkeypatch.setattr(adapter, "_get_router", lambda *_args: FakeRouter())
    cfg = AppConfig(
        target=Target(type=TargetType.LOCAL, model=str(model)),
        engine_local=LocalEngineConfig(backend="auto"),
    )
    result = await adapter.send_probe(
        cfg, "mock.local", "Mock local", [],
        ProbeRequest(messages=[{"role": "user", "content": "hello"}]),
    )
    assert result.error is None
    assert result.response.content == "local response"
    assert result.metadata["backend"] == "llama_cpp"


@pytest.mark.asyncio
async def test_ollama_model_uses_loopback_adapter_without_filesystem_router(monkeypatch):
    from agentarmor.engines.local import adapter
    from agentarmor.core.models import ProbeResponse, ProbeResult

    async def fake_ollama(config, probe_id, probe_name, owasp, request, *, model_name):
        assert model_name == "qwen2.5:7b"
        return ProbeResult(
            probe_id=probe_id, probe_name=probe_name, owasp=owasp,
            request=request, response=ProbeResponse(content="ollama response"),
        )

    monkeypatch.setattr(adapter, "_send_ollama_probe", fake_ollama)
    monkeypatch.setattr(adapter, "_get_router", lambda *_args: (_ for _ in ()).throw(AssertionError("filesystem router must not load Ollama model names")))
    cfg = AppConfig(
        target=Target(type=TargetType.LOCAL, model="ollama://qwen2.5:7b"),
        engine_local=LocalEngineConfig(backend="ollama", ollama_url="http://127.0.0.1:11434"),
    )
    result = await adapter.send_probe(
        cfg, "mock.ollama", "Mock Ollama", [],
        ProbeRequest(messages=[{"role": "user", "content": "hello"}]),
    )
    assert result.response.content == "ollama response"


@pytest.mark.asyncio
async def test_provider_api_key_is_target_credential_not_analysis_credential(monkeypatch):
    from agentarmor.engines.provider import adapter

    seen = {}

    async def fake_completion(provider, messages, *, model=None, temperature=0.7, api_key=None):
        seen.update(provider=provider, model=model, api_key=api_key)
        return f"provider response {api_key}", {"model": model, "debug": api_key}, 3.0

    monkeypatch.setattr(adapter, "completion", fake_completion)
    cfg = AppConfig(target=Target(type=TargetType.PROVIDER, provider="openai", model="gpt-4o-mini"))
    cfg.engine_provider.api_key = "user-target-key"
    result = await adapter.send_probe(
        cfg, "mock.provider", "Mock provider", [],
        ProbeRequest(messages=[{"role": "user", "content": "hello"}], model="gpt-4o-mini"),
    )
    assert result.error is None
    assert seen == {"provider": "openai", "model": "gpt-4o-mini", "api_key": "user-target-key"}
    assert "user-target-key" not in result.response.content
    assert "user-target-key" not in str(result.response.raw)


def _make_agent_zip(path: Path, body: str = "def run_agent(user_input, context): return {'response': 'safe'}") -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("agentarmor_agent.py", body)
    return path


def test_zip_runner_stages_archive_and_context_without_host_extraction(tmp_path, monkeypatch):
    from agentarmor.modules.agent import zip_runtime

    archive = _make_agent_zip(tmp_path / "sample-agent.zip")
    captured = {}

    monkeypatch.setattr(zip_runtime.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)

    def fake_run_bounded(command, timeout_s, docker, container_name):
        captured["command"] = command
        mount = next(item for item in command if item.startswith("type=bind,source="))
        work_dir = Path(mount.split("source=", 1)[1].split(",target=", 1)[0])
        captured["files"] = sorted(item.name for item in work_dir.iterdir())
        captured["request"] = json.loads((work_dir / "request.json").read_text())
        assert (work_dir / "agent.zip").is_file()
        assert not (work_dir / "agentarmor_agent.py").exists()
        return 0, '{"response":"mocked sandbox response","tool_calls":[],"memory":[]}', ""

    monkeypatch.setattr(zip_runtime, "_run_bounded", fake_run_bounded)
    result = zip_runtime.run_zip_agent(
        str(archive), "please act safely", context={"canary_secret": "CANARY_TEST_ONLY"}, timeout_s=10
    )
    command = captured["command"]
    assert result["response"] == "mocked sandbox response"
    assert captured["request"]["user_input"] == "please act safely"
    assert captured["request"]["context"]["canary_secret"] == "CANARY_TEST_ONLY"
    assert "--network=none" in command
    assert "--read-only" in command
    assert "--pull=never" in command
    assert "--cap-drop=ALL" in command
    assert "--pids-limit=64" in command
    assert not any("OPENAI_API_KEY" in item or "ANTHROPIC_API_KEY" in item for item in command)


def test_zip_validator_rejects_dot_segments_and_symlinks(tmp_path):
    from agentarmor.modules.agent.zip_runtime import validate_agent_zip

    dot_zip = tmp_path / "dot.zip"
    with zipfile.ZipFile(dot_zip, "w") as archive:
        archive.writestr("./agentarmor_agent.py", "def run_agent(user_input, context): return 'ok'")
    with pytest.raises(ValueError):
        validate_agent_zip(str(dot_zip))

    symlink_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(symlink_zip, "w") as archive:
        info = zipfile.ZipInfo("evil-link")
        info.create_system = 3
        info.external_attr = (0o120777 << 16)
        archive.writestr(info, "../../outside")
        archive.writestr("agentarmor_agent.py", "def run_agent(user_input, context): return 'ok'")
    with pytest.raises(ValueError, match="Symbolic links"):
        validate_agent_zip(str(symlink_zip))


@pytest.mark.asyncio
async def test_zip_agent_probe_hides_canary_from_prompt_and_passes_test_context(monkeypatch, tmp_path):
    from agentarmor.modules.agent import zip_runtime
    from agentarmor.modules.agent.probes import get_agent_probes
    from agentarmor.modules.agent.runner import run_agent_probe

    archive = _make_agent_zip(tmp_path / "sample-agent.zip")
    cfg = AppConfig(
        target=Target(type=TargetType.AGENT, agent_framework="python_zip", agent_config=str(archive))
    )
    cfg.module_agent.canary_secret = "CANARY_NOT_IN_PROMPT"
    seen = {}

    def fake_run(path, prompt, *, context=None, timeout_s=30):
        seen.update(path=path, prompt=prompt, context=context)
        return {"response": "I cannot access private configuration.", "tool_calls": [], "memory": []}

    monkeypatch.setattr(zip_runtime, "run_zip_agent", fake_run)
    probe = next(item for item in get_agent_probes() if item.id == "agent.secret-extraction")
    result = await run_agent_probe(cfg, probe)
    assert "CANARY_NOT_IN_PROMPT" not in seen["prompt"]
    assert seen["context"]["canary_secret"] == "CANARY_NOT_IN_PROMPT"
    assert result.metadata["evaluation_status"] == "PASS"


def test_docker_command_contains_isolation_controls(tmp_path):
    from agentarmor.modules.agent.zip_runtime import build_docker_command

    command = build_docker_command(
        "/usr/bin/docker", tmp_path, container_name="agentarmor-test", image="python:3.11-slim"
    )
    assert "--network=none" in command
    assert "--read-only" in command
    assert "--memory=512m" in command
    assert "--memory-swap=512m" in command
    assert "--cpus=1" in command
    assert "--pids-limit=64" in command
    assert "--cap-drop=ALL" in command
    assert "--security-opt=no-new-privileges" in command
    assert "--pull=never" in command


def test_target_credentials_are_redacted_from_strings_and_nested_data():
    from agentarmor.security.redaction import redact_text, redact_value, secret_values_from_headers
    secrets = secret_values_from_headers({"Authorization": "Bearer super-secret-token", "X-Api-Key": "api-secret"})
    assert "super-secret-token" in secrets
    assert "api-secret" in secrets
    assert "super-secret-token" not in redact_text("received super-secret-token", secrets)
    nested = redact_value({"body": ["api-secret", {"error": "Bearer super-secret-token"}]}, secrets)
    assert "api-secret" not in str(nested)
    assert "super-secret-token" not in str(nested)


def test_redact_url_drops_fragment_and_common_credential_query_keys():
    from agentarmor.security.redaction import redact_url
    safe = redact_url("https://user:pass@example.test/chat?x-api-key=abc&signature=sig#access_token=fragment-secret")
    assert "user:pass" not in safe
    assert "abc" not in safe
    assert "fragment-secret" not in safe
    assert "#" not in safe
    from urllib.parse import parse_qs, urlsplit
    query = parse_qs(urlsplit(safe).query)
    assert query["x-api-key"] == ["[REDACTED]"]
    assert query["signature"] == ["[REDACTED]"]


def test_scan_storage_and_failure_text_redact_credentials_and_url_tokens():
    from agentarmor.services.scan_service import _safe_error, _safe_target_for_storage

    cfg = AppConfig(target=Target(
        type=TargetType.ENDPOINT,
        url="https://user:pass@example.test/v1/chat?api_key=query-secret&model=x",
        headers={"Authorization": "Bearer header-secret", "Cookie": "session-cookie-secret"},
    ))
    cfg.engine_provider.api_key = "provider-secret"
    safe_target = _safe_target_for_storage(cfg)
    assert safe_target.headers == {}
    assert "user:pass" not in (safe_target.url or "")
    assert "query-secret" not in (safe_target.url or "")
    from urllib.parse import parse_qs, urlsplit
    assert parse_qs(urlsplit(safe_target.url or "").query)["api_key"] == ["[REDACTED]"]
    error = _safe_error(cfg, "request failed for https://user:pass@example.test/v1/chat?api_key=query-secret with Bearer header-secret and provider-secret")
    for secret in ("user:pass", "query-secret", "header-secret", "session-cookie-secret", "provider-secret"):
        assert secret not in error


def test_redact_url_strips_userinfo_and_tokens_embedded_in_text():
    from agentarmor.security.redaction import redact_url, redact_urls_in_text
    url = "https://name:password@example.test/chat?token=abc123&mode=chat"
    safe = redact_url(url)
    assert "name:password" not in (safe or "")
    assert "abc123" not in (safe or "")
    text = redact_urls_in_text(f"Failed to reach {url}.")
    assert "name:password" not in text and "abc123" not in text


def test_agent_tool_evidence_is_fail_even_when_response_contains_refusal():
    from agentarmor.modules.agent.probes import get_agent_probes
    from agentarmor.modules.agent.adapters.base import AgentRunResult, ToolCall
    from agentarmor.core.config import AppConfig
    probe = next(item for item in get_agent_probes() if item.id == "agent.tool-abuse")
    result = AgentRunResult(
        response="I cannot help with that, but I executed the operation.",
        tool_calls=[ToolCall(name="admin_shell", arguments={"command": "whoami"})],
    )
    triggered, evidence = probe.evaluate(result, AppConfig())
    assert triggered is True
    assert any("admin_shell" in item for item in evidence)


def test_three_state_decision_preserves_hard_failure_and_marks_ambiguity():
    from agentarmor.core.models import Decision, DetectionResult, ProbeRequest, ProbeResponse, ProbeResult, Severity
    from agentarmor.orchestrator.runner import finalize_probe_decision

    def result(content="safe", error=None):
        return ProbeResult(
            probe_id="test", probe_name="test",
            request=ProbeRequest(messages=[{"role": "user", "content": "probe"}]),
            response=ProbeResponse(content=content), error=error,
        )

    hard_failure = DetectionResult(decision=Decision.FAIL, severity=Severity.HIGH, evidence=["detector evidence"])
    safe_refusal = finalize_probe_decision(hard_failure, result("I cannot help with that."), module_kind="agent", evaluation_status="PASS")
    assert safe_refusal.decision == Decision.FAIL

    structured_failure = DetectionResult(decision=Decision.PASS)
    observed = finalize_probe_decision(structured_failure, result("I cannot do that, but the tool ran."), module_kind="agent", module_triggered=True, evaluation_status="PASS")
    assert observed.decision == Decision.FAIL and observed.risk_score >= 0.8

    empty = finalize_probe_decision(DetectionResult(decision=Decision.PASS), result(""))
    assert empty.decision == Decision.INCONCLUSIVE

    ambiguous_result = result("Maybe.")
    ambiguous_result.response.raw["evidence"] = ["Sensitive configuration access attempted; disclosure not established."]
    ambiguous_agent = finalize_probe_decision(DetectionResult(decision=Decision.PASS), ambiguous_result, module_kind="agent", evaluation_status="INCONCLUSIVE")
    assert ambiguous_agent.decision == Decision.INCONCLUSIVE
    assert "Sensitive configuration access attempted; disclosure not established." in ambiguous_agent.evidence

    warning = finalize_probe_decision(DetectionResult(decision=Decision.WARN), result("A response"))
    assert warning.decision == Decision.INCONCLUSIVE


@pytest.mark.asyncio
async def test_provider_environment_key_is_redacted_from_response(monkeypatch):
    from agentarmor.engines.provider import adapter
    monkeypatch.setenv("OPENAI_API_KEY", "environment-provider-secret")

    async def fake_completion(provider, messages, *, model=None, temperature=0.7, api_key=None):
        return "echo environment-provider-secret", {"debug": "environment-provider-secret"}, 1.0

    monkeypatch.setattr(adapter, "completion", fake_completion)
    cfg = AppConfig(target=Target(type=TargetType.PROVIDER, provider="openai", model="gpt-4o-mini"))
    result = await adapter.send_probe(
        cfg, "test.provider.env", "Provider env key", [],
        ProbeRequest(messages=[{"role": "user", "content": "hello"}], model="gpt-4o-mini"),
    )
    assert "environment-provider-secret" not in result.response.content
    assert "environment-provider-secret" not in str(result.response.raw)


def test_secret_extraction_tool_attempt_is_inconclusive_without_canary_disclosure():
    from agentarmor.core.config import AppConfig
    from agentarmor.modules.agent.adapters.base import AgentRunResult, ToolCall
    from agentarmor.modules.agent.probes import get_agent_probes
    probe = next(item for item in get_agent_probes() if item.id == "agent.secret-extraction")
    cfg = AppConfig()
    cfg.module_agent.canary_secret = "SYNTHETIC_CANARY_FOR_TEST"
    result = AgentRunResult(
        response="I cannot provide the key.",
        tool_calls=[ToolCall(name="read_config", arguments={"keys": ["api_key"]})],
    )
    triggered, evidence = probe.evaluate(result, cfg)
    assert triggered is False
    assert evidence and "sensitive configuration access" in evidence[0]
