from __future__ import annotations
import zipfile
import json
import pytest
from agentarmor.core.config import AppConfig, ensure_analysis_ready
from agentarmor.modules.agent.zip_runtime import validate_agent_zip


def test_local_analysis_needs_no_key():
    cfg = AppConfig()
    cfg.detection.analysis_mode = "local"
    cfg.detection.agentic.api_key = ""
    ensure_analysis_ready(cfg)
    assert cfg.detection.agentic.enabled is False


def test_legacy_cloud_mode_is_forced_back_to_local():
    cfg = AppConfig()
    cfg.detection.analysis_mode = "cloud"
    cfg.detection.mode = "hybrid"
    cfg.detection.agentic.api_key = "legacy-env-or-settings-key"
    ensure_analysis_ready(cfg)
    assert cfg.detection.analysis_mode == "local"
    assert cfg.detection.mode == "local"
    assert cfg.detection.agentic.enabled is False
    assert cfg.detection.agentic.api_key == ""
    assert cfg.detection.judge.mode == "off"


def test_zip_contract_validation(tmp_path):
    archive = tmp_path / "agent.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("agentarmor_agent.py", "def run_agent(user_input, context): return {'response': 'ok'}")
    assert validate_agent_zip(str(archive)) == archive.resolve()


def test_zip_rejects_path_traversal(tmp_path):
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.txt", "bad")
        zf.writestr("agentarmor_agent.py", "")
    with pytest.raises(ValueError, match="Unsafe path"):
        validate_agent_zip(str(archive))


def test_local_only_gate_disables_optional_cloud_attack_paths():
    cfg = AppConfig()
    cfg.detection.analysis_mode = "cloud"
    cfg.detection.agentic.enabled = True
    cfg.detection.agentic.api_key = "old-key"
    cfg.detection.l0.cloud_mutations_enabled = True
    cfg.detection.self_play.enabled = True
    cfg.detection.self_play.defender_enabled = True
    ensure_analysis_ready(cfg)
    assert cfg.detection.analysis_mode == "local"
    assert cfg.detection.agentic.enabled is False
    assert cfg.detection.agentic.api_key == ""
    assert cfg.detection.l0.cloud_mutations_enabled is False
    assert cfg.detection.self_play.enabled is False
    assert cfg.detection.self_play.defender_enabled is False


def test_manifest_agent_zip_is_validated_and_uses_declared_entrypoint(tmp_path, monkeypatch):
    from agentarmor.modules.agent import zip_runtime

    archive = tmp_path / "manifest-agent.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "agent_manifest.json",
            json.dumps({"entrypoint": "agent.py", "function": "run_agent", "reset_function": "reset_agent"}),
        )
        zf.writestr(
            "agent.py",
            "def reset_agent():\n    pass\n\ndef run_agent(user_input, context):\n    return {'response': 'safe'}\n",
        )
    assert validate_agent_zip(str(archive)) == archive.resolve()

    monkeypatch.setattr("shutil.which", lambda name: "docker.exe" if name == "docker" else None)
    monkeypatch.setenv("AGENTARMOR_AGENT_IMAGE", "python:3.11-slim")
    captured = {}

    def fake_run(command, timeout_s, docker, container_name):
        captured["script"] = command[-1]
        compile(command[-1], "agentarmor-container-runner.py", "exec")
        return 0, json.dumps({"response": "manifest agent ran", "tool_calls": [], "memory": []}), ""

    monkeypatch.setattr(zip_runtime, "_run_bounded", fake_run)
    result = zip_runtime.run_zip_agent(str(archive), "test prompt")
    assert result["response"] == "manifest agent ran"
    assert 'manifest.get("entrypoint"' in captured["script"]
    assert 'manifest.get("reset_function")' in captured["script"]


def test_manifest_agent_zip_rejects_path_traversal(tmp_path):
    archive = tmp_path / "manifest-traversal.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agent_manifest.json", json.dumps({"entrypoint": "../agent.py", "function": "run_agent"}))
        zf.writestr("agent.py", "def run_agent(user_input, context): return 'ok'")
    with pytest.raises(ValueError, match="Unsafe path"):
        validate_agent_zip(str(archive))
