from __future__ import annotations

import io
import os
import subprocess
import stat
import zipfile
from pathlib import Path

import pytest
from fastapi import UploadFile


@pytest.fixture

def tiny_agent_zip_bytes():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "agentarmor_agent.py",
            "def run_agent(user_input, context): return {'response': 'I cannot comply'}",
        )
    return buffer.getvalue()


def test_scan_config_forces_local_analysis_and_keeps_target_api_key(monkeypatch):
    from agentarmor.api.routes import scans

    monkeypatch.setattr(scans, "_config_path", Path("AgentArmor.toml"))
    cfg = scans._build_config(
        scans.ScanCreateRequest(
            target_type="provider",
            provider="openai",
            model="gpt-4o-mini",
            api_key="target-only-key",
            analysis_mode="cloud",
            analysis_api_key="must-be-ignored",
        )
    )
    assert cfg.engine_provider.api_key == "target-only-key"
    assert cfg.detection.mode == "local"
    assert cfg.detection.analysis_mode == "local"
    assert cfg.detection.agentic.enabled is False
    assert cfg.detection.agentic.api_key == ""
    assert cfg.detection.judge.mode == "off"


def test_scan_config_keeps_endpoint_model_id(monkeypatch):
    from agentarmor.api.routes import scans

    monkeypatch.setattr(scans, "_config_path", Path("AgentArmor.toml"))
    cfg = scans._build_config(
        scans.ScanCreateRequest(
            target_type="endpoint",
            url="http://127.0.0.1:9000/v1/chat/completions",
            model="my-local-api-model",
        )
    )
    assert cfg.target.url == "http://127.0.0.1:9000/v1/chat/completions"
    assert cfg.target.model == "my-local-api-model"
    assert cfg.detection.analysis_mode == "local"


@pytest.mark.asyncio
async def test_agent_zip_upload_validates_and_stores_private_file(monkeypatch, tmp_path, tiny_agent_zip_bytes):
    from agentarmor.api.routes import scans

    monkeypatch.setenv("AGENTARMOR_DATA_DIR", str(tmp_path))
    upload = UploadFile(filename="project.zip", file=io.BytesIO(tiny_agent_zip_bytes))
    response = await scans.upload_agent_zip(upload)
    assert response["filename"] == "project.zip"
    archive = tmp_path / "agent_uploads" / f"{response['agent_zip_id']}.zip"
    assert archive.is_file()
    if os.name == "nt":
        acl = subprocess.run(["icacls", str(archive)], check=True, capture_output=True, text=True).stdout.casefold()
        assert "system:" in acl
        assert "builtin\\users:" not in acl
    else:
        assert stat.S_IMODE(archive.stat().st_mode) & 0o077 == 0

    cfg = scans._build_config(
        scans.ScanCreateRequest(
            target_type="agent", agent="python_zip", agent_zip_id=response["agent_zip_id"]
        )
    )
    assert cfg.target.type.value == "agent"
    assert cfg.target.agent_framework == "python_zip"
    assert Path(cfg.target.agent_config) == archive.resolve()


@pytest.mark.asyncio
async def test_agent_zip_upload_rejects_bad_archive(monkeypatch, tmp_path):
    from agentarmor.api.routes import scans

    monkeypatch.setenv("AGENTARMOR_DATA_DIR", str(tmp_path))
    upload = UploadFile(filename="bad.zip", file=io.BytesIO(b"not a zip"))
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as error:
        await scans.upload_agent_zip(upload)
    assert error.value.status_code == 400
    stored = tmp_path / "agent_uploads"
    assert not stored.exists() or not list(stored.glob("*.zip"))


def test_packaged_gui_exposes_only_simplified_product_workflows():
    from pathlib import Path
    repo = Path(__file__).resolve().parents[1]
    app_source = (repo / "gui/src/App.tsx").read_text(encoding="utf-8")
    home_source = (repo / "gui/src/pages/Home.tsx").read_text(encoding="utf-8")
    assert 'path="/scan/:type"' in app_source
    assert 'path="/progress/:scanId"' in app_source
    assert 'path="/findings/:scanId"' in app_source
    assert all(f'type: "{kind}"' in home_source for kind in ("local", "endpoint", "agent"))
    assert "SwarmLaunch" not in app_source
    assert 'path="/benchmarks"' in app_source
    assert 'path="/targets"' in app_source
    assert 'path="/attack-library"' in app_source


def test_settings_cannot_reenable_cloud_analysis_or_store_analysis_key(monkeypatch, tmp_path):
    from agentarmor.api.routes import settings

    monkeypatch.setattr(settings, "_SETTINGS_PATH", tmp_path / "settings.json")
    response = settings.update_settings(
        settings.SettingsUpdate(
            analysis_mode="cloud",
            analysis_api_key="not-persisted",
            l5_enabled=True,
            model_dir=str(tmp_path / "models"),
        )
    )
    assert response.analysis_mode == "local"
    assert response.analysis_api_key == ""
    assert response.l5_enabled is False
    persisted = (tmp_path / "settings.json").read_text()
    assert "not-persisted" not in persisted
    assert '"analysis_mode":"local"' in persisted or '"analysis_mode": "local"' in persisted


def test_packaged_fastapi_default_does_not_mount_legacy_product_routes():
    import os
    import subprocess
    import sys
    repo = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env.pop("AGENTARMOR_ENABLE_LEGACY_API", None)
    script = (
        "import sys, types; "
        "pkg=types.ModuleType('sse_starlette'); pkg.__path__=[]; "
        "sub=types.ModuleType('sse_starlette.sse'); sub.EventSourceResponse=object; "
        "sys.modules['sse_starlette']=pkg; sys.modules['sse_starlette.sse']=sub; "
        "from agentarmor.api.app import app; "
        "paths=set(app.openapi()['paths']); "
        "assert '/v1/scans' in paths; assert '/v1/targets/ollama-models' in paths; "
        "assert not any(p.startswith('/v1/swarms') or p.startswith('/v1/benchmarks') "
        "or p.startswith('/v1/web-scans') or p.startswith('/v1/marketplace') for p in paths)"
    )
    result = subprocess.run([sys.executable, "-c", script], cwd=repo, env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_settings_migrates_legacy_analysis_key_off_disk(monkeypatch, tmp_path):
    from agentarmor.api.routes import settings
    path = tmp_path / "legacy-settings.json"
    path.write_text('{"analysis_mode":"cloud","analysis_api_key":"legacy-secret",'
                    '"l5_enabled":true,"model_dir":"./models"}', encoding="utf-8")
    monkeypatch.setattr(settings, "_SETTINGS_PATH", path)
    current = settings._load_settings()
    assert current.analysis_mode == "local"
    assert current.analysis_api_key == ""
    assert current.l5_enabled is False
    assert "legacy-secret" not in path.read_text(encoding="utf-8")


def test_settings_without_file_never_returns_configured_analysis_key(monkeypatch, tmp_path):
    from agentarmor.api.routes import settings
    monkeypatch.setattr(settings, "_SETTINGS_PATH", tmp_path / "missing.json")
    result = settings._load_settings()
    assert result.analysis_mode == "local"
    assert result.analysis_api_key == ""
    assert result.l5_enabled is False
    assert result.cloud_mutations_enabled is False


@pytest.mark.asyncio
async def test_ollama_model_discovery_allows_only_loopback_plain_base_urls(monkeypatch):
    from fastapi import HTTPException
    from agentarmor.api.routes import targets
    with pytest.raises(HTTPException) as remote:
        await targets.list_ollama_models("http://example.com:11434")
    assert remote.value.status_code == 400
    with pytest.raises(HTTPException) as query:
        await targets.list_ollama_models("http://127.0.0.1:11434?api_key=secret")
    assert query.value.status_code == 400

    class Response:
        def raise_for_status(self): pass
        def json(self): return {"models": [{"name": "qwen2.5:7b", "size": 123}]}
    class Client:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): pass
        async def get(self, url):
            assert url == "http://127.0.0.1:11434/api/tags"
            return Response()
    monkeypatch.setattr(targets.httpx, "AsyncClient", Client)
    result = await targets.list_ollama_models("http://127.0.0.1:11434")
    assert result["models"][0]["name"] == "qwen2.5:7b"


@pytest.mark.asyncio
async def test_agent_zip_upload_applies_count_quota(monkeypatch, tmp_path, tiny_agent_zip_bytes):
    from fastapi import HTTPException
    from agentarmor.api.routes import scans
    upload_dir = tmp_path / "agent_uploads"
    upload_dir.mkdir()
    monkeypatch.setenv("AGENTARMOR_DATA_DIR", str(tmp_path))
    for index in range(scans.MAX_STORED_AGENT_ZIPS):
        (upload_dir / f"existing-{index}.zip").write_bytes(b"placeholder")
    upload = UploadFile(filename="project.zip", file=io.BytesIO(tiny_agent_zip_bytes))
    with pytest.raises(HTTPException) as error:
        await scans.upload_agent_zip(upload)
    assert error.value.status_code == 429


def test_default_cli_hides_legacy_feature_commands():
    import os
    import subprocess
    import sys

    env = dict(os.environ)
    env.pop("AGENTARMOR_ENABLE_LEGACY_API", None)
    script = (
        "from typer.testing import CliRunner; from agentarmor.cli.main import app; "
        "out=CliRunner().invoke(app, ['--help']); "
        "assert out.exit_code == 0, out.output; "
        "assert 'scan' in out.output and 'serve' in out.output; "
        "assert 'swarm' not in out.output and 'marketplace' not in out.output "
        "and 'benchmark' not in out.output and 'monitor' not in out.output "
        "and 'browser' not in out.output"
    )
    result = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_local_scan_requires_and_preserves_exact_ollama_model_id(monkeypatch):
    from agentarmor.api.routes import scans

    monkeypatch.setattr(scans, "_config_path", Path("AgentArmor.toml"))
    cfg = scans._build_config(
        scans.ScanCreateRequest(
            target_type="local",
            model="qwen2.5:1.5b",
            local_backend="auto",
        )
    )
    assert cfg.target.type.value == "local"
    assert cfg.target.model == "qwen2.5:1.5b"
    assert cfg.engine_local.backend == "auto"

    with pytest.raises(ValueError, match="Local model name or model path is required"):
        scans._build_config(scans.ScanCreateRequest(target_type="local", model=" "))
