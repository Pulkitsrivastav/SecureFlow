from __future__ import annotations

import sqlite3

from fastapi.testclient import TestClient


def test_scan_repository_preserves_exact_target_identity(tmp_path):
    from agentarmor.core.models import Scan, Target, TargetType
    from agentarmor.db.session import ScanRepository

    repo = ScanRepository(f"sqlite:///{tmp_path / 'identity.db'}")
    repo.ensure_schema()
    target = Target(type=TargetType.LOCAL, model="qwen2.5-coder:7b", url=None)
    scan = Scan(target=target)
    repo.save_scan(scan)

    loaded = repo.get_scan(scan.id)
    listed, total = repo.list_scans(limit=10)
    assert loaded is not None
    assert loaded.target.type == TargetType.LOCAL
    assert loaded.target.model == "qwen2.5-coder:7b"
    assert total == 1
    assert listed[0].target.model == "qwen2.5-coder:7b"


def test_scan_schema_migrates_existing_database_without_target_json(tmp_path):
    from agentarmor.db.models import init_db

    db_path = tmp_path / "legacy.db"
    con = sqlite3.connect(db_path)
    con.execute("""
        CREATE TABLE scans (
            id VARCHAR(36) PRIMARY KEY,
            target_type VARCHAR(32) NOT NULL,
            target_url VARCHAR(2048),
            status VARCHAR(32),
            probe_count INTEGER,
            finding_count INTEGER,
            metadata_json TEXT,
            started_at DATETIME,
            completed_at DATETIME,
            created_at DATETIME
        )
    """)
    con.commit()
    con.close()

    init_db(f"sqlite:///{db_path}")
    con = sqlite3.connect(db_path)
    columns = {row[1] for row in con.execute("PRAGMA table_info(scans)")}
    con.close()
    assert "target_json" in columns


def test_targets_api_persists_only_credential_free_configuration(tmp_path, monkeypatch):
    from agentarmor.api.routes import targets
    from agentarmor.db.session import TargetRepository

    monkeypatch.setattr(targets, "_repo", TargetRepository(f"sqlite:///{tmp_path / 'targets.db'}"))
    client = TestClient(__import__("agentarmor.api.app", fromlist=["app"]).app)

    created = client.post("/v1/targets", json={
        "name": "Qwen local",
        "type": "local",
        "configuration": {"model": "qwen2.5-coder:7b", "local_backend": "ollama"},
    })
    assert created.status_code == 200, created.text
    assert created.json()["config"]["model"] == "qwen2.5-coder:7b"

    listing = client.get("/v1/targets")
    assert listing.status_code == 200
    assert listing.json()["total"] == 1

    rejected = client.post("/v1/targets", json={
        "name": "Should not persist key", "type": "provider",
        "configuration": {"provider": "openai", "model": "gpt-test", "api_key": "never-store"},
    })
    assert rejected.status_code == 422

    deleted = client.delete(f"/v1/targets/{created.json()['id']}")
    assert deleted.status_code == 200
    assert client.get("/v1/targets").json()["total"] == 0


def test_attack_library_returns_exact_documented_13_scenarios():
    from agentarmor.api.app import app

    response = TestClient(app).get("/v1/attack-library")
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["total"] == 13
    assert data["layers"] == {"L1": 4, "L2": 5, "L3": 4}


def test_scan_history_api_lists_persisted_scans(tmp_path, monkeypatch):
    from agentarmor.api.routes import scans
    from agentarmor.core.models import Scan, Target, TargetType
    from agentarmor.db.session import ScanRepository
    from agentarmor.api.app import app

    repo = ScanRepository(f"sqlite:///{tmp_path / 'history.db'}")
    repo.ensure_schema()
    scan = Scan(target=Target(type=TargetType.LOCAL, model="qwen2.5:1.5b"))
    repo.save_scan(scan)
    monkeypatch.setattr(scans, "_repo", repo)

    response = TestClient(app).get("/v1/scans?limit=10&offset=0")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["total"] == 1
    assert payload["items"][0]["target"]["model"] == "qwen2.5:1.5b"


def test_default_api_exposes_benchmarks_under_history_namespace():
    from agentarmor.api.app import app

    # FastAPI 0.135+ lazily materializes routes added through include_router;
    # OpenAPI exposes the same public API path set consistently across versions.
    paths = set(app.openapi()["paths"])
    assert "/v1/history/benchmarks" in paths
    assert "/v1/history/benchmarks/{benchmark_id}" in paths


def test_benchmark_history_handles_model_and_tool_comparison_rows(tmp_path):
    from datetime import datetime, timezone
    from agentarmor.benchmark.models import BenchmarkRun, BenchmarkStatus
    from agentarmor.benchmark.tools_comparison.models import ToolsComparisonRun
    from agentarmor.db.benchmark_session import BenchmarkRepository

    repo = BenchmarkRepository(f"sqlite:///{tmp_path / 'benchmarks.db'}")
    repo.ensure_schema()
    model_run = BenchmarkRun(suite_id="owasp", suite_name="OWASP", status=BenchmarkStatus.COMPLETED)
    repo.save_run(model_run)
    tool_run = ToolsComparisonRun(suite="owasp-llm01", targets=["corpus"], completed_at=datetime.now(timezone.utc))
    repo.save_tools_comparison(tool_run)

    rows = repo.list_summaries(limit=10)
    assert len(rows) == 2
    assert {row["kind"] for row in rows} == {"model", "tools_comparison"}


def test_in_progress_tool_benchmark_is_persisted_as_running(tmp_path):
    from agentarmor.benchmark.tools_comparison.models import ToolsComparisonRun
    from agentarmor.db.benchmark_session import BenchmarkRepository

    repo = BenchmarkRepository(f"sqlite:///{tmp_path / 'tools-running.db'}")
    repo.ensure_schema()
    placeholder = ToolsComparisonRun(suite="owasp-llm01", targets=["corpus"])
    repo.save_tools_comparison(placeholder)
    rows = repo.list_summaries()
    assert rows[0]["status"] == "running"
    assert repo.get_tools_comparison(placeholder.id) is not None
