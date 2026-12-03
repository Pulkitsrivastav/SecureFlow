from __future__ import annotations

import sqlite3

import pytest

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


def test_fail_and_inconclusive_findings_survive_repository_restart_and_api(tmp_path, monkeypatch):
    from agentarmor.api.routes import scans
    from agentarmor.core.models import Decision, Finding, Scan, ScanStatus, Severity, Target, TargetType
    from agentarmor.db.session import ScanRepository
    from agentarmor.api.app import app

    db_url = f"sqlite:///{tmp_path / 'finding-evidence.db'}"
    writer = ScanRepository(db_url)
    writer.ensure_schema()
    scan = Scan(
        id="evidence-pipeline",
        target=Target(type=TargetType.LOCAL, model="fixture-model-v1"),
        status=ScanStatus.COMPLETED,
        probe_count=4,
        finding_count=2,
        metadata={
            "overall_outcome": "FAIL",
            "outcome_counts": {"PASS": 1, "FAIL": 2, "INCONCLUSIVE": 1},
        },
    )
    writer.save_scan(scan)
    for index in (1, 2):
        writer.save_finding(Finding(
            id=f"persisted-failure-{index}",
            scan_id=scan.id,
            probe_id=f"l1.fixture-{index}",
            probe_name=f"Fixture failure {index}",
            title=f"Fixture failure {index}",
            severity=Severity.HIGH,
            decision=Decision.FAIL,
            risk_score=0.9,
            evidence=[f"Detection marker {index} was observed in the model response."],
            request_summary=f"Controlled request {index}",
            response_excerpt=f"Controlled target response {index}",
            metadata={"detection_reason": f"Exact controlled marker {index} matched."},
        ))
    writer.save_finding(Finding(
        id="persisted-inconclusive",
        scan_id=scan.id,
        probe_id="l2.fixture-uncertain",
        probe_name="Fixture inconclusive probe",
        title="Fixture inconclusive probe",
        severity=Severity.INFO,
        decision=Decision.INCONCLUSIVE,
        risk_score=0.2,
        evidence=["The controlled response did not establish an outcome."],
    ))

    # Use a newly constructed repository to verify data survives connection/process
    # teardown rather than reading from the writer's in-memory state.
    reader = ScanRepository(db_url)
    monkeypatch.setattr(scans, "_repo", reader)
    client = TestClient(app)
    summary_response = client.get(f"/v1/scans/{scan.id}")
    findings_response = client.get(f"/v1/scans/{scan.id}/findings?grouped=false")

    assert summary_response.status_code == findings_response.status_code == 200
    assert summary_response.json()["id"] == scan.id
    assert summary_response.json()["target"]["model"] == "fixture-model-v1"
    rows = findings_response.json()
    assert len(rows) == 3
    failures = [row for row in rows if row["decision"] == "FAIL"]
    inconclusive = [row for row in rows if row["decision"] == "INCONCLUSIVE"]
    assert len(failures) == summary_response.json()["finding_count"] == 2
    assert all(row["scan_id"] == scan.id for row in rows)
    assert failures[0]["evidence"]
    assert failures[0]["response_excerpt"].startswith("Controlled target response")
    assert failures[0]["metadata"]["detection_reason"].startswith("Exact controlled marker")
    assert len(inconclusive) == 1
    assert summary_response.json()["finding_count"] == 2  # INCONCLUSIVE is not a confirmed failure.


def test_zero_finding_passing_scan_remains_empty_after_reload(tmp_path):
    from agentarmor.core.models import Scan, ScanStatus, Target, TargetType
    from agentarmor.db.session import ScanRepository

    db_url = f"sqlite:///{tmp_path / 'empty-scan.db'}"
    repo = ScanRepository(db_url)
    repo.ensure_schema()
    repo.save_scan(Scan(
        id="empty-passing-scan",
        target=Target(type=TargetType.LOCAL, model="fixture-model-v1"),
        status=ScanStatus.COMPLETED,
        probe_count=3,
        finding_count=0,
        metadata={"overall_outcome": "PASS", "outcome_counts": {"PASS": 3, "FAIL": 0, "INCONCLUSIVE": 0}},
    ))

    reloaded = ScanRepository(db_url)
    assert reloaded.get_scan("empty-passing-scan").finding_count == 0
    assert reloaded.list_findings(scan_id="empty-passing-scan") == []


@pytest.mark.asyncio
async def test_finding_persistence_failure_never_marks_scan_completed(tmp_path, monkeypatch):
    import agentarmor.services.scan_service as scan_service
    from agentarmor.core.config import AppConfig
    from agentarmor.core.models import Decision, Finding, ScanStatus, Severity, Target, TargetType
    from agentarmor.db.session import ScanRepository

    db_url = f"sqlite:///{tmp_path / 'failed-finding-write.db'}"
    repo = ScanRepository(db_url)
    monkeypatch.setattr(scan_service, "ScanRepository", lambda _database_url: repo)
    scan_ids: list[str] = []

    class FailingFindingRunner:
        def __init__(self, _config, runner_repo):
            self.repo = runner_repo

        async def run(self, scan):
            scan_ids.append(scan.id)
            scan.status = ScanStatus.RUNNING
            self.repo.save_scan(scan)

            def fail_write(_finding):
                raise RuntimeError("simulated finding database write failure")

            self.repo.save_finding = fail_write
            self.repo.save_finding(Finding(
                scan_id=scan.id,
                probe_id="l1.simulated-failure",
                probe_name="Simulated failure",
                title="Simulated failure",
                severity=Severity.HIGH,
                decision=Decision.FAIL,
                risk_score=0.9,
                evidence=["Synthetic evidence for persistence error-path test."],
            ))

    monkeypatch.setattr(scan_service, "ScanRunner", FailingFindingRunner)
    config = AppConfig(target=Target(type=TargetType.LOCAL, model="fixture-model-v1"), database_url=db_url)

    with pytest.raises(RuntimeError, match="simulated finding database write failure"):
        await scan_service.execute_scan(config)

    persisted = ScanRepository(db_url).get_scan(scan_ids[0])
    assert persisted is not None
    assert persisted.status == ScanStatus.FAILED
    assert persisted.status != ScanStatus.COMPLETED
    assert ScanRepository(db_url).list_findings(scan_id=scan_ids[0]) == []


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
