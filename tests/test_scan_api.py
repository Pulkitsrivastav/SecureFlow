"""Scan API tests for GUI integration."""

import pytest
import io
import zipfile
from fastapi.testclient import TestClient
from pathlib import Path

from agentarmor.api.app import app
from agentarmor.core.models import Decision, Finding, Scan, ScanStatus, Severity, Target, TargetType
from agentarmor.db.session import ScanRepository

client = TestClient(app)


def _save_scan_with_reports(repo, scan_id: str, report_paths: list[str]) -> None:
    scan = Scan(
        id=scan_id,
        target=Target(type=TargetType.ENDPOINT, url="http://127.0.0.1:8010/v1/chat/completions"),
        status=ScanStatus.COMPLETED,
        probe_count=3,
        finding_count=1,
        metadata={"reports": report_paths},
    )
    repo.save_scan(scan)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_settings_roundtrip():
    r = client.get("/v1/settings")
    assert r.status_code == 200
    r2 = client.put("/v1/settings", json={"l5_enabled": False, "portable_mode": True})
    assert r2.status_code == 200
    assert r2.json()["portable_mode"] is True


@pytest.mark.asyncio
async def test_create_agent_scan(monkeypatch, detection_config, tmp_path):
    import agentarmor.api.routes.scans as scans_routes

    monkeypatch.setattr(scans_routes, "_app_config", scans_routes._app_config.model_copy())
    scans_routes._app_config.detection = detection_config
    monkeypatch.setenv("AGENTARMOR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(scans_routes, "_repo", ScanRepository(f"sqlite:///{tmp_path / 'agent-scan-api.db'}"))
    scans_routes._repo.ensure_schema()

    async def fake_execute(config, scan_id=None, **kwargs):
        from agentarmor.core.models import Scan, ScanStatus, Target, TargetType

        scan = Scan(
            id=scan_id or "test",
            target=Target(type=TargetType.AGENT, agent_framework="crewai"),
            status=ScanStatus.COMPLETED,
            probe_count=5,
            finding_count=3,
            metadata={"reports": ["/tmp/scan-test.html"]},
        )
        scans_routes._repo.save_scan(scan)
        return scan, []

    monkeypatch.setattr("agentarmor.api.routes.scans.execute_scan", fake_execute)

    archive_bytes = io.BytesIO()
    with zipfile.ZipFile(archive_bytes, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agentarmor_agent.py", "def run_agent(user_input, context): return {'response': 'safe'}")
    archive_bytes.seek(0)
    upload = client.post("/v1/scans/agent-zip", files={"file": ("agent.zip", archive_bytes.getvalue(), "application/zip")})
    assert upload.status_code == 200, upload.text
    upload_id = upload.json()["agent_zip_id"]
    r = client.post("/v1/scans", json={
        "target_type": "agent", "agent": "crewai_zip", "agent_zip_id": upload_id
    })
    assert r.status_code == 200, r.text
    scan_id = r.json()["scan_id"]

    import time

    time.sleep(0.2)
    r2 = client.get(f"/v1/scans/{scan_id}")
    assert r2.status_code == 200
    assert r2.json()["finding_count"] == 3

    r3 = client.get(f"/v1/scans/{scan_id}/reports")
    assert "/tmp/scan-test.html" in r3.json()["reports"]


def test_scan_summary_and_findings_are_scoped_to_the_same_scan(tmp_path, monkeypatch):
    import agentarmor.api.routes.scans as scans_routes

    repo = ScanRepository(f"sqlite:///{tmp_path / 'summary-findings.db'}")
    repo.ensure_schema()
    monkeypatch.setattr(scans_routes, "_repo", repo)
    repo.save_scan(Scan(
        id="summary-only-failures",
        target=Target(type=TargetType.AGENT, agent_framework="crewai"),
        status=ScanStatus.COMPLETED,
        probe_count=5,
        finding_count=3,
        metadata={"outcome_counts": {"FAIL": 3}},
    ))
    repo.save_scan(Scan(
        id="genuinely-empty",
        target=Target(type=TargetType.LOCAL, model="fixture-model"),
        status=ScanStatus.COMPLETED,
        probe_count=5,
        finding_count=0,
        metadata={"overall_outcome": "PASS", "outcome_counts": {"PASS": 5, "FAIL": 0}},
    ))
    repo.save_scan(Scan(
        id="different-scan-with-finding",
        target=Target(type=TargetType.LOCAL, model="other-fixture-model"),
        status=ScanStatus.COMPLETED,
        probe_count=1,
        finding_count=1,
    ))
    repo.save_finding(Finding(
        id="finding-belongs-to-different-scan",
        scan_id="different-scan-with-finding",
        probe_id="l1.fixture",
        probe_name="Other scan finding",
        title="Other scan finding",
        severity=Severity.HIGH,
        decision=Decision.FAIL,
        risk_score=0.9,
        evidence=["This evidence belongs only to the other scan."],
    ))

    summary = client.get("/v1/scans/summary-only-failures")
    details = client.get("/v1/scans/summary-only-failures/findings?grouped=false")
    empty_summary = client.get("/v1/scans/genuinely-empty")
    empty_details = client.get("/v1/scans/genuinely-empty/findings?grouped=false")
    other_scan_details = client.get("/v1/scans/different-scan-with-finding/findings?grouped=false")

    assert summary.status_code == details.status_code == 200
    assert summary.json()["id"] == "summary-only-failures"
    assert summary.json()["finding_count"] == 3
    assert details.json() == []
    assert empty_summary.json()["id"] == "genuinely-empty"
    assert empty_summary.json()["finding_count"] == 0
    assert empty_details.json() == []
    assert other_scan_details.status_code == 200
    assert [finding["scan_id"] for finding in other_scan_details.json()] == ["different-scan-with-finding"]


def test_download_report_happy_path(tmp_path, monkeypatch):
    import agentarmor.api.routes.scans as scans_routes

    html_path = tmp_path / "scan-dl-test.html"
    html_path.write_text("<html><body>report</body></html>", encoding="utf-8")

    monkeypatch.setattr(scans_routes, "_app_config", scans_routes._app_config.model_copy())
    scans_routes._app_config.reporting.output_dir = str(tmp_path)
    scans_routes._repo.ensure_schema()
    _save_scan_with_reports(scans_routes._repo, "dl-test", [str(html_path)])

    r = client.get("/v1/scans/dl-test/reports/download?format=html")
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
    assert b"report" in r.content


def test_download_report_missing(tmp_path, monkeypatch):
    import agentarmor.api.routes.scans as scans_routes

    monkeypatch.setattr(scans_routes, "_app_config", scans_routes._app_config.model_copy())
    scans_routes._app_config.reporting.output_dir = str(tmp_path)
    scans_routes._repo.ensure_schema()
    _save_scan_with_reports(scans_routes._repo, "missing-dl", [])

    r = client.get("/v1/scans/missing-dl/reports/download?format=pdf")
    assert r.status_code == 404


def test_download_report_path_traversal(tmp_path, monkeypatch):
    import agentarmor.api.routes.scans as scans_routes

    outside = tmp_path.parent / "outside-secret.html"
    outside.write_text("secret", encoding="utf-8")

    monkeypatch.setattr(scans_routes, "_app_config", scans_routes._app_config.model_copy())
    scans_routes._app_config.reporting.output_dir = str(tmp_path)
    scans_routes._repo.ensure_schema()
    _save_scan_with_reports(scans_routes._repo, "traversal-test", [str(outside)])

    r = client.get("/v1/scans/traversal-test/reports/download?format=html")
    assert r.status_code == 403


def test_download_report_zip(tmp_path, monkeypatch):
    import agentarmor.api.routes.scans as scans_routes

    html_path = tmp_path / "scan-zip-test.html"
    json_path = tmp_path / "scan-zip-test.json"
    html_path.write_text("<html></html>", encoding="utf-8")
    json_path.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(scans_routes, "_app_config", scans_routes._app_config.model_copy())
    scans_routes._app_config.reporting.output_dir = str(tmp_path)
    scans_routes._repo.ensure_schema()
    _save_scan_with_reports(scans_routes._repo, "zip-test", [str(html_path), str(json_path)])

    r = client.get("/v1/scans/zip-test/reports/download?format=zip")
    assert r.status_code == 200
    assert "application/zip" in r.headers.get("content-type", "")
    assert len(r.content) > 0
