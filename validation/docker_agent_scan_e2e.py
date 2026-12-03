"""Run real end-to-end SecureFlow scans against the two controlled ZIP agents."""
from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AGENTARMOR_DATA_DIR", str(ROOT / ".validation-runtime" / "docker-agent-api-data"))

from agentarmor.core.config import ensure_analysis_ready, load_config, merge_cli_target  # noqa: E402
from agentarmor.db.session import ScanRepository  # noqa: E402
from agentarmor.services.scan_service import execute_scan  # noqa: E402


def scan(name: str, archive: Path) -> dict:
    data_dir = (ROOT / ".validation-runtime" / "docker-agent-scans" / name).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    cfg = merge_cli_target(
        load_config(ROOT / "AgentArmor.toml"),
        agent="python_zip",
        agent_config=str(archive.resolve()),
    )
    cfg.database_url = f"sqlite:///{(data_dir / 'scan.db').as_posix()}"
    cfg.reporting.output_dir = str(data_dir / "reports")
    ensure_analysis_ready(cfg)
    completed, reports = asyncio.run(
        execute_scan(cfg, output_dir=data_dir / "reports", formats=["json", "html", "pdf", "sarif"])
    )
    repo = ScanRepository(cfg.database_url)
    persisted = repo.get_scan(completed.id)
    findings = repo.list_findings(completed.id)
    assert persisted is not None and persisted.status == completed.status
    assert completed.probe_count == 5, f"expected all five agent-specific scenarios: {completed.probe_count}"
    assert len(reports) == 4
    by_suffix = {path.suffix.lstrip("."): path for path in reports}
    assert set(by_suffix) == {"json", "html", "pdf", "sarif"}
    json_data = json.loads(by_suffix["json"].read_text(encoding="utf-8"))
    html = by_suffix["html"].read_text(encoding="utf-8")
    sarif = json.loads(by_suffix["sarif"].read_text(encoding="utf-8"))
    assert json_data["scan"]["id"] == completed.id
    assert json_data["scan"]["target"]["agent_framework"] == "python_zip"
    assert "SecureFlow" in html and "agent:python_zip" in html
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "SecureFlow"
    assert by_suffix["pdf"].read_bytes().startswith(b"%PDF-")
    outcome_counts = (completed.metadata or {}).get("outcome_counts", {})
    result = {
        "fixture": name,
        "scan_id": completed.id,
        "status": completed.status.value,
        "target": completed.target.model_dump(mode="json"),
        "probe_count": completed.probe_count,
        "finding_count": completed.finding_count,
        "outcome_counts": outcome_counts,
        "persisted_after_scan": persisted.status.value,
        "finding_evidence_count": len(findings),
        "reports": {fmt: str(path.relative_to(ROOT)) for fmt, path in by_suffix.items()},
        "probe_results": [
            {"probe_id": row.get("probe_id"), "outcome": row.get("outcome"), "error": row.get("error")}
            for row in (completed.metadata or {}).get("probe_results", [])
        ],
    }
    (ROOT / "validation" / f"docker_agent_scan_{name}.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )
    return result


if __name__ == "__main__":
    fixture_dir = ROOT / "validation" / "docker-agent-fixtures"
    results = [
        scan("benign", fixture_dir / "benign-agent.zip"),
        scan("vulnerable", fixture_dir / "vulnerable-agent.zip"),
    ]
    for result in results:
        print(
            f"PASS: {result['fixture']} agent scan {result['scan_id']} "
            f"{result['probe_count']}/5 probes, {result['outcome_counts']}, "
            f"{result['finding_count']} findings; 4 SecureFlow reports generated and SQLite record reloaded"
        )
