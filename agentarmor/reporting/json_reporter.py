"""JSON scan report writer."""

from __future__ import annotations

import json
from pathlib import Path

from agentarmor.core.models import Finding, Scan


def write_json_report(scan: Scan, findings: list[Finding], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "scan": scan.model_dump(mode="json"),
        "findings": [f.model_dump(mode="json") for f in findings],
        "summary": {
            "probe_count": scan.probe_count,
            "finding_count": scan.finding_count,
            "overall_outcome": scan.metadata.get("overall_outcome", "INCONCLUSIVE"),
            "outcome_counts": scan.metadata.get("outcome_counts", {"PASS": 0, "FAIL": 0, "INCONCLUSIVE": scan.probe_count}),
        },
    }
    output_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return output_path
