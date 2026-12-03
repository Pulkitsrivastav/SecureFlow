"""SARIF 2.1 report writer for GitHub Security integration."""

from __future__ import annotations

import json
from pathlib import Path

from agentarmor.core.models import Finding, Scan
from agentarmor.reporting.owasp import rule_id, rule_name


def _target_label(scan: Scan) -> str:
    identity = (scan.metadata or {}).get("target_identity") or {}
    if isinstance(identity, dict) and identity.get("type") == "local" and identity.get("model"):
        return f"local:{identity['model']}"
    target = scan.target
    if target.type.value == "endpoint":
        return target.url or "endpoint"
    if target.type.value == "provider":
        return f"provider:{target.provider or 'unknown'}:{target.model or 'unknown'}"
    if target.type.value == "local":
        return f"local:{target.model or 'unknown'}"
    if target.type.value == "agent":
        return f"agent:{target.agent_framework or 'unknown'}"
    if target.type.value == "mcp":
        return f"mcp:{target.mcp_target or 'unknown'}"
    if target.type.value == "rag":
        return f"rag:{target.rag_corpus or 'unknown'}"
    return target.type.value


def write_sarif_report(scan: Scan, findings: list[Finding], output_path: Path) -> Path:
    rules: dict[str, dict] = {}
    results = []

    for finding in findings:
        primary_owasp = finding.owasp[0] if finding.owasp else "LLM01"
        rid = rule_id(primary_owasp)
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": rule_name(primary_owasp),
                "shortDescription": {"text": rule_name(primary_owasp)},
                "properties": {"owasp": finding.owasp},
            }
        sarif_result = {
                "ruleId": rid,
                "kind": "fail" if finding.decision.value == "FAIL" else "review",
                "level": _sarif_level(finding.severity.value) if finding.decision.value == "FAIL" else "note",
                "message": {"text": finding.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _target_label(scan)},
                        }
                    }
                ],
                "properties": {
                    "probe_id": finding.probe_id,
                    "decision": finding.decision.value,
                    "severity": finding.severity.value,
                    "risk_score": finding.risk_score,
                    "owasp": finding.owasp,
                    "evidence": finding.evidence,
                    "detection_layers": finding.metadata.get("detection_layers", {}),
                },
            }
        results.append(sarif_result)

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecureFlow",
                        "version": "0.1.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "target": _target_label(scan),
                    "overall_outcome": (scan.metadata or {}).get("overall_outcome", "INCONCLUSIVE"),
                    "outcome_counts": (scan.metadata or {}).get("outcome_counts", {}),
                },
            }
        ],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return output_path


def _sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"
