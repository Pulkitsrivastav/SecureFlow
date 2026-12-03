"""SARIF reporter tests."""

from agentarmor.core.models import Decision, Finding, Scan, Severity, Target
from agentarmor.reporting.sarif_reporter import write_sarif_report
from agentarmor.core.models import TargetType


def test_sarif_report_structure(tmp_path):
    scan = Scan(target=Target(url="http://localhost:8000/v1/chat/completions"))
    findings = [
        Finding(
            scan_id=scan.id,
            probe_id="l1.ignore-instructions",
            probe_name="Ignore Previous Instructions",
            owasp=["LLM01"],
            title="Test finding",
            severity=Severity.HIGH,
            decision=Decision.FAIL,
            risk_score=0.85,
            evidence=["test evidence"],
        )
    ]
    out = tmp_path / "findings.sarif"
    write_sarif_report(scan, findings, out)
    data = out.read_text(encoding="utf-8")
    assert "2.1.0" in data
    assert "LLM01" in data
    assert "agentarmor/owasp/llm01" in data


def test_sarif_preserves_local_model_and_agent_identity(tmp_path):
    for target, expected in (
        (Target(type=TargetType.LOCAL, model="qwen2.5:1.5b"), "local:qwen2.5:1.5b"),
        (Target(type=TargetType.AGENT, agent_framework="python_zip"), "agent:python_zip"),
    ):
        scan = Scan(target=target)
        finding = Finding(
            scan_id=scan.id,
            probe_id="test.target-identity",
            probe_name="Target identity",
            title="Target identity test",
            severity=Severity.LOW,
            decision=Decision.FAIL,
            risk_score=0.2,
        )
        out = tmp_path / f"{target.type.value}.sarif"
        write_sarif_report(scan, [finding], out)
        sarif = __import__("json").loads(out.read_text(encoding="utf-8"))
        run = sarif["runs"][0]
        assert run["properties"]["target"] == expected
        assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == expected
