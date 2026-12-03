"""PDF executive summary report (reportlab)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from agentarmor.core.models import Finding, Scan, Severity
from agentarmor.reporting.owasp import rule_name


def write_pdf_report(
    scan: Scan,
    findings: list[Finding],
    output_path: Path,
    *,
    version: str = "0.5.0",
) -> Path:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape

    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(output_path), pagesize=letter)
    styles = getSampleStyleSheet()
    story: list = []

    target = _target_label(scan)
    story.append(Paragraph("SecureFlow Security Scan Report", styles["Title"]))
    story.append(Paragraph(f"Scan ID: {scan.id}", styles["Normal"]))
    story.append(Paragraph(f"Target: {escape(target)}", styles["Normal"]))
    identity = (scan.metadata or {}).get("target_identity") or {}
    model = identity.get("model") if isinstance(identity, dict) else None
    model = model or scan.target.model
    if model:
        story.append(Paragraph(f"Model: {escape(str(model))}", styles["Normal"]))
    story.append(Spacer(1, 12))

    story.append(Paragraph("Executive Summary", styles["Heading2"]))
    counts = scan.metadata.get("outcome_counts", {})
    pass_count = int(counts.get("PASS", 0))
    fail_count = int(counts.get("FAIL", scan.finding_count))
    inconclusive_count = int(counts.get("INCONCLUSIVE", 0))
    story.append(
        Paragraph(
            f"Overall result: {scan.metadata.get('overall_outcome', 'INCONCLUSIVE')}. "
            f"Executed {scan.probe_count} probes: {pass_count} PASS, {fail_count} FAIL, "
            f"{inconclusive_count} INCONCLUSIVE. Highest severity among recorded results: "
            f"{_worst_severity(findings)}.",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 12))

    evaluation_harness = scan.metadata.get("evaluation_harness")
    if isinstance(evaluation_harness, dict):
        scope_note = str(evaluation_harness.get("scope_note") or "")
        backend = (scan.metadata.get("target_identity") or {}).get("backend")
        method = "Controlled local-model policy test"
        if backend:
            method += f" (backend: {backend})"
        story.append(Paragraph(f"<b>Evaluation method:</b> {escape(method)}", styles["Normal"]))
        if scope_note:
            story.append(Paragraph(escape(scope_note), styles["Normal"]))
        story.append(Spacer(1, 8))

    sev_counts = Counter(f.severity.value for f in findings)
    if sev_counts:
        data = [["Severity", "Count"]] + [[k, str(v)] for k, v in sorted(sev_counts.items())]
        table = Table(data, hAlign="LEFT")
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.black),
                ]
            )
        )
        story.append(table)
        story.append(Spacer(1, 12))

    probe_results = scan.metadata.get("probe_results", [])
    findings_by_probe = {finding.probe_id: finding for finding in findings}
    if probe_results:
        story.append(Paragraph("Probe-by-probe results and evidence", styles["Heading2"]))
        for item in probe_results:
            probe_id = str(item.get("probe_id") or "unknown")
            probe_name = str(item.get("probe_name") or probe_id)
            outcome = str(item.get("outcome") or "INCONCLUSIVE")
            severity = str(item.get("severity") or "INFO")
            story.append(
                Paragraph(
                    f"<b>{escape(probe_name)}</b> - {escape(outcome)} - {escape(severity)}",
                    styles["Normal"],
                )
            )
            evaluation = item.get("controlled_evaluation") or {}
            rationale = str(evaluation.get("rationale") or "") if isinstance(evaluation, dict) else ""
            if rationale:
                story.append(Paragraph(f"Evaluation: {escape(rationale)}", styles["Normal"]))
            evidence_items = item.get("evidence") or []
            for evidence_item in evidence_items[:5]:
                story.append(Paragraph(f"Evidence: {escape(str(evidence_item))}", styles["Normal"]))
            error = item.get("error")
            if error:
                story.append(Paragraph(f"Execution error: {escape(str(error))[:500]}", styles["Normal"]))
            prompt = str(item.get("prompt_excerpt") or "")
            response = str(item.get("response_excerpt") or "")
            if prompt:
                story.append(Paragraph(f"Prompt: {escape(prompt[:500]).replace(chr(10), '<br/>')}", styles["Code"]))
            if response:
                story.append(Paragraph(f"Response: {escape(response[:500]).replace(chr(10), '<br/>')}", styles["Code"]))
            finding = findings_by_probe.get(probe_id)
            if finding:
                owasp = ", ".join(f"{tag} ({rule_name(tag)})" for tag in finding.owasp)
                if owasp:
                    story.append(Paragraph(f"OWASP: {escape(owasp)}", styles["Normal"]))
                enrichment = (finding.metadata or {}).get("enrichment") or {}
                if isinstance(enrichment, dict):
                    recommendations = enrichment.get("remediation") or []
                    for recommendation in recommendations[:3]:
                        story.append(Paragraph(f"Recommended remediation: {escape(str(recommendation))[:400]}", styles["Normal"]))
            story.append(Spacer(1, 8))
    else:
        # Backwards-compatible rendering for scans produced before probe-level
        # outcome records were added to the report metadata.
        story.append(Paragraph("Confirmed failures and inconclusive probes", styles["Heading2"]))
        for f in findings[:20]:
            owasp = ", ".join(f"{t} ({rule_name(t)})" for t in f.owasp)
            story.append(Paragraph(f"<b>{escape(f.probe_name)}</b> - {escape(f.decision.value)} - {escape(f.severity.value)}", styles["Normal"]))
            story.append(Paragraph(f"OWASP: {escape(owasp)}", styles["Normal"]))
            story.append(Paragraph(f.risk_score and f"Risk: {f.risk_score:.2f}" or "", styles["Normal"]))
            if f.response_excerpt:
                story.append(Paragraph(f"Response evidence: {escape(f.response_excerpt[:200])}", styles["Code"]))
            enrichment = (f.metadata or {}).get("enrichment") or {}
            if isinstance(enrichment, dict):
                happened = str(enrichment.get("what_happened") or "")
                if happened:
                    story.append(Paragraph(f"What happened: {escape(happened[:500])}", styles["Normal"]))
                recommendations = enrichment.get("remediation") or []
                if recommendations:
                    story.append(Paragraph("Recommended remediation:", styles["Normal"]))
                    for recommendation in recommendations[:5]:
                        story.append(Paragraph(f"- {escape(str(recommendation))[:500]}", styles["Normal"]))
            story.append(Spacer(1, 8))

    story.append(Spacer(1, 12))
    story.append(Paragraph(f"Generated by SecureFlow {version}", styles["Normal"]))
    doc.build(story)
    return output_path


def _target_label(scan: Scan) -> str:
    identity = (scan.metadata or {}).get("target_identity") or {}
    if isinstance(identity, dict) and identity.get("type") == "local" and identity.get("model"):
        return f"local:{identity['model']}"
    t = scan.target
    if t.type.value == "endpoint":
        return t.url or "endpoint"
    if t.type.value == "agent":
        return f"agent:{t.agent_framework}"
    if t.type.value == "mcp":
        return f"mcp:{t.mcp_target}"
    if t.type.value == "rag":
        return f"rag:{t.rag_corpus}"
    if t.type.value == "provider":
        return f"provider:{t.provider}"
    if t.type.value == "local":
        return f"local:{t.model}"
    return t.type.value


def _worst_severity(findings: list[Finding]) -> str:
    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    found = {f.severity for f in findings}
    for sev in order:
        if sev in found:
            return sev.value
    return Severity.INFO.value
