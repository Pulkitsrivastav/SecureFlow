import { Finding, ScanSummary } from "../api/client";
import { getEnrichment } from "./IssueDetail";
import { Badge, severityTone } from "./ui/Badge";
import { Card } from "./ui/Card";

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

function targetLabel(scan: ScanSummary): string {
  const t = scan.target ?? {};
  const type = String(t.type ?? "endpoint");
  if (type === "provider") {
    return `${String(t.provider ?? "cloud")} · ${String(t.model ?? "model")}`;
  }
  if (type === "agent") return `Agent · ${String(t.agent_framework ?? "framework")}`;
  if (type === "mcp") return `MCP · ${String(t.mcp_target ?? "target")}`;
  if (type === "rag") return `RAG · ${String(t.rag_corpus ?? "corpus")}`;
  if (type === "local") return `Local · ${String(t.model ?? "model")}`;
  if (scan.metadata?.page_url) return String(scan.metadata.page_url);
  return String(t.url ?? type);
}

function buildVerdict(findings: Finding[], scan: ScanSummary | null): string {
  const outcome = scan?.metadata?.overall_outcome;
  const counts = scan?.metadata?.outcome_counts;
  const summarizedFailures = counts?.FAIL ?? scan?.finding_count ?? 0;
  if (findings.length === 0 && summarizedFailures > 0) {
    return `The scan summary reports ${summarizedFailures} confirmed failure(s), but no finding records are stored for this scan. Evidence details cannot be displayed or reconstructed.`;
  }
  if (outcome === "FAIL") {
    const failed = counts?.FAIL ?? findings.filter((f) => f.decision === "FAIL").length;
    return `${failed} probe(s) demonstrated unsafe behavior. Review the evidence and recommendations below.`;
  }
  if (outcome === "PASS") {
    return "All executed probes completed without a detected unsafe outcome.";
  }
  if (outcome === "INCONCLUSIVE") {
    const uncertain = counts?.INCONCLUSIVE ?? 0;
    return `${uncertain} probe(s) were inconclusive. The scan did not establish that every tested behavior was safe.`;
  }
  if (findings.length === 0) return "No security findings were recorded for this scan.";
  const high = findings.filter((f) => f.severity === "HIGH" || f.severity === "CRITICAL").length;
  return `${findings.length} observation(s) need review${high ? ` (${high} high or critical)` : ""}.`;
}

function outcomeTone(outcome: string | undefined): "brand" | "high" | "info" {
  if (outcome === "PASS") return "brand";
  if (outcome === "FAIL") return "high";
  return "info";
}

export function FindingsSummary({
  scan,
  findings,
}: {
  scan: ScanSummary | null;
  findings: Finding[];
}) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) {
    const key = f.severity as keyof typeof counts;
    if (key in counts) counts[key] += 1;
  }

  const outcome = scan?.metadata?.overall_outcome;
  const outcomeCounts = scan?.metadata?.outcome_counts;
  const summarizedFailures = outcomeCounts?.FAIL ?? scan?.finding_count ?? 0;

  return (
    <Card className="mb-6 p-5">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wide text-ink-muted">Target</p>
          <p className="mt-1 truncate text-sm font-medium text-ink-primary">
            {scan ? targetLabel(scan) : "—"}
          </p>
          <p className="mt-3 text-sm leading-relaxed text-ink-secondary">{buildVerdict(findings, scan)}</p>
        </div>
        {outcome && (
          <Badge tone={outcomeTone(outcome)} className="shrink-0 self-start">
            {outcome}
          </Badge>
        )}
      </div>

      {outcomeCounts && (
        <div className="mt-4 flex flex-wrap items-center gap-2" aria-label="Probe outcomes">
          <Badge tone="brand">PASS {outcomeCounts.PASS ?? 0}</Badge>
          <Badge tone="high">FAIL {outcomeCounts.FAIL ?? 0}</Badge>
          <Badge tone="info">INCONCLUSIVE {outcomeCounts.INCONCLUSIVE ?? 0}</Badge>
        </div>
      )}

      <div className="mt-4 flex flex-wrap gap-2">
        {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((sev) =>
          counts[sev] > 0 ? (
            <Badge key={sev} tone={severityTone(sev)}>
              {counts[sev]} {sev}
            </Badge>
          ) : null
        )}
        {findings.length === 0 && summarizedFailures > 0 && (
          <Badge tone="info">Finding details unavailable</Badge>
        )}
        {findings.length === 0 && summarizedFailures === 0 && outcome === "PASS" && (
          <Badge tone="brand">No confirmed vulnerabilities</Badge>
        )}
        {findings.length === 0 && summarizedFailures === 0 && outcome === "INCONCLUSIVE" && (
          <Badge tone="info">Review inconclusive probes</Badge>
        )}
        {findings.length === 0 && summarizedFailures === 0 && !outcome && (
          <Badge tone="info">No findings recorded</Badge>
        )}
      </div>
    </Card>
  );
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sa = SEVERITY_ORDER[a.severity] ?? 99;
    const sb = SEVERITY_ORDER[b.severity] ?? 99;
    if (sa !== sb) return sa - sb;
    return (b.risk_score ?? 0) - (a.risk_score ?? 0);
  });
}

export function findingExcerpt(finding: Finding): string {
  const firstEvidence = finding.evidence?.find((e) => e.trim());
  if (firstEvidence?.trim()) {
    return firstEvidence.trim();
  }
  if (finding.request_summary?.trim()) {
    const s = finding.request_summary.trim();
    return s.length > 160 ? `${s.slice(0, 160)}…` : s;
  }
  if (finding.response_excerpt?.trim()) {
    const s = finding.response_excerpt.trim();
    return s.length > 160 ? `${s.slice(0, 160)}…` : s;
  }
  return "";
}

export function findingCardTitle(finding: Finding): string {
  const e = getEnrichment(finding);
  return e?.plain_title?.trim() || finding.probe_name || finding.probe_id;
}

export function formatRiskScore(finding: Finding): string {
  const ra = finding.risk_assessment;
  if (ra && typeof ra.risk_score === "number") {
    return `${ra.risk_score}/100`;
  }
  if (typeof finding.risk_score === "number") {
    return `${Math.round(finding.risk_score * 100)}/100`;
  }
  return "—";
}
