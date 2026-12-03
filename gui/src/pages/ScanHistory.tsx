import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, ScanSummary } from "../api/client";
import { PageHeader } from "../components/layout/PageHeader";
import { Alert } from "../components/ui/Alert";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { LoadingBlock } from "../components/ui/Spinner";

export default function ScanHistory({ mode = "scans" }: { mode?: "scans" | "results" | "reports" }) {
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(() => api.listScans(100, 0).then((r) => setScans(r.items)).catch((err) => setError(err instanceof Error ? err.message : "Could not load scan history")), []);
  useEffect(() => { load(); }, [load]);
  const heading = mode === "results" ? "Results & Vulnerabilities" : mode === "reports" ? "Reports" : "Security Scans";
  const subtitle = mode === "results" ? "Review completed and in-progress assessments, findings, and inconclusive outcomes." : mode === "reports" ? "Open report exports associated with a completed assessment." : "Review scan history or begin a new assessment.";
  return <div className="max-w-5xl">
    <PageHeader title={heading} subtitle={subtitle} backTo="/" actions={<Link to="/"><Button size="sm">New assessment</Button></Link>} />
    {error && <div className="mb-4"><Alert tone="error">{error}</Alert></div>}
    {scans === null ? <LoadingBlock label="Loading scan history…" /> : scans.length === 0 ? <EmptyState title="No assessments yet" description="Start a local model, API model, or agent ZIP assessment from the dashboard." /> : <div className="space-y-3">{scans.map((scan) => {
      const counts = scan.metadata?.outcome_counts;
      const target = scan.target || {};
      const identity = String(target.model || target.provider || target.url || target.agent_framework || target.type || "Target");
      const statusTone = scan.status === "completed" ? "brand" : scan.status === "failed" ? "high" : "medium";
      return <Card key={scan.id} className="p-4"><div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between"><div className="min-w-0"><div className="flex flex-wrap items-center gap-2"><span className="font-medium text-ink-primary">{identity}</span><Badge tone={statusTone}>{scan.status}</Badge></div><p className="mt-1 truncate font-mono text-[11px] text-ink-muted">{scan.id}</p><p className="mt-2 text-xs text-ink-secondary">{scan.probe_count} probes · {scan.finding_count} confirmed finding(s) · {scan.started_at ? new Date(scan.started_at).toLocaleString() : "Not started"}</p>{counts && <p className="mt-1 text-xs text-ink-muted">PASS {counts.PASS ?? 0} · FAIL {counts.FAIL ?? 0} · INCONCLUSIVE {counts.INCONCLUSIVE ?? 0}</p>}</div><div className="flex flex-wrap gap-2"><Link to={`/progress/${scan.id}`}><Button size="sm" variant="secondary">View scan</Button></Link><Link to={`/findings/${scan.id}`}><Button size="sm" variant="secondary">Findings</Button></Link>{mode === "reports" && <Link to={`/reports/${scan.id}`}><Button size="sm">Reports</Button></Link>}</div></div></Card>;
    })}</div>}
  </div>;
}
