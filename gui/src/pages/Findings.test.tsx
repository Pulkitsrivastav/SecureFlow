import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ScanSummary } from "../api/client";
import Findings from "./Findings";

vi.mock("../components/ReportDownloadMenu", () => ({
  ReportDownloadMenu: () => <button type="button">Download report</button>,
}));

const makeScan = (overrides: Partial<ScanSummary> = {}): ScanSummary => ({
  id: "scan-test-id",
  status: "completed",
  probe_count: 5,
  finding_count: 0,
  target: { type: "local", model: "fixture-model" },
  ...overrides,
});

function renderFindings(scanId: string) {
  return render(
    <MemoryRouter initialEntries={[`/findings/${scanId}`]}>
      <Link to="/findings/next-scan">Switch scan</Link>
      <Routes>
        <Route path="/findings/:scanId" element={<Findings />} />
      </Routes>
    </MemoryRouter>
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Findings page summary consistency", () => {
  it("explains when a failing summary has no stored finding details and uses the route scan ID", async () => {
    const scanId = "historical-agent-scan";
    const scan = makeScan({
      id: scanId,
      finding_count: 3,
      target: { type: "agent", agent_framework: "crewai" },
      metadata: { outcome_counts: { FAIL: 3 } },
    });
    const findingsSpy = vi.spyOn(api, "getFindings").mockResolvedValue([]);
    const scanSpy = vi.spyOn(api, "getScan").mockResolvedValue(scan);

    renderFindings(scanId);

    expect(await screen.findByRole("heading", { name: "Finding details unavailable" })).toBeInTheDocument();
    expect(screen.getByText(/no stored finding records/)).toBeInTheDocument();
    expect(screen.getByText("Agent · crewai")).toBeInTheDocument();
    expect(screen.getByText("3 failure(s) reported · finding records unavailable · 0 inconclusive probe(s).")).toBeInTheDocument();
    expect(screen.queryByText("No security findings")).not.toBeInTheDocument();
    expect(findingsSpy).toHaveBeenCalledWith(scanId);
    expect(scanSpy).toHaveBeenCalledWith(scanId);
  });

  it("retains the empty state for a genuinely empty passing scan", async () => {
    const scanId = "empty-passing-scan";
    const scan = makeScan({
      id: scanId,
      metadata: { overall_outcome: "PASS", outcome_counts: { PASS: 5, FAIL: 0 } },
    });
    vi.spyOn(api, "getFindings").mockResolvedValue([]);
    vi.spyOn(api, "getScan").mockResolvedValue(scan);

    renderFindings(scanId);

    expect(await screen.findByText("No security findings")).toBeInTheDocument();
    expect(screen.getAllByText("All executed probes completed without a detected unsafe outcome.")).toHaveLength(2);
    expect(screen.getByText("No confirmed vulnerabilities")).toBeInTheDocument();
    expect(screen.queryByText("Finding details unavailable")).not.toBeInTheDocument();
  });

  it("ignores a slower response from the previously selected scan", async () => {
    let resolveOldFindings!: (value: Awaited<ReturnType<typeof api.getFindings>>) => void;
    let resolveOldScan!: (value: ScanSummary) => void;
    let resolveNewFindings!: (value: Awaited<ReturnType<typeof api.getFindings>>) => void;
    let resolveNewScan!: (value: ScanSummary) => void;
    const findingsPromises: Record<string, Promise<Awaited<ReturnType<typeof api.getFindings>>>> = {
      "old-scan": new Promise((resolve) => { resolveOldFindings = resolve; }),
      "next-scan": new Promise((resolve) => { resolveNewFindings = resolve; }),
    };
    const scanPromises: Record<string, Promise<ScanSummary>> = {
      "old-scan": new Promise((resolve) => { resolveOldScan = resolve; }),
      "next-scan": new Promise((resolve) => { resolveNewScan = resolve; }),
    };
    vi.spyOn(api, "getFindings").mockImplementation((id) => findingsPromises[id]);
    vi.spyOn(api, "getScan").mockImplementation((id) => scanPromises[id]);

    renderFindings("old-scan");
    await waitFor(() => expect(api.getScan).toHaveBeenCalledWith("old-scan"));
    fireEvent.click(screen.getByRole("link", { name: "Switch scan" }));
    await waitFor(() => expect(api.getScan).toHaveBeenCalledWith("next-scan"));

    await act(async () => {
      resolveNewFindings([]);
      resolveNewScan(makeScan({ id: "next-scan", target: { type: "local", model: "fresh-model" }, metadata: { overall_outcome: "PASS" } }));
    });
    expect(await screen.findByText("Local · fresh-model")).toBeInTheDocument();

    await act(async () => {
      resolveOldFindings([]);
      resolveOldScan(makeScan({
        id: "old-scan",
        finding_count: 3,
        target: { type: "agent", agent_framework: "crewai" },
        metadata: { outcome_counts: { FAIL: 3 } },
      }));
    });

    expect(screen.getByText("Local · fresh-model")).toBeInTheDocument();
    expect(screen.queryByText("Agent · crewai")).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Finding details unavailable" })).not.toBeInTheDocument();
  });
});
