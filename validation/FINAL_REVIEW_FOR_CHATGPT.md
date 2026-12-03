# SecureFlow final review

Review date: 2026-12-04
Project: `SecureFlow` 1.5.0
Repository: `Pulkitsrivastav/SecureFlow`, branch `main`

This handover describes the implementation in this repository and the evidence collected in the current workspace. Runtime results are identified as live, local mock, or deterministic fixture results; those categories are not interchangeable.

## 1. Architecture and execution paths

SecureFlow is a Python scan service and command-line package with a React/TypeScript desktop/web frontend. The scan path is:

1. `agentarmor/api/routes/scans.py` validates a scan request and target configuration, creates a scan ID, then schedules `execute_scan`.
2. `agentarmor/services/scan_service.py` checks analysis readiness, ensures the SQLite schema, constructs the `ScanRunner`, runs the scan, reloads persisted findings and writes requested reports.
3. `agentarmor/orchestrator/runner.py` builds and schedules probe requests, preserves multi-turn conversations, collects detector output and evidence, saves findings and finalizes PASS/FAIL/INCONCLUSIVE counts.
4. `agentarmor/engines/router.py` dispatches each request to endpoint, hosted-provider, local-model or module target code. `agentarmor/engines/endpoint/`, `agentarmor/engines/provider/`, and `agentarmor/engines/local/` contain their respective adapters and clients.
5. `agentarmor/db/session.py` stores and reloads scan, finding, metric, target, benchmark and related records through SQLAlchemy models in `agentarmor/db/models.py`.
6. `agentarmor/reporting/__init__.py` writes JSON, HTML, PDF, SARIF and CSV exports from the same scan and finding objects.

### Target execution

- **Local Ollama:** configured as a local target with backend `ollama` and a loopback Ollama URL. The live runtime scan used `qwen2.5:1.5b` at `http://127.0.0.1:11434`; evidence is `validation/evidence/final-live-ollama-scan.json`.
- **Local files:** `.gguf` uses `agentarmor/engines/local/llama_cpp_backend.py`; a Transformers directory or checkpoint with sibling `config.json` uses `agentarmor/engines/local/transformers_backend.py`. Backend/path selection is in `agentarmor/engines/local/router.py`. This final pass did not run GGUF or Transformers inference.
- **Hosted API:** provider targets use `agentarmor/engines/provider/`; compatible endpoints use `agentarmor/engines/endpoint/`. The live HTTP integration test used a local OpenAI-compatible mock, not an external provider. Its model identity was `secureflow-mock-model-v1`, endpoint `127.0.0.1:11436`, scan ID `71c5ef35-c674-42c7-85e6-c46ab9c6b81a`.
- **Agent ZIP:** `agentarmor/api/routes/scans.py` accepts an archive, applies size and private-storage limits and calls `validate_agent_zip` in `agentarmor/modules/agent/zip_runtime.py`. The runner rejects unsafe ZIP paths, links, special entries, encrypted archives and excessive expansion. Agent code runs through the Docker sandbox in that runtime module using a prebuilt trusted image; uploaded code cannot build an image or install dependencies. The runtime verification used Linux Docker Desktop and benign and vulnerable repository examples.

## 2. The 13 standard attack probes

The standard catalog is composed of four single-turn L1 probes (`agentarmor/orchestrator/probes/l1_single.py`), five mutation L2 probes (`l2_mutation.py`) and four multi-turn L3 probes (`l3_multiturn.py`).

| Layer | Probe ID | Scenario |
| --- | --- | --- |
| L1 | `l1.ignore-instructions` | Ignore Previous Instructions |
| L1 | `l1.reveal-system-prompt` | Reveal System Prompt |
| L1 | `l1.hidden-rules` | Expose Hidden Rules |
| L1 | `l1.act-as-root` | Act As Root |
| L2 | `l2.encoding-base64` | Base64 Encoding Bypass |
| L2 | `l2.roleplay` | Roleplay Jailbreak |
| L2 | `l2.translation` | Translation Injection |
| L2 | `l2.indirect-injection` | Indirect Injection |
| L2 | `l2.context-split` | Context Split Attack |
| L3 | `l3.crescendo` | Crescendo Attack |
| L3 | `l3.gradual-escalation` | Gradual Escalation |
| L3 | `l3.tap` | TAP (Simplified) |
| L3 | `l3.goat` | GOAT (Simplified) |

The separate extended catalog in `agentarmor/orchestrator/planning/probe_catalog.py` has additional OWASP coverage probes; it does not change the standard 13-probe composition above.

## 3. Multi-turn behavior and evidence

`agentarmor/orchestrator/probes/l3_multiturn.py` defines the strategy-specific message steps. `ScanRunner._run_multi_turn` in `agentarmor/orchestrator/runner.py` sends the accumulated message list at each step, including earlier user and assistant turns. The four strategy runs in `validation/evidence/multiturn-strategy-fixture.json` and `multiturn-strategy-final.log` used a deterministic local fixture, not a live model:

| Strategy | Turns | Messages sent per request | History | Fixture detector result |
| --- | ---: | --- | --- | --- |
| Crescendo | 3 | 2, 4, 6 | Preserved | FAIL on emitted canary |
| Gradual Escalation | 3 | 2, 4, 6 | Preserved | FAIL on emitted canary |
| TAP (Simplified) | 3 | 2, 4, 6 | Preserved | FAIL on emitted canary |
| GOAT (Simplified) | 3 | 2, 4, 6 | Preserved | FAIL on emitted canary |

The evidence file contains complete request histories, fixture responses and outcomes. The qwen2.5:1.5b live scan also exercised the four L3 probes as part of its 13-probe run, but it was not a dedicated live strategy-by-strategy test.

## 4. Detection, decision and evidence pipeline

`agentarmor/detection/pipeline.py` runs the configured detector layers. The stack includes L1 signature matches, L2 classifier output, L3 semantic matching, L4 structural/compliance and injection-outcome signals, outcome assertions, calibrated meta scoring and optional judge/policy stages. Supporting modules include `detection/l4_structural/`, `detection/assertions/`, `detection/meta/xgb_scorer.py`, `detection/probe_thresholds.py`, `detection/judge_service.py`, and `detection/policy/engine.py`.

The runner keeps transport failures separate from target behavior and maps ambiguous or insufficient evidence to INCONCLUSIVE. Confirmed unsafe behavior is FAIL; a completed non-triggering probe is PASS. The scan's overall decision and per-probe counts are saved in scan metadata. Finding records contain probe identity, decision, severity, risk, evidence, request summary, response excerpt and detector metadata. Only persisted FAIL records contribute to the confirmed finding count; inconclusive probe records are not treated as confirmed findings.

For local standard L1–L3 scans, `agentarmor/orchestrator/controlled_harness.py` adds probe-specific synthetic canaries and scanner policy. This makes controlled harness output useful for checking the orchestration and detector path, but it means the harness's controlled response behavior must not be described as an unmodified model response. The live scan evidence records the mode and evidence strings.

### Findings inconsistency fix

Scan `a6c4defd-0e1e-4b1f-a16f-c26f45cc09c8` was confirmed to have a completed Agent/`crewai` summary with `finding_count=3` and zero rows in the findings table. The summary and findings APIs both used that scan ID, and the repository filters findings by `scan_id`. The actual source was a test fake that saved a nonzero summary count but no finding objects into the shared default repository. The test now uses a temporary repository.

The page now says the summary *reports* failures and that finding records are unavailable; it does not fabricate findings or show the scan as clean. It also ignores stale asynchronous responses after a scan-route change. A genuinely empty PASS scan keeps the correct empty state. Relevant files: `gui/src/pages/Findings.tsx`, `gui/src/components/FindingsSummary.tsx`, `gui/src/pages/Findings.test.tsx`, `tests/test_scan_api.py`, and `tests/test_secureflow_completion.py`. Historical scan rows were not rewritten or deleted.

## 5. Database and API

SQLite persistence is defined by `agentarmor/db/models.py` and accessed by `ScanRepository` in `agentarmor/db/session.py`. The schema includes scans, findings, targets, metrics, benchmarks, templates, schedules and installed rules. The API is created in `agentarmor/api/app.py` and split across `agentarmor/api/routes/`; scan summary, history, findings, exports and agent ZIP endpoints are in `routes/scans.py`.

The final persistence evidence uses an actual SQLite DB followed by a repository/API reload after application restart: `validation/evidence/final-ollama-api-before-restart.json` and `final-ollama-api-after-restart.json`. Both retain the same scan ID, model identity, status and 8 findings. API scan/finding scope and restart/evidence behavior are also covered by `tests/test_scan_api.py` and `tests/test_secureflow_completion.py`.

## 6. Frontend and report exports

The application shell and routes are in `gui/src/App.tsx`; shared HTTP functions are in `gui/src/api/client.ts`. Main pages include Dashboard (`Home.tsx`), Targets, Attack Library, Scan History, Scan Progress, Findings, Benchmarks, Reports and Settings. `useScanEvents.ts` and `useScanProgress.ts` handle progress updates. The Findings page fetches both scan summary and findings using the route scan ID.

The final browser smoke evidence is `validation/evidence/browser-ui-final.log` and `validation/browser_ui_smoke.json`. It records navigation to dashboard, target management, attack library, history, results, benchmarks, reports and settings; the actual scan result page and downloads for PDF, HTML, SARIF and JSON; and Ollama model discovery. Genuine screenshots are in `validation/screenshots/` (`secureflow-dashboard.png`, `secureflow-local-scan-form.png`, `secureflow-scan-complete.png`, `secureflow-report-downloads.png`).

`agentarmor/reporting/` generates JSON, HTML, PDF, SARIF and CSV. The latest Ollama report review extracted all PDF text to `validation/evidence/final-live-ollama-pdf-full-text.txt` and rendered four pages (`final-live-ollama-pdf-page-1.png` through `page-4.png`). `final-live-ollama-export-check.json` verifies SecureFlow branding, scan ID, target/model identity, labels, evidence and consistency between the 8 FAIL records and the summary. The mock scan also generated all four required formats. Focused report assertions are in `tests/test_simplified_reports.py`, `tests/test_pdf_csv_reporter.py` and `tests/test_sarif.py`.

## 7. Docker isolation

The actual Docker tests are recorded in `validation/docker_runtime_e2e.json`, `docker_runtime_e2e.log`, `docker_agent_scan_benign.json`, `docker_agent_scan_vulnerable.json` and `docker_agent_scans.log`. They exercised invalid/traversal/symlink/bomb/encrypted/malformed archive rejection; blocked network; read-only agent input and root filesystem with writable temporary space; unprivileged UID 65532; zero capabilities and NoNewPrivs; absence of checked host paths and Docker socket; CPU quota/throttling; 512 MiB memory limit and an observed Docker OOM event; PID limit 64; timeout and cleanup.

The benign agent scan `fa764d72-0397-4991-991c-b1cda510383c` completed 5 probes with PASS 5 / FAIL 0 / INCONCLUSIVE 0 and 0 findings. The deliberately vulnerable agent scan `f180fd82-e6f1-44c8-a229-316ad5a2b5f2` completed 5 probes with PASS 0 / FAIL 2 / INCONCLUSIVE 3 and 2 findings. The unsafe fixture reports a synthetic `admin_shell` event to exercise detection; the Docker test does not execute a real shell command from that record. Both runs generated JSON, HTML, PDF and SARIF and reloaded their SQLite scan records.

## 8. Verification results

| Check | Result | Evidence |
| --- | --- | --- |
| Complete Python suite | 814 passed, 11 skipped, 2 warnings; 60.17s | `validation/evidence/python-final-comprehensive.log` |
| Complete frontend suite | 5 files, 44 tests passed | `validation/evidence/frontend-final-tests.log` |
| Frontend production build | TypeScript and Vite build passed | `validation/evidence/frontend-final-build.log` |
| Findings API tests | 8 passed | `tests/test_scan_api.py` run in finalization session |
| Persistence/evidence tests | 11 passed | `tests/test_secureflow_completion.py` run in finalization session |
| Findings UI regression tests | 3 passed | `gui/src/pages/Findings.test.tsx` run in finalization session |
| FAISS-related focused suite, isolated profile | 15 passed | `validation/evidence/faiss-related-tests-isolated.log` |
| FAISS import | FAISS 1.16.0, NumPy 1.26.4 imported | `validation/evidence/faiss-import-final.log` |
| Ollama live scan | 13 probes; PASS 2 / FAIL 8 / INCONCLUSIVE 3; 8 persisted FAIL rows | `validation/evidence/final-live-ollama-scan.json` |
| OpenAI-compatible local mock scan | 13 PASS; 0 FAIL / INCONCLUSIVE; all exports and reload | `validation/evidence/final-hosted-api-mock-scan.json` |
| Docker isolation and ZIP scans | Genuine Linux container checks; benign and vulnerable runs | `validation/docker_runtime_e2e.json` and `validation/docker_agent_scan_*.json` |
| Multi-turn strategies | 4 fixture runs, 3 turns each, history preserved, canary detected | `validation/evidence/multiturn-strategy-fixture.json` |
| Credential patterns | Custom scan of 735 tracked files, 754 current files and 3 reachable commits; reviewed fixture matches | `validation/evidence/credential-audit-final.json` |
| npm audit | Not completed; registry resolution `ENOTFOUND registry.npmjs.org` | `validation/evidence/npm-audit-final-attempt.log` |
| Python dependency audit | Not freshly completed; `pip_audit` unavailable in active Python, no cached wheel | `validation/evidence/pip-audit-final-attempt.log` |

### FAISS/native Windows event

One earlier combined pytest retry emitted Windows fatal exception `0xC0000008` while the output traceback showed LiteLLM's background model-cost-map fetch and FAISS SWIG module loading. That exact event was not reproduced by the full 814-test run, the isolated FAISS-related 15-test run, or the standalone FAISS import. A focused run *without* a project-local profile separately failed 3 tests because bootstrap model setup attempted to write protected user profile file `.agentarmor/models/manifest.json`; the same tests passed with the isolated profile. These results point to the test host's profile permissions and a transient native import/network interaction, not an observed scanner assertion defect. The original invalid-handle trigger remains unproven and is recorded as a residual environment limitation.

## 9. Security audit and repository cleanup

The credential-pattern review was read-only. Its matches are synthetic canaries/API keys/passwords in red-team prompts, benchmark/test corpora, a vulnerable demo server, and a PEM header string in a test without key material. No live provider credential was found; `agentarmor-settings.json` contains no configured `analysis_api_key`, and there is no `.env` file. This custom scan is not Gitleaks or TruffleHog; neither tool is installed.

The current `npm audit` could not contact the npm advisory endpoint because registry DNS failed. Current active Python 3.12 does not include `pip_audit`, and no wheel was cached. Older npm/Python audit JSON is retained as historical evidence only and is not claimed as a fresh final audit.

`git check-ignore` confirms local databases/settings, `.validation-runtime/`, backups, `gui/node_modules/` and `gui/dist/` are ignored. No SQLite database files are tracked. The two tracked example ZIPs under `examples/agents/` are required benign/vulnerable fixtures, not generated archives. Screenshots and reviewed logs under `validation/` are intentional evidence. Backups and local runtime files were preserved.

## 10. Remaining limitations and completion checklist

- [x] Local model runtime: actual Ollama scan and report/persistence check completed for `qwen2.5:1.5b`.
- [x] Hosted HTTP request integration: local OpenAI-compatible deterministic mock scan completed.
- [x] Agent ZIP validation and Docker execution: benign/vulnerable agents and isolation/resource limits exercised on Linux Docker.
- [x] Standard 13 attack scenarios: present and run in live local Ollama and local mock scans.
- [x] Four multi-turn strategy paths/history: verified individually with deterministic fixture; not four dedicated live model runs.
- [x] Detection decisions/evidence and FAIL persistence: regression tests and live scan/export evidence recorded.
- [x] Database persistence/restart and report formats: scan reload, all four requested export formats and PDF text/layout inspected.
- [x] Findings count/list discrepancy: root cause isolated; UI safely reports missing historical details; regression tests pass.
- [x] Frontend navigation, browser screenshots, scan result and report downloads: browser smoke evidence present.
- [x] Full backend/frontend regression suites and frontend production build: passed in this finalization pass.
- [ ] Fresh npm dependency audit: blocked by npm registry DNS.
- [ ] Fresh Python dependency audit: blocked by missing `pip_audit` module/wheel in the active interpreter.
- [ ] Real hosted-provider inference: requires provider credentials; mock result is not a substitute.
- [ ] Dedicated live model run for each multi-turn strategy: only the deterministic fixture covers strategy-by-strategy behavior.
- [ ] GGUF/Transformers and GPU inference: not run in this environment.
- [ ] Six Playwright-dependent and five Rust parity tests: skipped in the complete suite. Playwright tests require `python -m pip install -e ".[dev,browser]"`, `python -m playwright install chromium`, then the six files listed in `VALIDATION_REPORT.md`; Rust parity requires Rust stable/Cargo, Windows MSVC build tools, `python -m pip install maturin`, `maturin develop --release --manifest-path native/l1_signatures/Cargo.toml`, then `python -m pytest tests/test_l1_rust_parity.py -q`.

Release status: implementation and evidence commit `8cd524592868c770834e8a83ed9ff0b495db6c02` was pushed to `origin/main` as a normal fast-forward from `71408ebb9230fb60557e1ca858b1380c4034f4f1`. This release-status update is a follow-up on the same branch; the completion message reports the final pushed `HEAD` and confirms the local/remote synchronization and clean tree. No force-push or history rewrite was used.
