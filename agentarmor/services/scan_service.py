"""High-level scan execution service."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

from agentarmor.core.config import AppConfig, ensure_analysis_ready
from agentarmor.core.events import event_bus
from agentarmor.core.models import Scan, ScanStatus
from agentarmor.db.session import ScanRepository
from agentarmor.orchestrator.runner import ScanRunner
from agentarmor.reporting import write_reports
from agentarmor.security.redaction import redact_text, redact_url, redact_urls_in_text, provider_secret_values, secret_values_from_headers
from agentarmor.services.plan_service import enforce_plan_budget, preview_scan_plan

_log = logging.getLogger(__name__)


def _safe_target_for_storage(config: AppConfig):
    target = config.target.model_copy(deep=True)
    target.url = redact_url(target.url)
    target.headers = {
        key: value for key, value in (target.headers or {}).items()
        if key.casefold() not in {
            "authorization", "proxy-authorization", "x-api-key", "api-key",
            "x-auth-token", "auth-token", "cookie", "set-cookie",
        }
    }
    if target.type.value == "agent":
        target.agent_config = None
    return target


def _safe_error(config: AppConfig, error: str) -> str:
    secrets = secret_values_from_headers(config.target.headers)
    secrets.extend(provider_secret_values(config.target.provider, config.engine_provider.api_key))
    safe = redact_text(error, secrets)
    if config.target.url:
        safe = safe.replace(config.target.url, redact_url(config.target.url) or "[REDACTED URL]")
    return redact_urls_in_text(safe)


async def _mark_scan_failed(repo: ScanRepository, scan: Scan, error: str, config: AppConfig) -> Scan:
    failed = repo.get_scan(scan.id) or scan
    error = _safe_error(config, error)
    failed.status = ScanStatus.FAILED
    failed.metadata["error"] = error
    failed.completed_at = datetime.now(timezone.utc)
    repo.save_scan(failed)
    await event_bus.publish_simple(
        failed.id,
        "scan.completed",
        {"status": "failed", "error": error},
    )
    return failed


async def execute_scan(
    config: AppConfig,
    scan_id: str | None = None,
    output_dir: Path | None = None,
    formats: list[str] | None = None,
    output_file: Path | None = None,
) -> tuple[Scan, list[Path]]:
    # Enforce the local-only security-analysis contract even for direct Python
    # callers which bypass the CLI and API request validators.
    ensure_analysis_ready(config)
    repo = ScanRepository(config.database_url)
    repo.ensure_schema()

    if config.features.planner_v2:
        preview = await preview_scan_plan(config)
        enforce_plan_budget(config, preview)

    scan = Scan(target=_safe_target_for_storage(config))
    if scan_id:
        existing = repo.get_scan(scan_id)
        if existing:
            scan = existing
        else:
            scan.id = scan_id
    runner = ScanRunner(config, repo)
    try:
        completed = await runner.run(scan)
    except Exception as exc:
        safe_error = _safe_error(config, str(exc))
        _log.error("Scan %s execution failed: %s", scan.id, safe_error)
        await _mark_scan_failed(repo, scan, safe_error, config)
        raise

    try:
        findings = repo.list_findings(scan_id=completed.id)
        _annotate_analysis_health(config, completed, findings)
        paths = write_reports(config, completed, findings, output_dir, formats, output_file)
        completed.metadata["reports"] = [str(p) for p in paths]
        repo.save_scan(completed)
        return completed, paths
    except Exception as exc:
        safe_error = _safe_error(config, str(exc))
        _log.error("Scan %s report generation failed: %s", scan.id, safe_error)
        await _mark_scan_failed(repo, completed, safe_error, config)
        raise


def _annotate_analysis_health(config: AppConfig, scan: Scan, findings: list) -> None:
    """Flag when cloud multi-agent analysis failed for every finding.

    Preflight catches an outright-invalid key, but a key can still fail mid-scan
    (quota exhausted, rate limits, provider outage). When that leaves every
    finding on the catalog fallback, record it so the CLI and report can say the
    results are signature/heuristic only rather than a complete cloud scan.
    """
    if not config.detection.agentic.enabled or not findings:
        return
    fallbacks = 0
    reasons: set[str] = set()
    for f in findings:
        enr = (f.metadata or {}).get("enrichment") or {}
        if enr.get("agentic_fallback"):
            fallbacks += 1
            for step in enr.get("agent_trace") or []:
                err = (step or {}).get("error")
                if err:
                    low = str(err).lower()
                    if "rate" in low and "limit" in low:
                        reasons.add("rate limit")
                    elif "quota" in low or "insufficient" in low:
                        reasons.add("quota/billing")
                    elif "authentication" in low or "api key" in low:
                        reasons.add("invalid key")
                    elif "timeout" in low:
                        reasons.add("timeout")
    if fallbacks != len(findings):
        return
    hint = f" ({', '.join(sorted(reasons))})" if reasons else ""
    scan.metadata["analysis_health"] = {
        "cloud_ok": False,
        "message": (
            "Cloud multi-agent analysis failed for all findings"
            f"{hint} — results shown are signature/heuristic only. "
            "Verify your analysis API key and its quota."
        ),
    }
