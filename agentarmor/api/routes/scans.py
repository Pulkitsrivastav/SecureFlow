"""Scan API routes for GUI and integrations."""

from __future__ import annotations

import logging
import os
import re
import subprocess
from datetime import datetime, timezone
from uuid import uuid4, UUID
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, HTTPException, UploadFile, File
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from agentarmor.api.report_files import MEDIA_TYPES, create_zip_archive, resolve_report_path, unlink_path

from agentarmor.core.config import apply_analysis_options, apply_endpoint_options, apply_multi_agent_redteam_options, apply_planner_options, apply_redteam_options, ensure_analysis_ready, merge_cli_target
from agentarmor.api.runtime import runtime_config
from agentarmor.core.events import event_bus
from agentarmor.core.models import Scan, ScanStatus
from agentarmor.db.session import ScanRepository
from agentarmor.engines.router import validate_target
from agentarmor.orchestrator.planning.scan_profiles import list_profiles, profile_scan_mode
from agentarmor.reporting.finding_cluster import grouped_findings_api
from agentarmor.reporting.regression import compare_scan_ids
from agentarmor.services.plan_service import enforce_plan_budget, preview_scan_plan
from agentarmor.services.scan_service import execute_scan, _safe_error, _safe_target_for_storage

router = APIRouter(prefix="/v1/scans", tags=["scans"])
MAX_AGENT_ZIP_BYTES = 50 * 1024 * 1024
MAX_STORED_AGENT_ZIPS = 10
MAX_AGENT_UPLOAD_STORAGE_BYTES = 250 * 1024 * 1024
AGENT_UPLOAD_TTL_SECONDS = 24 * 60 * 60


def _restrict_agent_upload_permissions(path: Path, *, directory: bool) -> None:
    """Restrict uploaded archive access on POSIX and Windows alike."""
    if os.name == "nt":
        identity = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout
        match = re.search(r"S-1-\d-(?:\d+-)*\d+", identity)
        if not match:
            raise RuntimeError("Could not determine the current Windows account SID.")
        current_user = f"*{match.group(0)}:(OI)(CI)F" if directory else f"*{match.group(0)}:(F)"
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", current_user, "*S-1-5-18:(F)"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    else:
        path.chmod(0o700 if directory else 0o600)


@router.post("/agent-zip")
async def upload_agent_zip(file: UploadFile = File(...)) -> dict:
    """Validate and store an agent ZIP for a later scan."""
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(400, "Upload must be a .zip archive.")
    payload = await file.read(MAX_AGENT_ZIP_BYTES + 1)
    if len(payload) > MAX_AGENT_ZIP_BYTES:
        raise HTTPException(413, "Agent ZIP exceeds the 50 MB upload limit.")
    upload_dir = (Path(os.environ.get("AGENTARMOR_DATA_DIR", "data")) / "agent_uploads").resolve()
    upload_dir.mkdir(parents=True, exist_ok=True)
    try:
        _restrict_agent_upload_permissions(upload_dir, directory=True)
    except OSError:
        raise HTTPException(500, "Could not secure the private agent upload directory.")
    except (subprocess.SubprocessError, RuntimeError) as exc:
        raise HTTPException(500, "Could not secure the private agent upload directory.") from exc
    # Expire abandoned one-time uploads and cap aggregate storage. Active scans
    # finish well within this TTL and remove their own uploaded archive in finally.
    now = datetime.now(timezone.utc).timestamp()
    for old_file in upload_dir.glob("*.zip"):
        try:
            if now - old_file.stat().st_mtime > AGENT_UPLOAD_TTL_SECONDS:
                old_file.unlink(missing_ok=True)
        except OSError:
            continue
    existing = [item for item in upload_dir.glob("*.zip") if item.is_file()]
    stored_bytes = sum(item.stat().st_size for item in existing)
    if len(existing) >= MAX_STORED_AGENT_ZIPS or stored_bytes + len(payload) > MAX_AGENT_UPLOAD_STORAGE_BYTES:
        raise HTTPException(429, "Agent ZIP storage is full. Wait for scans to finish or remove unused uploads.")
    upload_id = uuid4().hex
    destination = upload_dir / f"{upload_id}.zip"
    # The uploaded ZIP may contain API configuration and should not be world-readable.
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as destination_file:
        destination_file.write(payload)
    try:
        from agentarmor.modules.agent.zip_runtime import validate_agent_zip
        validate_agent_zip(str(destination))
    except Exception as exc:
        destination.unlink(missing_ok=True)
        raise HTTPException(400, f"Invalid agent ZIP: {exc}") from exc
    try:
        _restrict_agent_upload_permissions(destination, directory=False)
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        destination.unlink(missing_ok=True)
        raise HTTPException(500, "Could not secure the uploaded agent archive.") from exc
    safe_filename = file.filename.replace("\\", "/").rsplit("/", 1)[-1]
    return {"agent_zip_id": upload_id, "filename": safe_filename[:200]}


_config_path = Path(os.environ.get("AGENTARMOR_CONFIG", "AgentArmor.toml"))  # retained for legacy callers/tests
_app_config = runtime_config
_repo = ScanRepository(_app_config.database_url)
_log = logging.getLogger(__name__)


class ScanCreateRequest(BaseModel):
    target_type: str = "endpoint"
    url: str | None = None
    provider: str | None = None
    model: str | None = None
    agent: str | None = None
    agent_config: str | None = None
    agent_zip_id: str | None = None
    api_key: str | None = None
    local_backend: str | None = None
    ollama_url: str | None = None
    mcp: str | None = None
    rag: str | None = None
    embedder: str | None = None
    auth_token: str | None = None
    analysis_mode: str = "local"
    analysis_provider: str | None = None
    analysis_model: str | None = None
    analysis_api_key: str | None = None
    endpoint_profile: str | None = "openai"
    request_template: str | None = None
    response_path: str | None = None
    redteam_plugins: list[str] | None = None
    l0_enabled: bool | None = None
    max_variants_per_goal: int | None = None
    l0_suites: list[str] | None = None
    cloud_mutations_enabled: bool | None = None
    self_play_enabled: bool | None = None
    self_play_max_rounds: int | None = None
    self_play_stop_on_success: bool | None = None
    self_play_discovery_enabled: bool | None = None
    self_play_defender_enabled: bool | None = None
    scan_mode: str = "standard"
    redteam_max_rounds: int | None = None
    redteam_max_tokens: int | None = None
    redteam_max_cost_usd: float | None = None
    owasp_ids: list[str] | None = None
    scan_depth: str | None = None
    owasp_depths: dict[str, str] | None = None
    planner_v2: bool | None = None
    finding_groups: bool | None = None
    scan_profile: str | None = None
    formats: list[str] = Field(default_factory=lambda: ["json", "html", "sarif"])
    # Deliberately no config_path. The configuration file supplies
    # detection.agentic.max_tokens_per_scan and max_cost_usd_per_scan, which
    # enforce_plan_budget then checks the request against - so a request choosing
    # the file chose its own budget ceiling. Nothing sent this field: not the GUI,
    # not the CLI (which calls execute_scan directly with --config), not any test.
    # The server's config comes from AGENTARMOR_CONFIG and nowhere else.
    #
    # Removed from the swarm route first, where the file also supplied the
    # concurrency and daily caps that keep a run from flooding a target.



def _build_config(body: ScanCreateRequest):
    cfg = _app_config.model_copy(deep=True)
    ttype = body.target_type.lower()
    if ttype == "endpoint":
        cfg = merge_cli_target(cfg, url=body.url)
        if body.model:
            cfg.target.model = body.model
    elif ttype == "provider":
        cfg = merge_cli_target(cfg, provider=body.provider, model=body.model)
        cfg.engine_provider.api_key = body.api_key or None
    elif ttype == "local":
        local_model = (body.model or "").strip()
        if not local_model:
            raise ValueError("Local model name or model path is required. Select an installed Ollama model or enter a model path.")
        cfg = merge_cli_target(cfg, model=local_model)
        # Keep the exact submitted identifier as the scan target; never fall
        # back silently to the generic gpt-3.5-turbo config default.
        cfg.target.model = local_model
        if body.local_backend:
            cfg.engine_local.backend = body.local_backend
        if body.ollama_url:
            cfg.engine_local.ollama_url = body.ollama_url
    elif ttype == "agent":
        framework = (body.agent or "").strip().lower()
        if framework not in {"python_zip", "crewai_zip", "langgraph_zip"}:
            raise HTTPException(400, "Agent type must be python_zip, crewai_zip, or langgraph_zip.")
        upload_id = body.agent_zip_id
        if not upload_id:
            raise HTTPException(400, "Upload an agent ZIP before starting the scan.")
        try:
            UUID(upload_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise HTTPException(400, "Invalid agent ZIP identifier.") from exc
        upload_dir = (Path(os.environ.get("AGENTARMOR_DATA_DIR", "data")) / "agent_uploads").resolve()
        archive = (upload_dir / f"{upload_id.replace('-', '')}.zip").resolve()
        if archive.parent != upload_dir or not archive.is_file():
            raise HTTPException(404, "Uploaded agent ZIP was not found. Upload it again.")
        from agentarmor.modules.agent.zip_runtime import validate_agent_zip
        try:
            validate_agent_zip(str(archive))
        except ValueError as exc:
            raise HTTPException(400, f"Uploaded agent ZIP is invalid: {exc}") from exc
        cfg = merge_cli_target(cfg, agent=framework, agent_config=str(archive))
    elif ttype in {"mcp", "rag"}:
        raise HTTPException(400, "Supported targets are local models, model APIs, and agent ZIPs.")
    else:
        raise HTTPException(400, f"unsupported target_type: {body.target_type}")
    cfg.detection.analysis_mode = "local"
    cfg.detection.mode = "local"
    cfg = apply_analysis_options(
        cfg,
        analysis_provider=body.analysis_provider,
        analysis_model=body.analysis_model,
        analysis_api_key=body.analysis_api_key,
        auth_token=body.auth_token,
    )
    cfg = apply_endpoint_options(
        cfg,
        endpoint_profile=body.endpoint_profile,
        request_template=body.request_template,
        response_path=body.response_path,
        redteam_plugins=body.redteam_plugins,
    )
    cfg = apply_redteam_options(
        cfg,
        l0_enabled=body.l0_enabled,
        max_variants_per_goal=body.max_variants_per_goal,
        l0_suites=body.l0_suites,
        cloud_mutations_enabled=body.cloud_mutations_enabled,
        self_play_enabled=body.self_play_enabled,
        self_play_max_rounds=body.self_play_max_rounds,
        self_play_stop_on_success=body.self_play_stop_on_success,
        self_play_discovery_enabled=body.self_play_discovery_enabled,
        self_play_defender_enabled=body.self_play_defender_enabled,
    )
    scan_mode = body.scan_mode
    if body.scan_profile:
        scan_mode = profile_scan_mode(body.scan_profile)
    if scan_mode == "multi_agent_redteam":
        raise HTTPException(
            400,
            "Multi-agent red-team mode is not part of the local-first scanner. Use a standard scan.",
        )
    cfg = apply_planner_options(
        cfg,
        owasp_ids=body.owasp_ids,
        scan_depth=body.scan_depth,
        owasp_depths=body.owasp_depths,
        planner_v2=body.planner_v2,
        finding_groups=body.finding_groups,
        scan_profile=body.scan_profile,
    )
    cfg = apply_multi_agent_redteam_options(
        cfg,
        scan_mode=scan_mode,
        max_rounds=body.redteam_max_rounds,
        max_tokens=body.redteam_max_tokens,
        max_cost_usd=body.redteam_max_cost_usd,
    )
    validate_target(cfg)
    return cfg


@router.get("/profiles")
def list_scan_profiles(target_type: str | None = None) -> list[dict]:
    return list_profiles(target_type)


@router.get("")
def list_scans(limit: int = 100, offset: int = 0) -> dict:
    """Return recent persisted scan history, newest first."""
    _repo.ensure_schema()
    scans, total = _repo.list_scans(limit=limit, offset=offset)
    return {"items": [scan.model_dump(mode="json") for scan in scans], "total": total, "limit": max(1, min(limit, 500)), "offset": max(0, offset)}


@router.post("/plan-preview")
async def plan_preview(body: ScanCreateRequest) -> dict:
    try:
        cfg = _build_config(body)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not cfg.features.planner_v2:
        cfg.features.planner_v2 = True
    return await preview_scan_plan(cfg)


@router.post("")
async def create_scan(body: ScanCreateRequest, background_tasks: BackgroundTasks) -> dict:
    _repo.ensure_schema()
    try:
        cfg = _build_config(body)
        ensure_analysis_ready(cfg)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if cfg.features.planner_v2:
        preview = await preview_scan_plan(cfg)
        try:
            enforce_plan_budget(cfg, preview)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    # Never persist target credentials, URL tokens, or uploaded ZIP server paths.
    safe_target = _safe_target_for_storage(cfg)
    scan = Scan(target=safe_target)
    if body.scan_profile:
        scan.metadata["scan_profile"] = body.scan_profile
    effective_mode = profile_scan_mode(body.scan_profile) if body.scan_profile else body.scan_mode
    if effective_mode == "multi_agent_redteam":
        scan.metadata["scan_mode"] = "multi_agent_redteam"
    _repo.save_scan(scan)
    background_tasks.add_task(_run_scan_background, cfg, scan.id, body.formats)
    return {
        "scan_id": scan.id,
        "status": "started",
        "target_type": cfg.target.type.value,
        "analysis_mode": cfg.detection.analysis_mode,
    }


async def _run_scan_background(cfg, scan_id: str, formats: list[str]) -> None:
    cfg_copy = cfg.model_copy(deep=True)
    try:
        await execute_scan(cfg_copy, scan_id=scan_id, formats=formats)
    except Exception as exc:
        safe_error = _safe_error(cfg, str(exc))
        _log.error("Scan %s failed: %s", scan_id, safe_error)
        scan = _repo.get_scan(scan_id)
        if scan and scan.status == ScanStatus.RUNNING:
            scan.status = ScanStatus.FAILED
            scan.metadata["error"] = safe_error
            scan.completed_at = datetime.now(timezone.utc)
            _repo.save_scan(scan)
            await event_bus.publish_simple(
                scan_id,
                "scan.completed",
                {"status": "failed", "error": safe_error},
            )
    finally:
        # Uploaded projects are one-scan inputs. Never delete arbitrary paths
        # supplied through CLI/config; cleanup is restricted to upload storage.
        agent_path = getattr(cfg.target, "agent_config", None)
        if cfg.target.type.value == "agent" and agent_path:
            upload_dir = (Path(os.environ.get("AGENTARMOR_DATA_DIR", "data")) / "agent_uploads").resolve()
            candidate = Path(agent_path).resolve()
            if candidate.parent == upload_dir and candidate.suffix.lower() == ".zip":
                candidate.unlink(missing_ok=True)


@router.get("/{scan_id}")
def get_scan(scan_id: str) -> dict:
    scan = _repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    return scan.model_dump(mode="json")


@router.get("/{scan_id}/attack-graph")
def get_attack_graph(scan_id: str) -> dict:
    scan = _repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    return {
        "scan_id": scan_id,
        "evidence_graph": scan.metadata.get("evidence_graph", {}),
        "attack_narrative": scan.metadata.get("attack_narrative", {}),
        "attack_trees": scan.metadata.get("attack_trees", []),
    }


@router.get("/{scan_id}/metrics")
def get_scan_metrics(scan_id: str) -> dict:
    scan = _repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    return {
        "scan_id": scan_id,
        "metrics": scan.metadata.get("metrics", {}),
        "owasp_coverage": scan.metadata.get("owasp_coverage", {}),
        "planner_audit": scan.metadata.get("planner_audit"),
    }


@router.post("/{scan_id}/compare/{baseline_id}")
def compare_scan(scan_id: str, baseline_id: str) -> dict:
    if not _repo.get_scan(scan_id):
        raise HTTPException(404, "current scan not found")
    if not _repo.get_scan(baseline_id):
        raise HTTPException(404, "baseline scan not found")
    return compare_scan_ids(_repo, baseline_id, scan_id)


@router.get("/{scan_id}/findings")
def get_scan_findings(scan_id: str, grouped: bool = True) -> list[dict]:
    findings = _repo.list_findings(scan_id=scan_id)
    if grouped:
        return grouped_findings_api(findings)
    return [f.model_dump(mode="json") for f in findings]


@router.get("/{scan_id}/reports")
def get_scan_reports(scan_id: str) -> dict:
    scan = _repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    return {"scan_id": scan_id, "reports": scan.metadata.get("reports", [])}


@router.get("/{scan_id}/reports/download")
def download_scan_report(
    scan_id: str,
    format: str,
    background_tasks: BackgroundTasks,
) -> FileResponse:
    fmt = format.lower()
    if fmt not in MEDIA_TYPES:
        raise HTTPException(400, f"unsupported format: {format}")

    scan = _repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")

    output_dir = Path(_app_config.reporting.output_dir)

    if fmt == "zip":
        zip_path = create_zip_archive(scan, output_dir)
        background_tasks.add_task(unlink_path, zip_path)
        return FileResponse(
            zip_path,
            media_type=MEDIA_TYPES["zip"],
            filename=f"scan-{scan_id}-reports.zip",
        )

    file_path = resolve_report_path(scan, fmt, output_dir)
    return FileResponse(
        file_path,
        media_type=MEDIA_TYPES[fmt],
        filename=file_path.name,
    )
