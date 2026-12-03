"""Benchmark API routes."""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, HTTPException
from pydantic import BaseModel, Field

from agentarmor.benchmark.config import BenchmarkTarget
from agentarmor.benchmark.runner import run_benchmark
from agentarmor.api.runtime import runtime_config
from agentarmor.db.benchmark_session import BenchmarkRepository

router = APIRouter(prefix="/v1/history/benchmarks", tags=["benchmarks"])

_app_config = runtime_config
_repo = BenchmarkRepository(_app_config.database_url)


class BenchmarkTargetRequest(BaseModel):
    label: str | None = None
    type: str = "provider"
    provider: str | None = None
    model: str | None = None


class BenchmarkCreateRequest(BaseModel):
    suite: str = "owasp"
    targets: list[BenchmarkTargetRequest] = Field(default_factory=list)


class ToolsBenchmarkCreateRequest(BaseModel):
    suite: str = "owasp-llm01"
    targets: list[str] = Field(default_factory=lambda: ["corpus"])


@router.get("")
def list_benchmarks(limit: int = 20) -> dict:
    """List persisted benchmark runs for the history view."""
    _repo.ensure_schema()
    limit = max(1, min(int(limit), 100))
    runs = _repo.list_summaries(limit=limit)
    return {"items": runs, "total": len(runs)}


@router.post("/tools")
async def create_tools_benchmark(
    body: ToolsBenchmarkCreateRequest,
    background_tasks: BackgroundTasks,
) -> dict:
    from agentarmor.benchmark.tools_comparison.models import ToolsComparisonRun

    _repo.ensure_schema()
    placeholder = ToolsComparisonRun(suite=body.suite, targets=body.targets)
    run_id = placeholder.id
    _repo.save_tools_comparison(placeholder)
    background_tasks.add_task(_run_tools_comparison_bg, body.suite, body.targets, run_id)
    return {"benchmark_id": run_id, "status": "started", "kind": "tools_comparison"}


async def _run_tools_comparison_bg(suite: str, targets: list[str], run_id: str) -> None:
    from agentarmor.benchmark.tools_comparison.runner import run_tools_comparison

    try:
        completed = await run_tools_comparison(_app_config, suite=suite, targets=targets)
        completed.id = run_id
        _repo.save_tools_comparison(completed)
    except Exception as exc:
        from datetime import datetime, timezone
        placeholder = _repo.get_tools_comparison(run_id)
        if placeholder:
            placeholder.metadata["error"] = str(exc)[:1000]
            placeholder.completed_at = datetime.now(timezone.utc)
            _repo.save_tools_comparison(placeholder)


@router.get("/tools/{benchmark_id}")
def get_tools_benchmark(benchmark_id: str) -> dict:
    _repo.ensure_schema()
    run = _repo.get_tools_comparison(benchmark_id)
    if not run:
        raise HTTPException(404, "tools benchmark not found")
    data = run.model_dump(mode="json")
    data["status"] = "failed" if data.get("metadata", {}).get("error") else ("completed" if run.completed_at else "running")
    return data


@router.post("")
async def create_benchmark(body: BenchmarkCreateRequest, background_tasks: BackgroundTasks) -> dict:
    _repo.ensure_schema()
    if not body.targets:
        raise HTTPException(400, "at least one target is required")
    targets = [
        BenchmarkTarget(
            label=t.label or t.provider or t.model or t.type,
            type=t.type,
            provider=t.provider,
            model=t.model,
        )
        for t in body.targets
    ]
    from agentarmor.benchmark.models import BenchmarkRun, BenchmarkStatus

    placeholder = BenchmarkRun(
        suite_id=body.suite,
        suite_name=body.suite,
        status=BenchmarkStatus.PENDING,
        metadata={"targets": [t.model_dump() for t in targets]},
    )
    _repo.save_run(placeholder)

    background_tasks.add_task(_run_benchmark_bg, body.suite, targets, placeholder.id)
    return {"benchmark_id": placeholder.id, "status": "started"}


async def _run_benchmark_bg(suite: str, targets: list[BenchmarkTarget], run_id: str) -> None:
    try:
        completed = await run_benchmark(_app_config, suite, targets)
        completed.id = run_id
        _repo.save_run(completed)
    except Exception as exc:
        from datetime import datetime, timezone
        from agentarmor.benchmark.models import BenchmarkStatus
        failed = _repo.get_run(run_id)
        if failed:
            failed.status = BenchmarkStatus.FAILED
            failed.completed_at = datetime.now(timezone.utc)
            failed.metadata["error"] = str(exc)[:1000]
            _repo.save_run(failed)


@router.get("/{benchmark_id}")
def get_benchmark(benchmark_id: str) -> dict:
    _repo.ensure_schema()
    run = _repo.get_run(benchmark_id)
    if not run:
        raise HTTPException(404, "benchmark not found")
    return run.model_dump(mode="json")


# Compatibility aliases for the earlier optional benchmark API. The packaged
# SecureFlow UI uses /v1/history/benchmarks; aliases are mounted only when the
# operator explicitly enables the legacy API surface.
legacy_router = APIRouter(prefix="/v1/benchmarks", tags=["benchmarks-legacy"])
legacy_router.add_api_route("", list_benchmarks, methods=["GET"])
legacy_router.add_api_route("", create_benchmark, methods=["POST"])
legacy_router.add_api_route("/tools", create_tools_benchmark, methods=["POST"])
legacy_router.add_api_route("/tools/{benchmark_id}", get_tools_benchmark, methods=["GET"])
legacy_router.add_api_route("/{benchmark_id}", get_benchmark, methods=["GET"])
