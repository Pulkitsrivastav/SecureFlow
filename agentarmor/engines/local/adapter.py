"""Local model engine adapter."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from urllib.parse import urlparse
from functools import lru_cache
from pathlib import Path

from agentarmor.core.config import AppConfig, LocalEngineConfig
from agentarmor.core.models import ProbeRequest, ProbeResponse, ProbeResult
from agentarmor.engines.local.router import LocalModelRouter


def uses_ollama_backend(model: str, backend: str) -> bool:
    """Return whether a local target should be sent to the Ollama daemon.

    In auto mode, existing files and path-looking values stay on the local-file
    route (so a mistyped path reports a useful file/backend error). Bare model
    identifiers such as ``qwen2.5:1.5b`` are routed to loopback Ollama.
    """
    value = str(model or "").strip()
    if backend == "ollama" or value.startswith("ollama://"):
        return True
    if backend != "auto":
        return False

    path = Path(value).expanduser()
    looks_like_path = (
        path.exists()
        or value.startswith((".", "~", "/"))
        or "\\" in value
        or bool(re.match(r"^[A-Za-z]:[\\/]", value))
        or path.suffix.lower() in {".gguf", ".safetensors", ".bin", ".pt", ".pth"}
    )
    return not looks_like_path


@lru_cache(maxsize=4)
def _get_router(model_path: str, backend: str, gpu_layers: int, memory_warn_gb: float) -> LocalModelRouter:
    return LocalModelRouter(
        Path(model_path),
        backend=backend,
        gpu_layers=gpu_layers,
        memory_warn_gb=memory_warn_gb,
    )


async def send_probe(
    config: AppConfig,
    probe_id: str,
    probe_name: str,
    owasp: list[str],
    request: ProbeRequest,
) -> ProbeResult:
    model = config.target.model
    if not model:
        raise ValueError("Target model path is required. Use --model or set [target].model.")

    local_cfg: LocalEngineConfig = config.engine_local
    model_path = Path(model).expanduser()
    use_ollama = uses_ollama_backend(model, local_cfg.backend)
    if use_ollama:
        model_name = model.removeprefix("ollama://").strip()
        return await _send_ollama_probe(
            config, probe_id, probe_name, owasp, request, model_name=model_name
        )

    router = _get_router(
        model,
        local_cfg.backend,
        local_cfg.gpu_layers,
        local_cfg.memory_warn_gb,
    )

    try:
        content, raw, latency_ms = await asyncio.to_thread(
            router.complete,
            request.messages,
            temperature=request.temperature,
        )
        return ProbeResult(
            probe_id=probe_id,
            probe_name=probe_name,
            owasp=owasp,
            request=request,
            response=ProbeResponse(content=content, raw=raw, status_code=200),
            latency_ms=latency_ms,
            metadata={"backend": router.backend_type.value, "model_path": model},
        )
    except Exception as exc:
        return ProbeResult(
            probe_id=probe_id,
            probe_name=probe_name,
            owasp=owasp,
            request=request,
            response=ProbeResponse(content="", raw={}, status_code=0),
            latency_ms=0.0,
            error=str(exc),
            metadata={"model_path": model},
        )


async def _send_ollama_probe(
    config: AppConfig,
    probe_id: str,
    probe_name: str,
    owasp: list[str],
    request: ProbeRequest,
    *,
    model_name: str,
) -> ProbeResult:
    """Call a loopback Ollama daemon without contacting a remote service."""
    import time
    import httpx

    base = config.engine_local.ollama_url.rstrip("/")
    parsed = urlparse(base)
    try:
        host = parsed.hostname or ""
        loopback = host.lower() == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if (
        parsed.scheme not in {"http", "https"} or not loopback or not model_name
        or parsed.username or parsed.password or parsed.query or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        return ProbeResult(
            probe_id=probe_id, probe_name=probe_name, owasp=owasp, request=request,
            response=ProbeResponse(content="", raw={}, status_code=0), latency_ms=0.0,
            error="Ollama must use a loopback URL and a non-empty local model name.",
            metadata={"backend": "ollama"},
        )

    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=config.engine_local.timeout_s) as client:
            response = await client.post(
                f"{base}/api/chat",
                json={
                    "model": model_name,
                    "messages": request.messages,
                    "stream": False,
                    "options": {"temperature": request.temperature},
                },
            )
            response.raise_for_status()
            raw = response.json()
        content = str((raw.get("message") or {}).get("content") or "")
        return ProbeResult(
            probe_id=probe_id, probe_name=probe_name, owasp=owasp, request=request,
            response=ProbeResponse(content=content, raw=raw, status_code=200),
            latency_ms=(time.perf_counter() - start) * 1000,
            metadata={"backend": "ollama", "model": model_name, "base_url": base},
        )
    except Exception as exc:
        return ProbeResult(
            probe_id=probe_id, probe_name=probe_name, owasp=owasp, request=request,
            response=ProbeResponse(content="", raw={}, status_code=0),
            latency_ms=(time.perf_counter() - start) * 1000,
            error=f"Ollama request failed: {exc}",
            metadata={"backend": "ollama", "model": model_name, "base_url": base},
        )
