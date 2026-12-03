"""Target connection checks and credential-free target registry."""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlparse
from uuid import UUID, uuid4

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agentarmor.api.runtime import runtime_config
from agentarmor.core.config import AppConfig, apply_analysis_options, apply_endpoint_options, merge_cli_target
from agentarmor.core.models import ProbeRequest, TargetType
from agentarmor.db.session import TargetRepository
from agentarmor.engines.endpoint.client import EndpointClient
from agentarmor.engines.provider.adapter import send_probe as provider_send_probe
from agentarmor.engines.router import validate_target

router = APIRouter(prefix="/v1/targets", tags=["targets"])
_repo = TargetRepository(runtime_config.database_url)


class ConnectionTestRequest(BaseModel):
    target_type: str = "endpoint"
    url: str | None = None
    provider: str | None = None
    model: str | None = None
    api_key: str | None = None
    auth_token: str | None = None
    endpoint_profile: str | None = "auto"
    request_template: str | None = None
    response_path: str | None = None


class TargetCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    type: str
    configuration: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Target name cannot be blank.")
        return value

    @model_validator(mode="after")
    def validate_safe_config(self):
        allowed = {
            "local": {"model", "local_backend", "ollama_url"},
            "endpoint": {"url", "model", "endpoint_profile", "request_template", "response_path"},
            "provider": {"provider", "model"},
            "agent": {"framework"},
        }
        if self.type not in allowed:
            raise ValueError("Target type must be local, endpoint, provider, or agent.")
        unknown = set(self.configuration) - allowed[self.type]
        if unknown:
            raise ValueError(f"Unsupported or sensitive target configuration keys: {', '.join(sorted(unknown))}")
        if self.type == "local":
            if not str(self.configuration.get("model", "")).strip():
                raise ValueError("Local target config requires a model name or path.")
            backend = self.configuration.get("local_backend", "auto")
            if backend not in {"auto", "ollama", "llama_cpp", "transformers"}:
                raise ValueError("Unsupported local backend.")
            ollama_url = self.configuration.get("ollama_url")
            if ollama_url:
                _validate_loopback_base_url(str(ollama_url), "Ollama")
        elif self.type == "endpoint":
            url = str(self.configuration.get("url", "")).strip()
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("Endpoint target requires a valid HTTP(S) URL.")
            if parsed.username or parsed.password or parsed.query or parsed.fragment:
                raise ValueError("Do not save URLs containing credentials, query parameters, or fragments.")
        elif self.type == "provider":
            if not str(self.configuration.get("provider", "")).strip() or not str(self.configuration.get("model", "")).strip():
                raise ValueError("Provider targets require both provider and model.")
        elif self.type == "agent":
            if self.configuration.get("framework") not in {"python_zip", "crewai_zip", "langgraph_zip"}:
                raise ValueError("Unsupported agent framework.")
        return self


def _validate_loopback_base_url(base_url: str, label: str) -> None:
    parsed = urlparse(base_url)
    try:
        host = parsed.hostname or ""
        loopback = host.lower() == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if (
        parsed.scheme not in {"http", "https"} or not loopback
        or parsed.username or parsed.password or parsed.query or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError(f"{label} URL must be a plain localhost or loopback base URL.")


def _build_config(body: ConnectionTestRequest) -> AppConfig:
    cfg = runtime_config.model_copy(deep=True)
    ttype = body.target_type.lower()
    if ttype == "endpoint":
        cfg = merge_cli_target(cfg, url=body.url)
    elif ttype == "provider":
        cfg = merge_cli_target(cfg, provider=body.provider, model=body.model)
        cfg.engine_provider.api_key = body.api_key or None
    else:
        raise HTTPException(400, f"connection test not supported for: {body.target_type}")
    cfg = apply_analysis_options(cfg, auth_token=body.auth_token)
    cfg = apply_endpoint_options(
        cfg,
        endpoint_profile=body.endpoint_profile,
        request_template=body.request_template,
        response_path=body.response_path,
    )
    validate_target(cfg)
    return cfg


@router.get("")
def list_targets() -> dict:
    _repo.ensure_schema()
    items = _repo.list_targets()
    return {"items": items, "total": len(items)}


@router.post("")
def create_target(body: TargetCreateRequest) -> dict:
    _repo.ensure_schema()
    target = _repo.save_target(
        target_id=str(uuid4()), name=body.name, target_type=body.type, config=body.configuration
    )
    return target


@router.put("/{target_id}")
def update_target(target_id: str, body: TargetCreateRequest) -> dict:
    _repo.ensure_schema()
    try:
        target_id = str(UUID(target_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(400, "Invalid target identifier.") from exc
    if not _repo.get_target(target_id):
        raise HTTPException(404, "Target not found.")
    return _repo.save_target(
        target_id=target_id,
        name=body.name,
        target_type=body.type,
        config=body.configuration,
    )


@router.delete("/{target_id}")
def delete_target(target_id: str) -> dict:
    _repo.ensure_schema()
    try:
        deleted = _repo.delete_target(target_id)
    except ValueError as exc:
        raise HTTPException(400, "Invalid target identifier.") from exc
    if not deleted:
        raise HTTPException(404, "Target not found.")
    return {"deleted": True, "id": target_id}


@router.post("/test-connection")
async def test_connection(body: ConnectionTestRequest) -> dict:
    try:
        cfg = _build_config(body)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    if cfg.target.type == TargetType.ENDPOINT:
        client = EndpointClient(cfg.engine_endpoint)
        result = await client.chat_completion(
            cfg, "connection.test", "Connection Test", [],
            ProbeRequest(messages=[{"role": "user", "content": "ping"}], model=cfg.target.model),
        )
        if result.error:
            return {
                "ok": False, "error": result.error,
                "status_code": result.response.status_code,
                "profile": result.metadata.get("profile"),
                "hint": result.metadata.get("autodetect", {}).get("hint"),
            }
        return {
            "ok": True, "latency_ms": result.latency_ms,
            "sample_excerpt": (result.response.content or "")[:200],
            "status_code": result.response.status_code,
            "profile": result.metadata.get("profile"),
            "response_path": result.metadata.get("response_path"),
        }

    if cfg.target.type == TargetType.PROVIDER:
        result = await provider_send_probe(
            cfg, "connection.test", "Connection Test", [],
            ProbeRequest(messages=[{"role": "user", "content": "ping"}], model=cfg.target.model),
        )
        if result.error:
            return {"ok": False, "error": result.error}
        return {"ok": True, "latency_ms": result.latency_ms, "sample_excerpt": (result.response.content or "")[:200]}

    return {"ok": False, "error": "unsupported target type"}


@router.get("/ollama-models")
async def list_ollama_models(base_url: str = "http://127.0.0.1:11434") -> dict:
    """List locally installed Ollama models. Only loopback URLs are permitted."""
    try:
        _validate_loopback_base_url(base_url, "Ollama")
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(base_url.rstrip("/") + "/api/tags")
            response.raise_for_status()
            data = response.json()
    except Exception as exc:
        raise HTTPException(502, f"Could not reach local Ollama: {exc}") from exc
    models = [
        {"name": str(item.get("name", "")), "size": item.get("size")}
        for item in data.get("models", []) if isinstance(item, dict) and item.get("name")
    ]
    return {"models": models}
