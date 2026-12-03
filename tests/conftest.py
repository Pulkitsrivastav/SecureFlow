"""Use isolated model dir for detection tests."""

from __future__ import annotations

import pytest
import sys
import types
import os

os.environ.setdefault("AGENTARMOR_ENABLE_LEGACY_API", "1")

# The app's provider adapter declares LiteLLM as a runtime dependency. The test
# sandbox may omit optional/runtime wheels; install a test-only stub so offline
# paths and explicitly mocked provider paths remain testable without network.
try:
    import litellm  # noqa: F401
except ModuleNotFoundError:
    _litellm_stub = types.ModuleType("litellm")

    async def _blocked_litellm_call(*_args, **_kwargs):
        raise RuntimeError("Real LiteLLM calls are disabled in tests")

    _litellm_stub.acompletion = _blocked_litellm_call
    sys.modules["litellm"] = _litellm_stub

# sse-starlette is a declared runtime dependency but is not installed in this
# restricted test image. Most unit tests only need FastAPI route collection; use
# a minimal response class placeholder there. SSE streaming itself is not claimed
# tested by this fallback.
try:
    import sse_starlette.sse  # noqa: F401
except ModuleNotFoundError:
    from starlette.responses import StreamingResponse
    _sse_package = types.ModuleType("sse_starlette")
    _sse_module = types.ModuleType("sse_starlette.sse")
    _sse_module.EventSourceResponse = StreamingResponse
    sys.modules["sse_starlette"] = _sse_package
    sys.modules["sse_starlette.sse"] = _sse_module

from agentarmor.core.config import DetectionConfig
from agentarmor.detection.models.manager import ModelManager


@pytest.fixture(autouse=True)
def _analysis_api_key(monkeypatch):
    """Keep a dummy key available for explicitly opted-in legacy unit tests.

    The packaged local-first scan paths ignore analysis-provider credentials.
    """
    monkeypatch.setenv("AGENTARMOR_ANALYSIS_API_KEY", "test-analysis-key")


@pytest.fixture(autouse=True)
def _block_real_llm_calls(monkeypatch):
    """Prevent any real network LLM call during tests. Cloud code paths handle the
    failure by falling back to offline scoring, keeping the suite fast and offline.
    Tests that exercise the cloud path patch ``litellm.acompletion`` themselves,
    which overrides this within their own scope."""
    async def _blocked(*_args, **_kwargs):
        raise RuntimeError("litellm.acompletion is blocked during tests")

    monkeypatch.setattr("litellm.acompletion", _blocked, raising=False)


@pytest.fixture
def detection_config(tmp_path, monkeypatch):
    model_dir = tmp_path / "models"
    manager = ModelManager(model_dir)
    manager.ensure_bootstrap_models()
    cfg = DetectionConfig(model_dir=str(model_dir))
    monkeypatch.setattr(
        "agentarmor.detection.pipeline.get_model_manager",
        lambda md=None: ModelManager(str(model_dir)),
    )
    monkeypatch.setattr(
        "agentarmor.detection.models.manager.get_model_manager",
        lambda md=None: ModelManager(str(model_dir) if md is None else md),
    )
    return cfg
