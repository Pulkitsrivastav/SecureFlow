"""Shared runtime configuration for API routes and the FastAPI application."""
from __future__ import annotations

import os
from pathlib import Path

from agentarmor.core.config import load_config


def _load_runtime_config():
    config_path = Path(os.environ.get("AGENTARMOR_CONFIG", "AgentArmor.toml"))
    cfg = load_config(config_path if config_path.exists() else None)

    model_dir = os.environ.get("AGENTARMOR_MODEL_DIR")
    if model_dir:
        cfg.detection.model_dir = model_dir

    data_dir_value = os.environ.get("AGENTARMOR_DATA_DIR")
    if data_dir_value:
        data_dir = Path(data_dir_value).expanduser().resolve()
        data_dir.mkdir(parents=True, exist_ok=True)
        cfg.database_url = f"sqlite:///{data_dir / 'agentarmor.db'}"
        cfg.reporting.output_dir = str(data_dir / "reports")
    return cfg


# All route modules share this same object. Settings updates mutate it in place,
# and requests copy it before applying per-scan values.
runtime_config = _load_runtime_config()


def fresh_config():
    """Return an isolated copy of current process settings for one request."""
    return runtime_config.model_copy(deep=True)
