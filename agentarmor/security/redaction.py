"""Small helpers for preventing target credentials from entering scan records."""

from __future__ import annotations

from typing import Any
import re
import os
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_REDACTED = "[REDACTED]"


def secret_values_from_headers(headers: dict[str, str] | None) -> list[str]:
    values: list[str] = []
    for key, value in (headers or {}).items():
        if key.lower() in {
            "authorization", "proxy-authorization", "x-api-key", "api-key",
            "x-auth-token", "auth-token", "cookie", "set-cookie",
        }:
            raw = str(value or "").strip()
            if raw:
                values.append(raw)
                if " " in raw:
                    scheme, token = raw.split(" ", 1)
                    if token:
                        values.append(token)
    return sorted({value for value in values if len(value) >= 4}, key=len, reverse=True)


def redact_text(value: str, secrets: list[str] | tuple[str, ...] | None) -> str:
    text = value
    for secret in sorted({str(item) for item in (secrets or []) if item}, key=len, reverse=True):
        text = text.replace(secret, _REDACTED)
    return text


def redact_value(value: Any, secrets: list[str] | tuple[str, ...] | None) -> Any:
    if isinstance(value, str):
        return redact_urls_in_text(redact_text(value, secrets))
    if isinstance(value, list):
        return [redact_value(item, secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item, secrets) for item in value)
    if isinstance(value, dict):
        return {key: redact_value(item, secrets) for key, item in value.items()}
    return value


def redact_url(url: str | None) -> str | None:
    """Remove userinfo and redact common credential query parameters."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
        sensitive = {
            "key", "api_key", "api-key", "apikey", "x-api-key", "access_token",
            "auth_token", "client_token", "token", "authorization", "password",
            "secret", "client_secret", "credential", "signature", "sig",
            "x-amz-credential", "x-amz-security-token", "x-amz-signature",
        }
        query = [
            (key, _REDACTED if key.casefold() in sensitive else value)
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
        ]
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, urlencode(query), ""))
    except Exception:
        return "[REDACTED URL]"


_URL_RE = re.compile(r"https?://[^\s<>\"']+")


def redact_urls_in_text(value: str) -> str:
    """Redact userinfo and sensitive query parameters in URLs embedded in logs/errors."""
    def replace(match: re.Match[str]) -> str:
        candidate = match.group(0)
        suffix = ""
        while candidate and candidate[-1] in ".,;:)]}":
            suffix = candidate[-1] + suffix
            candidate = candidate[:-1]
        return (redact_url(candidate) or "[REDACTED URL]") + suffix
    return _URL_RE.sub(replace, value)


_PROVIDER_SECRET_ENVS = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "groq": ("GROQ_API_KEY",),
    "mistral": ("MISTRAL_API_KEY",),
    "together": ("TOGETHER_API_KEY", "TOGETHERAI_API_KEY"),
    "openrouter": ("OPENROUTER_API_KEY",),
    "azure": ("AZURE_API_KEY", "AZURE_OPENAI_API_KEY"),
    "bedrock": ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"),
}


def provider_secret_values(provider: str | None, configured_key: str | None = None) -> list[str]:
    """Collect only credentials that can authenticate the selected model provider."""
    values = [configured_key] if configured_key else []
    for env_name in _PROVIDER_SECRET_ENVS.get((provider or "").casefold(), ()):
        value = os.environ.get(env_name, "")
        if value:
            values.append(value)
    return sorted({value for value in values if value}, key=len, reverse=True)
